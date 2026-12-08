import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { detectPlatform, resolveDataDir } from './platform.mjs';
import { EncryptedStore, MAX_ACCOUNT_BYTES } from './storage.mjs';
import { WakeLockController } from './wakelock.mjs';
import { EngineManager } from './engine-manager.mjs';
import { WorkerSupervisor } from './worker-supervisor.mjs';
import { LoopbackGateway } from './gateway.mjs';
import {
  buildPluginDiagnosticReport,
  explainErrorFallback,
  isPluginSpecificErrorCode,
  redactEngineStatus,
  scrubSensitiveData,
} from './diagnostics.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_PLUGIN_DIR = path.resolve(__dirname, '..');

const WORKER_RESPONSIVE_STATES = new Set([
  'running',
  'network_recovering',
  'runtime_recovering',
  'reauth_required',
]);

const REQUIRED_GOOGLE_COOKIES = new Set([
  '__secure-1psid',
  '__secure-3psid',
  'sapisid',
  '__secure-1papisid',
  '__secure-3papisid',
  'sid',
]);

const DEVICE_BOUND_COOKIES = new Set([
  '__secure-1psidts',
  '__secure-3psidts',
  '__secure-1psidrts',
  '__secure-3psidrts',
]);

const VALID_PROXY_MODES = new Set(['system', 'direct', 'http', 'socks5']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseStrictInt(value) {
  if (typeof value === 'number') {
    return Number.isInteger(value) ? value : Number.NaN;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      return Number.isSafeInteger(n) ? n : Number.NaN;
    }
  }
  return Number.NaN;
}

function formatDiagnosticsFilename(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = [
    date.getUTCFullYear(),
    pad(date.getUTCMonth() + 1),
    pad(date.getUTCDate()),
    '-',
    pad(date.getUTCHours()),
    pad(date.getUTCMinutes()),
    pad(date.getUTCSeconds()),
  ].join('');
  return `ais-companion-diagnostics-${stamp}.json`;
}

/**
 * Lightweight cookie/session syntax check used ONLY when the ais-service binary
 * is not yet installed (falls back before full Go --check-account validation is available).
 */
function validateAccountSyntaxLightweight(rawText) {
  const trimmed = typeof rawText === 'string' ? rawText.trim() : '';
  if (!trimmed) {
    return { valid: false, state: 'invalid', deviceBound: false };
  }

  const foundCookies = new Map();
  const recordCookie = (rawName, rawValue) => {
    const name = typeof rawName === 'string' ? rawName.trim() : '';
    const value = typeof rawValue === 'string' ? rawValue.trim() : '';
    if (name && value) {
      foundCookies.set(name.toLowerCase(), value);
    }
  };

  // 1. JSON formats (Playwright storage_state.json, Cookie-Editor array, or key-value map)
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (isPlainObject(item)) {
            recordCookie(item.name, item.value);
          }
        }
      } else if (isPlainObject(parsed)) {
        if (Array.isArray(parsed.cookies)) {
          for (const item of parsed.cookies) {
            if (isPlainObject(item)) {
              recordCookie(item.name, item.value);
            }
          }
        } else {
          for (const [k, v] of Object.entries(parsed)) {
            if (typeof v === 'string') {
              recordCookie(k, v);
            }
          }
        }
      }
    } catch {
      return { valid: false, state: 'invalid', deviceBound: false };
    }
  } else {
    // 2. Netscape cookies.txt format (7 tab-separated columns; preserves #HttpOnly_ prefixed rows)
    const lines = trimmed.split(/\r?\n/);
    let sawNetscapeRow = false;
    for (const line of lines) {
      let l = line.trim();
      if (!l) continue;
      if (/^#HttpOnly_/i.test(l)) {
        l = l.slice('#HttpOnly_'.length);
      } else if (l.startsWith('#')) {
        continue;
      }
      if (l.includes('\t')) {
        const cols = l.split('\t');
        if (cols.length >= 7) {
          sawNetscapeRow = true;
          recordCookie(cols[5], cols[6]);
        }
      }
    }

    // 3. Single-line Cookie header (`Cookie: a=1; b=2` or `a=1; b=2`)
    if (!sawNetscapeRow) {
      const headerBody = trimmed.replace(/^cookie\s*:\s*/i, '');
      const parts = headerBody.split(';');
      for (const part of parts) {
        const eqIdx = part.indexOf('=');
        if (eqIdx > 0) {
          const name = part.slice(0, eqIdx).trim();
          const val = part.slice(eqIdx + 1).trim();
          recordCookie(name, val);
        }
      }
    }
  }

  if (foundCookies.has('ais_mock_session')) {
    return { valid: true, state: 'mock_ready', deviceBound: false };
  }

  let hasRequired = false;
  for (const reqKey of REQUIRED_GOOGLE_COOKIES) {
    if (foundCookies.has(reqKey)) {
      hasRequired = true;
      break;
    }
  }
  if (!hasRequired) {
    return { valid: false, state: 'invalid', deviceBound: false };
  }

  let deviceBound = false;
  for (const boundKey of DEVICE_BOUND_COOKIES) {
    if (foundCookies.has(boundKey)) {
      deviceBound = true;
      break;
    }
  }

  return { valid: true, state: 'stored_offline', deviceBound };
}

function accountActivationAccepted(reply) {
  if (!reply || !reply.ok) return false;
  const state = typeof reply.result?.state === 'string' ? reply.result.state : '';
  return state.length > 0 && state !== 'invalid' && state !== 'unsupported' && state !== 'empty';
}

export class PluginController {
  constructor({
    pluginDir = DEFAULT_PLUGIN_DIR,
    dataDir,
    version = '1.1.0',
    envVars = process.env,
    platformInfo,
    store,
    engineManager,
    wakeLock,
    supervisor,
    gateway,
  } = {}) {
    this._pluginDir = path.resolve(pluginDir || DEFAULT_PLUGIN_DIR);
    this._envVars = envVars ?? process.env;
    this._version = typeof version === 'string' && version ? version : '1.1.0';
    this._platformInfo = platformInfo || detectPlatform({ envVars: this._envVars });
    this._dataDir = dataDir ? path.resolve(dataDir) : resolveDataDir(this._pluginDir, this._envVars);

    this._store = store || new EncryptedStore(this._dataDir);
    this._wakeLock =
      wakeLock ||
      new WakeLockController({
        isTermux: Boolean(this._platformInfo.isTermux),
        mode: 'auto',
      });

    this._engineProgressAttached = false;
    this._engineManager =
      engineManager ||
      new EngineManager({
        pluginDir: this._pluginDir,
        dataDir: this._dataDir,
        platformInfo: this._platformInfo,
        getProxyConfig: () => this._safeGetProxyConfig(),
        onProgress: (status) => this._handleEngineProgress(status),
        envVars: this._envVars,
      });
    if (!engineManager) {
      this._engineProgressAttached = true;
    }

    this._supervisor =
      supervisor ||
      new WorkerSupervisor({
        store: this._store,
        engineManager: this._engineManager,
        wakeLock: this._wakeLock,
      });

    this._gateway =
      gateway ||
      new LoopbackGateway({
        store: this._store,
        workerSupervisor: this._supervisor,
        wakeLock: this._wakeLock,
        engineManager: this._engineManager,
        version: this._version,
        platformId: this._platformInfo.platformId || '',
      });

    this._initialized = false;
    this._initPromise = null;
    this._disposed = false;
    this._disposePromise = null;
    this._gatewayStartupError = null;
    this._bgAutoStartPromise = null;
    this._disposeHooks = new Set();
    this._offlineInactiveState = 'cleared';
  }

  _formatOfflineSession(rawStatus) {
    const status = isPlainObject(rawStatus) ? rawStatus : { state: 'none', expires_at_ms: 0 };
    const expiresAtMs =
      Number.isFinite(status.expires_at_ms) && status.expires_at_ms > 0 ? Math.floor(status.expires_at_ms) : 0;
    if (status.state === 'active') {
      return { state: 'valid', expires_at_ms: expiresAtMs };
    }
    if (status.state === 'expired') {
      return { state: 'expired', expires_at_ms: expiresAtMs };
    }
    return { state: this._offlineInactiveState, expires_at_ms: 0 };
  }

  _safeGetProxyConfig() {
    try {
      return this._store.getProxyConfig();
    } catch {
      return { mode: 'system', scheme: '', host: '', port: 0, username: '', password: '' };
    }
  }

  _safeGetSettings() {
    try {
      return this._store.getSettings();
    } catch {
      return {
        listenPort: 41891,
        queueMaxSize: 4,
        queueTimeoutSec: 60,
        autoStartService: true,
        lazyWakeEnabled: true,
        idleSleepMinutes: 0,
        wakeLockMode: 'auto',
        minimizeToTray: false,
        closeToTray: false,
        autoStartEnabled: false,
        updateChannel: 'stable',
        autoCheckUpdates: false,
        updateCheckIntervalHours: 24,
      };
    }
  }

  _getWakeLockStatus() {
    try {
      const s = this._wakeLock?.getStatus?.();
      if (isPlainObject(s)) {
        return {
          supported: Boolean(s.supported),
          mode: typeof s.mode === 'string' ? s.mode : 'auto',
          held: Boolean(s.held),
          activeRequests: Number.isFinite(s.activeRequests) ? s.activeRequests : 0,
        };
      }
    } catch {
      // Ignore wakeLock status errors.
    }
    return { supported: false, mode: 'off', held: false, activeRequests: 0 };
  }

  _getPublicListenInfo() {
    let gw = null;
    try {
      gw = this._gateway?.getListenInfo?.() || null;
    } catch {
      gw = null;
    }
    const settings = this._safeGetSettings();
    const configuredPort =
      Number.isInteger(settings.listenPort) && settings.listenPort >= 1024 && settings.listenPort <= 65535
        ? settings.listenPort
        : 41891;
    const listening = Boolean(gw?.listening && Number.isInteger(gw.port) && gw.port > 0);
    const listenPort = listening ? gw.port : configuredPort;
    const baseUrl = listening && gw.baseUrl ? gw.baseUrl : `http://127.0.0.1:${listenPort}/v1`;
    return { listening, listenPort, baseUrl };
  }

  _getUnsupportedUpdateStatus() {
    return {
      state: 'idle',
      channel: 'stable',
      auto_check_enabled: false,
      check_interval_hours: 24,
      current_version: this._version,
      unsupported: true,
    };
  }

  _isWorkerResponsive() {
    try {
      const st = this._supervisor?.getState?.();
      return Boolean(st && WORKER_RESPONSIVE_STATES.has(st.state) && Number.isInteger(st.internalPort) && st.internalPort > 0);
    } catch {
      return false;
    }
  }

  _handleEngineProgress(status) {
    if (this._disposed) return;
    try {
      const payload = redactEngineStatus(status, this._platformInfo);
      this._supervisor?.emitSyntheticEvent?.('engine_state_changed', payload);
    } catch {
      // Isolate event dispatch errors.
    }
  }

  _attachEngineProgressCallback() {
    if (this._engineProgressAttached || !this._engineManager) {
      return;
    }
    this._engineProgressAttached = true;
    const listener = (status) => this._handleEngineProgress(status);
    if (typeof this._engineManager.setOnProgress === 'function') {
      this._engineManager.setOnProgress(listener);
    } else if (Object.prototype.hasOwnProperty.call(this._engineManager, '_onProgress')) {
      const existing = typeof this._engineManager._onProgress === 'function' ? this._engineManager._onProgress : null;
      this._engineManager._onProgress = (status) => {
        if (existing) {
          try {
            existing(status);
          } catch {
            // Isolate prior listener error.
          }
        }
        listener(status);
      };
    }
  }

  _sanitizeEvent(evt) {
    const pub = this._getPublicListenInfo();
    const supState = this._supervisor?.getState?.() || {};
    const workerInternalPort =
      Number.isInteger(supState.internalPort) && supState.internalPort > 0 && supState.internalPort !== pub.listenPort
        ? supState.internalPort
        : 0;

    let payload = scrubSensitiveData(evt?.payload ?? null, { internalPort: workerInternalPort });
    if (isPlainObject(payload)) {
      if (Object.prototype.hasOwnProperty.call(payload, 'listen_port')) {
        payload.listen_port = pub.listenPort;
      }
      if (Object.prototype.hasOwnProperty.call(payload, 'base_url')) {
        payload.base_url = pub.baseUrl;
      }
    }

    return {
      seq: Number.isFinite(evt?.seq) ? evt.seq : 0,
      type: typeof evt?.type === 'string' ? evt.type : 'unknown',
      timestamp_ms: Number.isFinite(evt?.timestamp_ms) ? evt.timestamp_ms : Date.now(),
      payload,
    };
  }

  _ok(result) {
    return { ok: true, result };
  }

  _err(errorCode, error, explanation = null) {
    const code = typeof errorCode === 'string' && errorCode ? errorCode : 'runtime_error';
    const resolvedExplanation = explanation || explainErrorFallback(code);
    return {
      ok: false,
      error_code: code,
      error: typeof error === 'string' && error ? error : resolvedExplanation.message,
      explanation: resolvedExplanation,
    };
  }

  _normalizeWorkerReply(reply) {
    if (!reply || typeof reply !== 'object') {
      return this._err('service_not_running', 'AIS 本地服务未响应。');
    }
    if (reply.ok) {
      const pub = this._getPublicListenInfo();
      const supState = this._supervisor?.getState?.() || {};
      const workerInternalPort =
        Number.isInteger(supState.internalPort) && supState.internalPort > 0 && supState.internalPort !== pub.listenPort
          ? supState.internalPort
          : 0;
      return this._ok(scrubSensitiveData(reply.result, { internalPort: workerInternalPort }));
    }
    const code = typeof reply.error_code === 'string' && reply.error_code ? reply.error_code : 'runtime_error';
    return this._err(code, reply.error || '', reply.explanation || null);
  }

  onDispose(fn) {
    if (typeof fn !== 'function') {
      return () => {};
    }
    this._disposeHooks.add(fn);
    return () => {
      this._disposeHooks.delete(fn);
    };
  }

  async init() {
    if (this._initialized) {
      return;
    }
    if (this._initPromise) {
      return this._initPromise;
    }

    this._initPromise = (async () => {
      if (this._disposed) {
        return;
      }
      if (typeof this._store.init === 'function') {
        await this._store.init();
      }
      if (this._disposed) {
        return;
      }

      const settings = this._safeGetSettings();

      if (typeof this._wakeLock?.setMode === 'function') {
        try {
          this._wakeLock.setMode(settings.wakeLockMode || 'auto');
        } catch {
          // Ignore invalid mode fallback.
        }
      }

      this._attachEngineProgressCallback();

      if (typeof this._engineManager?.rescan === 'function') {
        try {
          await this._engineManager.rescan();
        } catch {
          // Keep booting even if manifest/env scan encounters an issue.
        }
      }
      if (this._disposed) {
        return;
      }

      const gwInfo = this._gateway?.getListenInfo?.();
      if (!gwInfo?.listening && typeof this._gateway?.start === 'function') {
        try {
          await this._gateway.start(settings.listenPort);
          if (this._disposed) {
            await this._gateway.stop?.().catch(() => {});
            return;
          }
          this._gatewayStartupError = null;
        } catch (err) {
          // Gracefully allow ST to finish booting so the UI can show port_unavailable and let the user switch ports.
          this._gatewayStartupError = {
            code: typeof err?.code === 'string' && err.code ? err.code : 'port_unavailable',
            message: err?.message || 'Local listen port is unavailable.',
          };
        }
      }

      if (this._disposed) {
        return;
      }

      this._initialized = true;

      // Non-blocking background auto-start so SillyTavern startup NEVER hangs.
      const engineStatus = this._engineManager?.getStatus?.();
      if (!this._disposed && settings.autoStartService && engineStatus?.installed) {
        this._bgAutoStartPromise = Promise.resolve()
          .then(() => {
            if (this._disposed) return null;
            return this._supervisor.start({ reason: 'plugin_auto_start' });
          })
          .catch(() => null);
      }
    })();

    try {
      await this._initPromise;
    } finally {
      this._initPromise = null;
    }
  }

  getMeta() {
    const pub = this._getPublicListenInfo();
    const supState = this._supervisor?.getState?.() || {};
    const engineStatus = this._engineManager?.getStatus?.() || {};
    const wakeStatus = this._getWakeLockStatus();
    let activeAccount = null;
    try {
      activeAccount = this._store.getActiveAccount();
    } catch {
      activeAccount = null;
    }

    const accountState =
      (supState.accountSnapshot?.state && supState.accountSnapshot.state !== 'empty'
        ? supState.accountSnapshot.state
        : null) ||
      activeAccount?.state ||
      'empty';

    const onlineModels =
      typeof supState.accountSnapshot?.model_count === 'number' && supState.accountSnapshot.model_count > 0
        ? supState.accountSnapshot.model_count
        : typeof activeAccount?.modelCount === 'number'
          ? activeAccount.modelCount
          : 0;

    return {
      ok: true,
      service: 'ais-companion-plugin',
      protocol: 1,
      version: this._version,
      host_mode: 'st-server-plugin',
      platform_id: this._platformInfo.platformId || '',
      os_label: this._platformInfo.osLabel || '',
      is_termux: Boolean(this._platformInfo.isTermux),
      listen_port: pub.listenPort,
      base_url: pub.baseUrl,
      gateway_listening: pub.listening,
      service_state: supState.service_state || supState.state || 'not_started',
      sleeping: Boolean(supState.sleeping),
      engine_installed: Boolean(engineStatus.installed),
      engine_status: redactEngineStatus(engineStatus, this._platformInfo),
      account_state: accountState,
      online_models: onlineModels,
      wakelock_supported: Boolean(wakeStatus.supported),
      ui_path: '/api/plugins/ais-companion/ui',
    };
  }

  subscribeEvents(fn) {
    if (typeof fn !== 'function') {
      throw new Error('Event subscriber must be a function');
    }
    return this._supervisor.subscribeEvents((evt) => {
      fn(this._sanitizeEvent(evt));
    });
  }

  getBufferedEvents() {
    const raw = this._supervisor?.getBufferedEvents?.() || [];
    return raw.map((evt) => this._sanitizeEvent(evt));
  }

  getEventStreamStatus() {
    return (
      this._supervisor?.getEventStreamStatus?.() || {
        latest_seq: 0,
        dropped_events: 0,
        resync_required: false,
      }
    );
  }

  async getRedactedDiagnostics() {
    let workerDiag = null;
    if (this._isWorkerResponsive()) {
      try {
        const reply = await this._supervisor.sendControl('diagnostics.get', {});
        if (reply?.ok && isPlainObject(reply.result)) {
          workerDiag = reply.result;
        }
      } catch {
        workerDiag = null;
      }
    }

    return buildPluginDiagnosticReport({
      version: this._version,
      platformInfo: this._platformInfo,
      store: this._store,
      engineManager: this._engineManager,
      wakeLock: this._wakeLock,
      supervisor: this._supervisor,
      gateway: this._gateway,
      workerDiag,
    });
  }

  async _buildServiceStatus() {
    const pub = this._getPublicListenInfo();
    const supState = this._supervisor?.getState?.() || {};
    const settings = this._safeGetSettings();
    const redactedProxy = this._store.getRedactedProxyConfig();
    const streamStatus = this.getEventStreamStatus();

    if (this._isWorkerResponsive()) {
      const reply = await this._supervisor.sendControl('service.status', {});
      if (reply?.ok && isPlainObject(reply.result)) {
        const workerInternalPort =
          Number.isInteger(supState.internalPort) && supState.internalPort > 0 && supState.internalPort !== pub.listenPort
            ? supState.internalPort
            : 0;
        const cleanResult = scrubSensitiveData(reply.result, { internalPort: workerInternalPort });
        const effectiveState =
          supState.state === 'reauth_required'
            ? 'reauth_required'
            : cleanResult.service_state || cleanResult.state || supState.state || 'running';

        return {
          ...cleanResult,
          state: effectiveState,
          service_state: effectiveState,
          version: this._version,
          listen_port: pub.listenPort,
          base_url: pub.baseUrl,
          gateway_listening: pub.listening,
          sleeping: Boolean(supState.sleeping),
          proxy: redactedProxy,
          update: this._getUnsupportedUpdateStatus(),
          latest_event_seq: Math.max(Number(cleanResult.latest_event_seq || 0), Number(streamStatus.latest_seq || 0)),
          dropped_events: Math.max(Number(cleanResult.dropped_events || 0), Number(streamStatus.dropped_events || 0)),
        };
      }
    }

    const activeAccount = this._store.getActiveAccount();
    const effectiveState = supState.service_state || supState.state || 'not_started';

    return {
      state: effectiveState,
      service_state: effectiveState,
      version: this._version,
      listen_port: pub.listenPort,
      base_url: pub.baseUrl,
      gateway_listening: pub.listening,
      sleeping: Boolean(supState.sleeping),
      mode: supState.mode || 'offline-fixture',
      engine: supState.engine || 'mag-client-spidermonkey-fixture',
      uptime_ms: Number.isFinite(supState.uptimeMs) ? supState.uptimeMs : 0,
      account: activeAccount
        ? {
            account_id: activeAccount.id,
            display_name: activeAccount.displayName,
            state:
              supState.accountSnapshot?.state && supState.accountSnapshot.state !== 'empty'
                ? supState.accountSnapshot.state
                : activeAccount.state || 'saved',
            device_bound: Boolean(activeAccount.deviceBound),
            model_count: activeAccount.modelCount || 0,
            online: false,
            last_error: activeAccount.lastError || '',
          }
        : {
            state: 'empty',
            model_count: 0,
            online: false,
            device_bound: false,
          },
      queue: {
        running: 0,
        queued: 0,
        max_queue_size: settings.queueMaxSize,
        queue_timeout_ms: settings.queueTimeoutSec * 1000,
      },
      proxy: redactedProxy,
      recovery: {
        state: effectiveState,
        in_progress: effectiveState === 'runtime_recovering' || effectiveState === 'network_recovering',
        attempt: supState.recoveryAttempt || 0,
        max_attempts: supState.maxRecoveryAttempts || 3,
        last_error: supState.lastError || '',
      },
      update: this._getUnsupportedUpdateStatus(),
      latest_event_seq: streamStatus.latest_seq,
      dropped_events: streamStatus.dropped_events,
    };
  }

  _buildEffectiveProxyPayload(params) {
    const mode = String(params?.mode ?? 'system').trim().toLowerCase();
    const scheme =
      mode === 'socks5'
        ? 'socks5'
        : mode === 'http'
          ? String(params?.scheme || 'http').trim().toLowerCase()
          : '';
    const host = typeof params?.host === 'string' ? params.host.trim() : '';
    const rawPort = params?.port;
    const port =
      typeof rawPort === 'number'
        ? rawPort
        : typeof rawPort === 'string' && /^\d+$/.test(rawPort.trim())
          ? Number(rawPort.trim())
          : 0;
    let username = params?.username === undefined || params?.username === null ? '' : String(params.username);
    let password = params?.password === undefined || params?.password === null ? '' : String(params.password);
    const preserve = Boolean(params?.preserveExistingCredentials);

    if (preserve && (mode === 'http' || mode === 'socks5') && password === '') {
      const existing = this._store.getProxyConfig();
      if (username === '') {
        username = existing.username || '';
      }
      password = existing.password || '';
    }

    return { mode, scheme, host, port, username, password };
  }

  async _handleImportAccountText(params) {
    const text = typeof params?.text === 'string' ? params.text : '';
    const addAsNew = params?.addAsNew === undefined ? true : Boolean(params.addAsNew);
    const displayName = typeof params?.displayName === 'string' ? params.displayName.trim() : '';

    if (!text.trim()) {
      return this._err('invalid_input', '凭据为空，请粘贴 Google AI Studio Cookie 或会话 JSON。');
    }

    const rawBuf = Buffer.from(text, 'utf8');
    try {
      if (rawBuf.length === 0 || rawBuf.length > MAX_ACCOUNT_BYTES) {
        return this._err('invalid_input', '凭据为空或超过 256 KiB 上限。');
      }

      let validation = { state: 'invalid', deviceBound: false };
      const engineStatus = this._engineManager?.getStatus?.();
      if (engineStatus?.installed && typeof this._supervisor?.validateAccountRaw === 'function') {
        try {
          validation = await this._supervisor.validateAccountRaw(rawBuf);
        } catch (err) {
          return this._err(
            err?.code === 'engine_not_installed' ? 'engine_not_installed' : 'invalid_input',
            '无法验证会话格式，请确认包含有效的 Google 登录 Cookie。',
          );
        }
      } else {
        const light = validateAccountSyntaxLightweight(text);
        if (!light.valid) {
          return this._err(
            'invalid_input',
            '无法识别会话格式，或缺少所需的 Google 登录 Cookie（如 __Secure-1PSID / SAPISID）。',
          );
        }
        validation = { state: light.state, deviceBound: light.deviceBound };
      }

      if (validation.state !== 'stored_offline' && validation.state !== 'mock_ready') {
        return this._err(
          'invalid_input',
          '无法识别会话格式，或缺少所需的 Google 登录 Cookie（如 __Secure-1PSID / SAPISID）。',
        );
      }

      const persistedState = validation.state === 'mock_ready' ? 'mock_ready' : 'saved';
      const existingActive = this._store.getActiveAccount();
      let saved;
      if (!addAsNew && existingActive) {
        saved = await this._store.updateAccountCredentials(existingActive.id, rawBuf, {
          state: persistedState,
          deviceBound: Boolean(validation.deviceBound),
        });
      } else {
        saved = await this._store.addAccount(displayName, rawBuf, true, {
          state: persistedState,
          deviceBound: Boolean(validation.deviceBound),
        });
      }

      if (saved.active && this._isWorkerResponsive()) {
        const syncRes = await this._supervisor.syncActiveAccount({ forceCancel: true });
        if (!syncRes || !syncRes.ok) {
          return this._err(
            syncRes?.error_code || 'runtime_error',
            syncRes?.error || '账户已保存，但核心未能立即激活该账户。',
          );
        }
        const refreshed = this._store.getActiveAccount();
        if (refreshed && refreshed.id === saved.id) {
          saved = refreshed;
        }
      } else {
        if (saved.active) {
          this._supervisor?.clearReauthGate?.();
        }
        this._supervisor?.emitSyntheticEvent?.('account_state_changed', {
          account_id: saved.id,
          display_name: saved.displayName,
          state: saved.state,
          device_bound: Boolean(saved.deviceBound),
          model_count: saved.modelCount || 0,
          online: false,
        });
      }

      return this._ok({
        account: saved,
        deviceBound: Boolean(saved.deviceBound),
        state: saved.state || 'saved',
      });
    } finally {
      rawBuf.fill(0);
    }
  }

  async _handleSwitchAccount(params) {
    const accountId = typeof params?.accountId === 'string' ? params.accountId.trim() : '';
    const forceCancel = Boolean(params?.forceCancel);
    if (!accountId) {
      return this._err('invalid_input', 'accountId 不能为空。');
    }

    const accounts = this._store.listAccounts();
    const target = accounts.find((a) => a.id === accountId);
    if (!target) {
      return this._err('not_found', '未找到指定账户。');
    }

    const credBuf = this._store.getAccountCredential(accountId);
    if (!credBuf || credBuf.length === 0) {
      if (credBuf) credBuf.fill(0);
      return this._err('account_not_configured', '目标账户凭据缺失。');
    }

    try {
      if (this._isWorkerResponsive()) {
        const reply = await this._supervisor.sendControl('account.set_active', {
          account_id: target.id,
          display_name: target.displayName,
          credentials_base64: credBuf.toString('base64'),
          force_cancel: forceCancel,
        });
        if (accountActivationAccepted(reply)) {
          await this._store.setActiveAccount(accountId);
        }
        return this._normalizeWorkerReply(reply);
      }

      const active = await this._store.setActiveAccount(accountId);
      this._supervisor?.clearReauthGate?.();
      this._supervisor?.emitSyntheticEvent?.('account_state_changed', {
        account_id: active.id,
        display_name: active.displayName,
        state: active.state,
        device_bound: Boolean(active.deviceBound),
        model_count: active.modelCount || 0,
        online: false,
      });
      return this._ok({ account: active });
    } finally {
      credBuf.fill(0);
    }
  }

  async _handleDeleteAccount(params) {
    const accountId = typeof params?.accountId === 'string' ? params.accountId.trim() : '';
    const forceCancel = params?.forceCancel === undefined ? true : Boolean(params.forceCancel);
    if (!accountId) {
      return this._err('invalid_input', 'accountId 不能为空。');
    }

    const target = this._store.listAccounts().find((a) => a.id === accountId);
    if (!target) {
      return this._err('not_found', '未找到指定账户。');
    }

    if (target.active && this._isWorkerResponsive()) {
      const clearRes = await this._supervisor.sendControl('account.clear_active', {
        force_cancel: forceCancel,
      });
      if (!clearRes || !clearRes.ok) {
        return this._normalizeWorkerReply(clearRes);
      }
    }

    const deleted = await this._store.deleteAccount(accountId);
    if (!deleted) {
      return this._err('delete_failed', '删除账户失败，请稍后重试。');
    }

    if (target.active && this._isWorkerResponsive()) {
      const nextActive = this._store.getActiveAccount();
      if (nextActive) {
        await this._supervisor.syncActiveAccount({ forceCancel: true });
      }
    } else if (!target.active && this._isWorkerResponsive()) {
      this._supervisor?.emitSyntheticEvent?.('account_state_changed', {
        reason: 'account_deleted',
        account_id: accountId,
      });
    } else {
      if (target.active) {
        this._supervisor?.clearReauthGate?.();
      }
      const nextActive = this._store.getActiveAccount();
      this._supervisor?.emitSyntheticEvent?.('account_state_changed', {
        account_id: nextActive?.id || '',
        display_name: nextActive?.displayName || '',
        state: nextActive?.state || 'empty',
        device_bound: Boolean(nextActive?.deviceBound),
        model_count: nextActive?.modelCount || 0,
        online: false,
      });
    }

    return this._ok({ deleted: true });
  }

  async _handleClearAllAccounts() {
    if (this._isWorkerResponsive()) {
      const res = await this._supervisor.sendControl('account.clear_active', { force_cancel: true });
      if (!res || !res.ok) {
        await this._supervisor.stop({ manual: true, sleeping: false });
      }
    }

    await this._store.clearAllAccounts();

    try {
      const cacheDir = this._store.getCacheDir();
      if (cacheDir) {
        await fs.promises.rm(cacheDir, { recursive: true, force: true });
        await fs.promises.mkdir(cacheDir, { recursive: true });
      }
    } catch {
      // Best-effort runtime cache cleanup.
    }

    if (!this._isWorkerResponsive()) {
      this._supervisor?.clearReauthGate?.();
    }

    this._supervisor?.emitSyntheticEvent?.('account_state_changed', {
      state: 'empty',
      model_count: 0,
      online: false,
      device_bound: false,
    });
    return this._ok({ cleared: true });
  }

  async _handleVerifyAccount(params) {
    const accountId = typeof params?.accountId === 'string' ? params.accountId.trim() : '';
    if (!accountId) {
      return this._err('invalid_input', 'accountId 不能为空。');
    }
    if (!this._isWorkerResponsive()) {
      return this._err('service_not_running', '请先启动服务后再执行在线验证。');
    }

    const credBuf = this._store.getAccountCredential(accountId);
    if (!credBuf || credBuf.length === 0) {
      if (credBuf) credBuf.fill(0);
      return this._err('not_found', '未找到指定账户或凭据缺失。');
    }

    try {
      const reply = await this._supervisor.sendControl('account.verify', {
        account_id: accountId,
        credentials_base64: credBuf.toString('base64'),
      });
      if (reply?.ok && isPlainObject(reply.result) && typeof this._store.updateAccountRuntimeMeta === 'function') {
        const patch = { lastVerifiedAtMs: Date.now() };
        if (typeof reply.result.state === 'string' && reply.result.state) patch.state = reply.result.state;
        if (Number.isInteger(reply.result.model_count) && reply.result.model_count >= 0) {
          patch.modelCount = reply.result.model_count;
        }
        if (typeof reply.result.device_bound === 'boolean') patch.deviceBound = reply.result.device_bound;
        if (typeof reply.result.last_error === 'string') patch.lastError = reply.result.last_error;
        await this._store.updateAccountRuntimeMeta(accountId, patch).catch(() => {});
      }
      return this._normalizeWorkerReply(reply);
    } finally {
      credBuf.fill(0);
    }
  }

  async _handleUpdateProxy(params) {
    const forceCancel = Boolean(params?.forceCancel);
    const effectiveProxy = this._buildEffectiveProxyPayload(params);

    if (!VALID_PROXY_MODES.has(effectiveProxy.mode)) {
      return this._err('proxy_config_error', "代理模式必须是 'system'、'direct'、'http' 或 'socks5'。");
    }

    if (this._isWorkerResponsive()) {
      const active = this._store.getActiveAccount();
      let credBuf = null;
      try {
        const rpcParams = {
          proxy: effectiveProxy,
          force_cancel: forceCancel,
        };
        if (active) {
          credBuf = this._store.getAccountCredential(active.id);
          if (credBuf && credBuf.length > 0) {
            rpcParams.credentials_base64 = credBuf.toString('base64');
          }
        }
        const reply = await this._supervisor.sendControl('config.update_proxy', rpcParams);
        if (!reply || !reply.ok) {
          return this._normalizeWorkerReply(reply);
        }
        const redacted = await this._store.updateProxyConfig(effectiveProxy, false);
        this._supervisor?.emitSyntheticEvent?.('config_changed', {
          reason: 'proxy_updated',
          proxy: redacted,
        });
        return this._ok({
          ...(isPlainObject(reply.result) ? scrubSensitiveData(reply.result) : {}),
          proxy: redacted,
        });
      } catch (err) {
        const code = err?.code === 'invalid_input' ? 'proxy_config_error' : err?.code || 'proxy_config_error';
        return this._err(code, err?.message || '代理配置无效。');
      } finally {
        if (credBuf) credBuf.fill(0);
      }
    }

    try {
      const redacted = await this._store.updateProxyConfig(effectiveProxy, false);
      this._supervisor?.emitSyntheticEvent?.('config_changed', {
        reason: 'proxy_updated',
        proxy: redacted,
      });
      return this._ok({ proxy: redacted });
    } catch (err) {
      const code = err?.code === 'invalid_input' ? 'proxy_config_error' : err?.code || 'proxy_config_error';
      return this._err(code, err?.message || '代理配置无效，设置未保存。');
    }
  }

  async _handleTestProxy(params) {
    if (!this._isWorkerResponsive()) {
      return this._err('service_not_running', '请先启动本地服务后再测试代理连接。');
    }
    const effectiveProxy = this._buildEffectiveProxyPayload(params);
    if (!VALID_PROXY_MODES.has(effectiveProxy.mode)) {
      return this._err('proxy_config_error', '无效的代理模式。');
    }
    const reply = await this._supervisor.sendControl('config.test_proxy', { proxy: effectiveProxy });
    return this._normalizeWorkerReply(reply);
  }

  async _handleResetProxy() {
    if (this._isWorkerResponsive()) {
      const active = this._store.getActiveAccount();
      let credBuf = null;
      try {
        const rpcParams = { force_cancel: false };
        if (active) {
          credBuf = this._store.getAccountCredential(active.id);
          if (credBuf && credBuf.length > 0) {
            rpcParams.credentials_base64 = credBuf.toString('base64');
          }
        }
        const reply = await this._supervisor.sendControl('config.reset_proxy', rpcParams);
        if (!reply || !reply.ok) {
          return this._normalizeWorkerReply(reply);
        }
      } finally {
        if (credBuf) credBuf.fill(0);
      }
    }

    const redacted = await this._store.resetProxyConfig();
    this._supervisor?.emitSyntheticEvent?.('config_changed', {
      reason: 'proxy_reset',
      proxy: redacted,
    });
    return this._ok({ proxy: redacted });
  }

  async dispatchRpc(action, params = {}) {
    const act = typeof action === 'string' ? action.trim() : '';
    const p = isPlainObject(params) ? params : {};

    try {
      switch (act) {
        case 'host.bootstrap': {
          const [serviceStatus, diagnostics] = await Promise.all([
            this._buildServiceStatus(),
            this.getRedactedDiagnostics(),
          ]);
          const settings = this._store.getSettings();
          const wakeLockStatus = this._getWakeLockStatus();
          const pub = this._getPublicListenInfo();
          return this._ok({
            version: this._version,
            serviceStatus,
            accounts: this._store.listAccounts(),
            indexUnreadable: false,
            migrationError: '',
            appSettings: settings,
            proxy: this._store.getRedactedProxyConfig(),
            offlineSession: this._formatOfflineSession(this._store.getOfflineSession()),
            diagnostics,
            hostCapabilities: {
              kind: 'st-server-plugin',
              platformId: this._platformInfo.platformId,
              osLabel: this._platformInfo.osLabel,
              isTermux: Boolean(this._platformInfo.isTermux),
              wakeLockSupported: Boolean(wakeLockStatus.supported),
              supportsTray: false,
              supportsAutoLaunch: false,
              supportsAppUpdater: false,
              supportsOpenDiagnosticsDir: false,
              gatewayListening: pub.listening,
              gatewayError: this._gatewayStartupError,
              engine: this._engineManager.getStatus(),
              keepalive: {
                autoStartService: Boolean(settings.autoStartService),
                lazyWakeEnabled: Boolean(settings.lazyWakeEnabled),
                idleSleepMinutes: Number(settings.idleSleepMinutes ?? 0),
                wakeLockMode: settings.wakeLockMode || 'auto',
                wakeLockStatus,
              },
            },
          });
        }

        case 'service.start': {
          const settings = this._safeGetSettings();
          const gwInfo = this._gateway?.getListenInfo?.();
          if (!gwInfo?.listening && typeof this._gateway?.start === 'function') {
            try {
              await this._gateway.start(settings.listenPort);
              this._gatewayStartupError = null;
            } catch (err) {
              const code = err?.code || 'port_unavailable';
              this._gatewayStartupError = { code, message: err?.message || 'Local listen port is unavailable.' };
              return this._err(code, err?.message || '本地环回网关端口不可用。');
            }
          }
          const res = await this._supervisor.start({ reason: 'manual_start' });
          if (!res || !res.ok) {
            return this._err(res?.error_code || 'worker_start_failed', res?.error || '启动核心服务失败。');
          }
          const pub = this._getPublicListenInfo();
          return this._ok({
            state: res.state || this._supervisor.getState().state,
            listen_port: pub.listenPort,
            base_url: pub.baseUrl,
          });
        }

        case 'service.stop': {
          await this._supervisor.stop({ manual: true, sleeping: false });
          return this._ok({ state: this._supervisor.getState().state });
        }

        case 'service.status': {
          return this._ok(await this._buildServiceStatus());
        }

        case 'service.health_check': {
          const probeNetwork = Boolean(p.probe_network ?? p.probeNetwork ?? false);
          const pub = this._getPublicListenInfo();
          if (this._isWorkerResponsive()) {
            const reply = await this._supervisor.sendControl('service.health_check', {
              probe_network: probeNetwork,
            });
            if (reply?.ok && isPlainObject(reply.result)) {
              return this._ok({
                ...scrubSensitiveData(reply.result),
                local_listener: pub.listening ? 'ok' : 'stopped',
              });
            }
            return this._normalizeWorkerReply(reply);
          }

          const supState = this._supervisor.getState();
          const activeAccount = this._store.getActiveAccount();
          return this._ok({
            service_state: supState.state || 'stopped',
            local_listener: pub.listening ? 'ok' : 'stopped',
            go_core: 'stopped',
            control_channel: 'stopped',
            upstream_network: 'idle',
            active_account_auth: activeAccount ? activeAccount.state || 'saved' : 'empty',
            generation_runtime: 'idle',
            upstream_verified_live: false,
            network_available: true,
            uptime_ms: 0,
            checked_at_ms: Date.now(),
          });
        }

        case 'service.recover': {
          const reason = typeof p.reason === 'string' && p.reason.trim() ? p.reason.trim() : 'manual_recover';
          const forceRebuild = Boolean(p.force_rebuild ?? p.forceRebuild ?? false);
          if (this._isWorkerResponsive()) {
            const reply = await this._supervisor.sendControl('service.recover', {
              reason,
              force_rebuild: forceRebuild,
            });
            return this._normalizeWorkerReply(reply);
          }
          const startRes = await this._supervisor.start({ reason });
          if (!startRes || !startRes.ok) {
            return this._err(startRes?.error_code || 'worker_start_failed', startRes?.error || '恢复服务失败。');
          }
          const pub = this._getPublicListenInfo();
          return this._ok({
            state: startRes.state || this._supervisor.getState().state,
            listen_port: pub.listenPort,
            base_url: pub.baseUrl,
            recovered: true,
          });
        }

        case 'pairing.get': {
          return this._ok({ key: this._store.getPairingKey() });
        }

        case 'pairing.forget': {
          await this._supervisor.stop({ manual: true, sleeping: false });
          await this._store.rotatePairingKey();
          this._supervisor?.emitSyntheticEvent?.('config_changed', { reason: 'pairing_rotated' });
          return this._ok({ forgotten: true });
        }

        case 'offline.sign_in': {
          const expiresAtMs = Date.now() + 24 * 60 * 60 * 1000;
          this._offlineInactiveState = 'cleared';
          const rawStatus = await this._store.setOfflineSession(expiresAtMs);
          if (this._isWorkerResponsive()) {
            await this._supervisor.sendFixtureSession(rawStatus.expires_at_ms);
          }
          const status = this._formatOfflineSession(rawStatus);
          this._supervisor?.emitSyntheticEvent?.('config_changed', {
            reason: 'offline_session_updated',
            offlineSession: status,
          });
          return this._ok(status);
        }

        case 'offline.sign_out': {
          this._offlineInactiveState = 'signed_out';
          const rawStatus = await this._store.setOfflineSession(0);
          if (this._isWorkerResponsive()) {
            await this._supervisor.sendFixtureSession(0);
          }
          const status = this._formatOfflineSession(rawStatus);
          this._supervisor?.emitSyntheticEvent?.('config_changed', {
            reason: 'offline_session_updated',
            offlineSession: status,
          });
          return this._ok(status);
        }

        case 'offline.clear': {
          this._offlineInactiveState = 'cleared';
          const rawStatus = await this._store.setOfflineSession(0);
          if (this._isWorkerResponsive()) {
            await this._supervisor.sendFixtureSession(0);
          }
          const status = this._formatOfflineSession(rawStatus);
          this._supervisor?.emitSyntheticEvent?.('config_changed', {
            reason: 'offline_session_updated',
            offlineSession: status,
          });
          return this._ok(status);
        }

        case 'accounts.list': {
          return this._ok({
            accounts: this._store.listAccounts(),
            indexUnreadable: false,
          });
        }

        case 'accounts.import_text': {
          return await this._handleImportAccountText(p);
        }

        case 'accounts.switch': {
          return await this._handleSwitchAccount(p);
        }

        case 'accounts.rename': {
          const accountId = typeof p.accountId === 'string' ? p.accountId.trim() : '';
          const displayName = typeof p.displayName === 'string' ? p.displayName.trim() : '';
          if (!accountId || !displayName) {
            return this._err('invalid_input', '账户 ID 与新名称不能为空。');
          }
          const renamed = await this._store.renameAccount(accountId, displayName);
          if (!renamed) {
            return this._err('not_found', '未找到指定账户。');
          }
          this._supervisor?.emitSyntheticEvent?.('account_state_changed', {
            account_id: renamed.id,
            display_name: renamed.displayName,
            state: renamed.state,
            device_bound: Boolean(renamed.deviceBound),
            model_count: renamed.modelCount || 0,
          });
          return this._ok(renamed);
        }

        case 'accounts.delete': {
          return await this._handleDeleteAccount(p);
        }

        case 'accounts.clear_all': {
          return await this._handleClearAllAccounts();
        }

        case 'accounts.verify': {
          return await this._handleVerifyAccount(p);
        }

        case 'accounts.refresh': {
          if (!this._isWorkerResponsive()) {
            return this._err('service_not_running', '请先启动服务后再刷新活动账户。');
          }
          return this._normalizeWorkerReply(await this._supervisor.sendControl('account.refresh', {}));
        }

        case 'accounts.clear_cache': {
          if (!this._isWorkerResponsive()) {
            return this._err('service_not_running', '请先启动服务后再清除运行时会话缓存。');
          }
          const accountId = typeof p.accountId === 'string' ? p.accountId : '';
          return this._normalizeWorkerReply(
            await this._supervisor.sendControl('account.clear_cache', { account_id: accountId }),
          );
        }

        case 'models.list': {
          const accountId = typeof p.accountId === 'string' ? p.accountId : '';
          if (!this._isWorkerResponsive()) {
            return this._ok([]);
          }
          return this._normalizeWorkerReply(
            await this._supervisor.sendControl('models.list', { account_id: accountId }),
          );
        }

        case 'models.set_hidden': {
          if (!this._isWorkerResponsive()) {
            return this._err('service_not_running', '请先启动服务后再调整模型可见性。');
          }
          const accountId = typeof p.accountId === 'string' ? p.accountId : '';
          const modelId = typeof p.modelId === 'string' ? p.modelId : '';
          const hidden = Boolean(p.hidden);
          if (!modelId) {
            return this._err('invalid_input', 'modelId 不能为空。');
          }
          return this._normalizeWorkerReply(
            await this._supervisor.sendControl('models.set_hidden', {
              account_id: accountId,
              model_id: modelId,
              hidden,
            }),
          );
        }

        case 'models.reset_states': {
          if (!this._isWorkerResponsive()) {
            return this._err('service_not_running', '请先启动服务后再重置模型状态。');
          }
          const accountId = typeof p.accountId === 'string' ? p.accountId : '';
          const includeHidden = Boolean(p.includeHidden ?? p.include_hidden ?? false);
          return this._normalizeWorkerReply(
            await this._supervisor.sendControl('models.reset_states', {
              account_id: accountId,
              include_hidden: includeHidden,
            }),
          );
        }

        case 'queue.cancel_active': {
          if (!this._isWorkerResponsive()) {
            return this._err('service_not_running', '当前服务未运行，无活动请求可取消。');
          }
          return this._normalizeWorkerReply(await this._supervisor.sendControl('queue.cancel_active', {}));
        }

        case 'history.list': {
          const limit = Number.isInteger(p.limit) && p.limit > 0 ? p.limit : 50;
          if (!this._isWorkerResponsive()) {
            return this._ok([]);
          }
          return this._normalizeWorkerReply(await this._supervisor.sendControl('history.list', { limit }));
        }

        case 'history.clear': {
          if (!this._isWorkerResponsive()) {
            return this._err('service_not_running', '当前服务未运行。');
          }
          return this._normalizeWorkerReply(await this._supervisor.sendControl('history.clear', {}));
        }

        case 'errors.explain': {
          const code = typeof p.code === 'string' ? p.code.trim() : '';
          if (isPluginSpecificErrorCode(code)) {
            return this._ok(explainErrorFallback(code));
          }
          if (this._isWorkerResponsive()) {
            const reply = await this._supervisor.sendControl('errors.explain', { code });
            if (reply?.ok && isPlainObject(reply.result)) {
              return this._ok(reply.result);
            }
          }
          return this._ok(explainErrorFallback(code));
        }

        case 'diagnostics.get': {
          return this._ok(await this.getRedactedDiagnostics());
        }

        case 'diagnostics.save': {
          return this._ok({
            downloadUrl: '/api/plugins/ais-companion/diagnostics/download',
            filename: formatDiagnosticsFilename(),
          });
        }

        case 'config.update_port': {
          const port = parseStrictInt(p.port);
          if (!Number.isInteger(port) || port < 1024 || port > 65535) {
            return this._err('invalid_input', '监听端口必须是 1024 到 65535 之间的整数。');
          }
          const res = await this._gateway.switchPort(port);
          if (!res || !res.ok) {
            return this._err(
              res?.error_code || 'port_unavailable',
              res?.error || '目标端口已被占用或不可用，已保留原监听端口。',
            );
          }
          this._gatewayStartupError = null;
          await this._store.updateSettings({ listenPort: res.port });
          this._supervisor?.emitSyntheticEvent?.('config_changed', {
            reason: 'listen_port_changed',
            listen_port: res.port,
            base_url: res.baseUrl,
            reconfigure_client_hint: Boolean(res.reconfigure_client_hint),
          });
          return this._ok({
            listen_port: res.port,
            base_url: res.baseUrl,
            reconfigure_client_hint: Boolean(res.reconfigure_client_hint),
          });
        }

        case 'config.update_scheduler': {
          const maxQueueSize = parseStrictInt(p.maxQueueSize);
          const queueTimeoutSec = parseStrictInt(p.queueTimeoutSec);
          if (!Number.isInteger(maxQueueSize) || maxQueueSize < 0 || maxQueueSize > 32) {
            return this._err('invalid_input', '队列容量必须是 0 到 32 之间的整数。');
          }
          if (!Number.isInteger(queueTimeoutSec) || queueTimeoutSec < 1 || queueTimeoutSec > 300) {
            return this._err('invalid_input', '排队超时必须是 1 到 300 之间的整数。');
          }

          if (this._isWorkerResponsive()) {
            const reply = await this._supervisor.sendControl('config.update_scheduler', {
              max_queue_size: maxQueueSize,
              queue_timeout_ms: queueTimeoutSec * 1000,
            });
            if (!reply || !reply.ok) {
              return this._normalizeWorkerReply(reply);
            }
            await this._store.updateSettings({
              queueMaxSize: maxQueueSize,
              queueTimeoutSec: queueTimeoutSec,
            });
            this._supervisor?.emitSyntheticEvent?.('config_changed', { reason: 'scheduler_updated' });
            return this._normalizeWorkerReply(reply);
          }

          const saved = await this._store.updateSettings({
            queueMaxSize: maxQueueSize,
            queueTimeoutSec: queueTimeoutSec,
          });
          this._supervisor?.emitSyntheticEvent?.('config_changed', { reason: 'scheduler_updated' });
          return this._ok({
            max_queue_size: saved.queueMaxSize,
            queue_timeout_ms: saved.queueTimeoutSec * 1000,
          });
        }

        case 'config.update_proxy': {
          return await this._handleUpdateProxy(p);
        }

        case 'config.test_proxy': {
          return await this._handleTestProxy(p);
        }

        case 'config.reset_proxy': {
          return await this._handleResetProxy();
        }

        case 'config.update_background': {
          const patch = {
            minimizeToTray: false,
            closeToTray: false,
            autoStartEnabled: false,
          };
          if (p.autoStartService !== undefined) {
            patch.autoStartService = Boolean(p.autoStartService);
          }
          const saved = await this._store.updateSettings(patch);
          this._supervisor?.emitSyntheticEvent?.('config_changed', { reason: 'background_updated' });
          return this._ok(saved);
        }

        case 'config.update_plugin_keepalive': {
          const patch = {};
          if (p.autoStartService !== undefined) patch.autoStartService = p.autoStartService;
          if (p.lazyWakeEnabled !== undefined) patch.lazyWakeEnabled = p.lazyWakeEnabled;
          if (p.idleSleepMinutes !== undefined) patch.idleSleepMinutes = p.idleSleepMinutes;
          if (p.wakeLockMode !== undefined) patch.wakeLockMode = p.wakeLockMode;

          const updated = await this._store.updateSettings(patch);
          if (patch.wakeLockMode !== undefined && typeof this._wakeLock?.setMode === 'function') {
            this._wakeLock.setMode(updated.wakeLockMode);
          }
          this._supervisor?.notifyActivity?.();

          const keepalive = {
            autoStartService: Boolean(updated.autoStartService),
            lazyWakeEnabled: Boolean(updated.lazyWakeEnabled),
            idleSleepMinutes: Number(updated.idleSleepMinutes ?? 0),
            wakeLockMode: updated.wakeLockMode || 'auto',
            wakeLockStatus: this._getWakeLockStatus(),
          };
          this._supervisor?.emitSyntheticEvent?.('config_changed', {
            reason: 'plugin_keepalive_updated',
            keepalive,
          });
          return this._ok(keepalive);
        }

        case 'engine.status': {
          return this._ok(this._engineManager.getStatus());
        }

        case 'engine.rescan': {
          const status = await this._engineManager.rescan();
          this._handleEngineProgress(status);
          return this._ok(status);
        }

        case 'engine.download': {
          if (typeof this._engineManager.downloadEngine !== 'function') {
            return this._err('engine_download_failed', '当前环境不支持引擎下载。');
          }
          const status = await this._engineManager.downloadEngine();
          return this._ok(status);
        }

        case 'engine.cancel_download': {
          const res =
            typeof this._engineManager.cancelDownload === 'function'
              ? this._engineManager.cancelDownload()
              : { cancelled: false };
          return this._ok({
            ...res,
            status: this._engineManager.getStatus(),
          });
        }

        case 'update.status':
        case 'update.config':
        case 'update.check':
        case 'update.download':
        case 'update.cancel': {
          return this._ok(this._getUnsupportedUpdateStatus());
        }

        default: {
          return this._err('not_found', `未知的控制操作：${act}`);
        }
      }
    } catch (err) {
      const code = typeof err?.code === 'string' && err.code ? err.code : 'runtime_error';
      return this._err(code, err?.message || '执行控制操作失败。');
    }
  }

  _killWorkerSync() {
    try {
      const child = this._supervisor?._session?.child;
      if (child && child.exitCode === null) {
        child.kill('SIGKILL');
      }
    } catch {
      // Best-effort synchronous orphan prevention on abrupt process exit.
    }
    try {
      this._wakeLock?.dispose?.();
    } catch {
      // Ignore sync wakeLock cleanup errors.
    }
  }

  async dispose() {
    if (this._disposePromise) {
      return this._disposePromise;
    }
    this._disposed = true;
    this._disposePromise = (async () => {
      // Close any active SSE connections or registered route hooks first.
      for (const hook of Array.from(this._disposeHooks)) {
        try {
          hook();
        } catch {
          // Isolate dispose hook failures.
        }
      }
      this._disposeHooks.clear();

      try {
        this._engineManager?.cancelDownload?.();
      } catch {
        // Ignore cancel errors during shutdown.
      }

      try {
        await this._gateway?.stop?.();
      } catch {
        // Ignore gateway close errors during shutdown.
      }

      try {
        await this._supervisor?.dispose?.();
      } catch {
        // Ignore supervisor dispose errors during shutdown.
      }

      try {
        this._wakeLock?.dispose?.();
      } catch {
        // Ignore wakeLock dispose errors during shutdown.
      }
    })();

    await this._disposePromise;
  }
}
