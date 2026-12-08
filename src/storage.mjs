import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export const MAX_ACCOUNT_BYTES = 262144;

export const DEFAULT_SETTINGS = Object.freeze({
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
});

const VAULT_VERSION = 1;
const VAULT_ALG = 'aes-256-gcm';
const VAULT_AAD = Buffer.from('ais-companion-vault-v1', 'utf8');
const SETTINGS_VERSION = 1;

const VALID_WAKE_LOCK_MODES = new Set(['auto', 'always', 'off']);
const VALID_PROXY_MODES = new Set(['system', 'direct', 'http', 'socks5']);
const ASCII_CONTROL_RE = /[\x00-\x1f\x7f]/;
const INVALID_PROXY_HOST_RE = /[\x00-\x1f\x7f\s/@?#[\]\\]/;

function createCodedError(code, message, cause) {
  const err = cause ? new Error(message, { cause }) : new Error(message);
  err.code = code;
  return err;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function defaultProxyNonSensitive() {
  return {
    mode: 'system',
    scheme: '',
    host: '',
    port: 0,
  };
}

function defaultProxyCredentials() {
  return {
    username: '',
    password: '',
  };
}

function cloneAccount(account) {
  return {
    id: account.id,
    displayName: account.displayName,
    createdAtMs: account.createdAtMs,
    lastUsedAtMs: account.lastUsedAtMs,
    lastVerifiedAtMs: account.lastVerifiedAtMs,
    state: account.state,
    deviceBound: account.deviceBound,
    lastError: account.lastError,
    modelCount: account.modelCount,
    active: account.active,
  };
}

async function pathExists(targetPath) {
  try {
    await fs.promises.access(targetPath, fs.constants.F_OK);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

async function ensureDir(dirPath, mode) {
  await fs.promises.mkdir(dirPath, { recursive: true, mode });
  if (process.platform !== 'win32') {
    await fs.promises.chmod(dirPath, mode);
  }
}

async function atomicWriteFile(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  const base = path.basename(filePath);
  const tmpPath = path.join(dir, `${base}.tmp.${crypto.randomBytes(8).toString('hex')}`);
  const data = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;

  try {
    const fh = await fs.promises.open(tmpPath, 'wx', mode);
    try {
      await fh.writeFile(data);
      await fh.sync();
    } finally {
      await fh.close();
    }
    if (process.platform !== 'win32') {
      await fs.promises.chmod(tmpPath, mode);
    }
    await fs.promises.rename(tmpPath, filePath);
  } catch (err) {
    try {
      await fs.promises.unlink(tmpPath);
    } catch {
      // Ignore cleanup failures when temp file was never created or already renamed.
    }
    throw err;
  }
}

function parseMasterKey(rawBuf) {
  const text = rawBuf.toString('utf8').trim();
  if (/^[0-9a-f]{64}$/i.test(text)) {
    return Buffer.from(text, 'hex');
  }
  if (/^[A-Za-z0-9+/]+=*$/.test(text)) {
    const decoded = Buffer.from(text, 'base64');
    if (decoded.length === 32) {
      return decoded;
    }
  }
  if (rawBuf.length === 32) {
    return Buffer.from(rawBuf);
  }
  throw createCodedError('vault_corrupted', 'Master key file is invalid or corrupted');
}

function encryptVaultPayload(masterKey, payload) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(VAULT_ALG, masterKey, iv, { authTagLength: 16 });
  cipher.setAAD(VAULT_AAD);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  let ciphertext;
  try {
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  } finally {
    plaintext.fill(0);
  }
  const tag = cipher.getAuthTag();

  return JSON.stringify(
    {
      v: VAULT_VERSION,
      alg: VAULT_ALG,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    },
    null,
    2,
  );
}

function decryptVaultPayload(masterKey, rawText) {
  let envelope;
  try {
    envelope = JSON.parse(rawText);
  } catch (err) {
    throw createCodedError('vault_corrupted', 'Encrypted vault JSON is malformed', err);
  }

  if (
    !isPlainObject(envelope) ||
    envelope.v !== VAULT_VERSION ||
    envelope.alg !== VAULT_ALG ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.tag !== 'string' ||
    typeof envelope.ciphertext !== 'string'
  ) {
    throw createCodedError('vault_corrupted', 'Encrypted vault envelope structure is invalid');
  }

  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');

  if (iv.length !== 12 || tag.length !== 16) {
    throw createCodedError('vault_corrupted', 'Encrypted vault IV or authentication tag length is invalid');
  }

  let plaintext;
  try {
    const decipher = crypto.createDecipheriv(VAULT_ALG, masterKey, iv, { authTagLength: 16 });
    decipher.setAAD(VAULT_AAD);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw createCodedError('vault_corrupted', 'Encrypted vault authentication or decryption failed', err);
  }

  let parsed;
  try {
    parsed = JSON.parse(plaintext.toString('utf8'));
  } catch (err) {
    throw createCodedError('vault_corrupted', 'Decrypted vault content is not valid JSON', err);
  } finally {
    plaintext.fill(0);
  }

  if (!isPlainObject(parsed)) {
    throw createCodedError('vault_corrupted', 'Decrypted vault payload must be a JSON object');
  }

  return parsed;
}

function validateAndMergeSettings(current, patch) {
  if (!isPlainObject(patch)) {
    throw createCodedError('invalid_input', 'Settings patch must be an object');
  }

  const next = { ...current };

  if (patch.listenPort !== undefined) {
    if (!Number.isInteger(patch.listenPort) || patch.listenPort < 1024 || patch.listenPort > 65535) {
      throw createCodedError('invalid_input', 'listenPort must be an integer between 1024 and 65535');
    }
    next.listenPort = patch.listenPort;
  }

  if (patch.queueMaxSize !== undefined) {
    if (!Number.isInteger(patch.queueMaxSize) || patch.queueMaxSize < 0 || patch.queueMaxSize > 32) {
      throw createCodedError('invalid_input', 'queueMaxSize must be an integer between 0 and 32');
    }
    next.queueMaxSize = patch.queueMaxSize;
  }

  if (patch.queueTimeoutSec !== undefined) {
    if (!Number.isInteger(patch.queueTimeoutSec) || patch.queueTimeoutSec < 1 || patch.queueTimeoutSec > 300) {
      throw createCodedError('invalid_input', 'queueTimeoutSec must be an integer between 1 and 300');
    }
    next.queueTimeoutSec = patch.queueTimeoutSec;
  }

  if (patch.idleSleepMinutes !== undefined) {
    if (!Number.isInteger(patch.idleSleepMinutes) || patch.idleSleepMinutes < 0 || patch.idleSleepMinutes > 1440) {
      throw createCodedError('invalid_input', 'idleSleepMinutes must be an integer between 0 and 1440');
    }
    next.idleSleepMinutes = patch.idleSleepMinutes;
  }

  if (patch.wakeLockMode !== undefined) {
    if (typeof patch.wakeLockMode !== 'string' || !VALID_WAKE_LOCK_MODES.has(patch.wakeLockMode)) {
      throw createCodedError('invalid_input', "wakeLockMode must be one of 'auto', 'always', or 'off'");
    }
    next.wakeLockMode = patch.wakeLockMode;
  }

  const booleanFields = [
    'autoStartService',
    'lazyWakeEnabled',
    'minimizeToTray',
    'closeToTray',
    'autoStartEnabled',
    'autoCheckUpdates',
  ];
  for (const key of booleanFields) {
    if (patch[key] !== undefined) {
      if (typeof patch[key] !== 'boolean') {
        throw createCodedError('invalid_input', `${key} must be a boolean`);
      }
      next[key] = patch[key];
    }
  }

  if (patch.updateChannel !== undefined) {
    if (typeof patch.updateChannel !== 'string' || patch.updateChannel.trim().length === 0) {
      throw createCodedError('invalid_input', 'updateChannel must be a non-empty string');
    }
    next.updateChannel = patch.updateChannel.trim();
  }

  if (patch.updateCheckIntervalHours !== undefined) {
    if (
      !Number.isInteger(patch.updateCheckIntervalHours) ||
      patch.updateCheckIntervalHours < 1 ||
      patch.updateCheckIntervalHours > 720
    ) {
      throw createCodedError('invalid_input', 'updateCheckIntervalHours must be an integer between 1 and 720');
    }
    next.updateCheckIntervalHours = patch.updateCheckIntervalHours;
  }

  return next;
}

function validateAndNormalizeProxy(cfg, existingCreds, preserveExistingCredentials) {
  if (!isPlainObject(cfg)) {
    throw createCodedError('invalid_input', 'Proxy configuration must be an object');
  }

  const mode = String(cfg.mode ?? '').trim().toLowerCase();
  if (!VALID_PROXY_MODES.has(mode)) {
    throw createCodedError('invalid_input', "Proxy mode must be one of 'system', 'direct', 'http', or 'socks5'");
  }

  if (mode === 'system' || mode === 'direct') {
    return {
      nonSensitive: { mode, scheme: '', host: '', port: 0 },
      credentials: { username: '', password: '' },
    };
  }

  let scheme = String(cfg.scheme ?? '').trim().toLowerCase();
  if (mode === 'http') {
    if (scheme === '') scheme = 'http';
    if (scheme !== 'http' && scheme !== 'https') {
      throw createCodedError('invalid_input', "HTTP proxy scheme must be 'http' or 'https'");
    }
  } else if (mode === 'socks5') {
    if (scheme === '') scheme = 'socks5';
    if (scheme !== 'socks5') {
      throw createCodedError('invalid_input', "SOCKS5 proxy scheme must be 'socks5'");
    }
  }

  const rawHost = typeof cfg.host === 'string' ? cfg.host : '';
  if (ASCII_CONTROL_RE.test(rawHost)) {
    throw createCodedError('invalid_input', 'Proxy host must not contain control characters');
  }
  const host = rawHost.trim();
  if (!host || INVALID_PROXY_HOST_RE.test(host)) {
    throw createCodedError('invalid_input', 'Proxy host is empty or contains invalid characters');
  }
  if (host.includes(':') && !net.isIPv6(host)) {
    throw createCodedError('invalid_input', 'Proxy host must not include a port');
  }

  let port;
  if (typeof cfg.port === 'number') {
    port = cfg.port;
  } else if (typeof cfg.port === 'string' && /^\d+$/.test(cfg.port.trim())) {
    port = Number(cfg.port.trim());
  } else {
    throw createCodedError('invalid_input', 'Proxy port must be an integer between 1 and 65535');
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw createCodedError('invalid_input', 'Proxy port must be an integer between 1 and 65535');
  }

  let username = cfg.username === undefined || cfg.username === null ? '' : String(cfg.username);
  let password = cfg.password === undefined || cfg.password === null ? '' : String(cfg.password);
  if (/[\r\n]/.test(username) || /[\r\n]/.test(password)) {
    throw createCodedError('invalid_input', 'Proxy credentials must not contain control characters');
  }

  if (preserveExistingCredentials && username === '' && password === '') {
    username = existingCreds.username;
    password = existingCreds.password;
  }

  return {
    nonSensitive: { mode, scheme, host, port },
    credentials: { username, password },
  };
}

function validateCredentialBuffer(rawBytes) {
  if (!Buffer.isBuffer(rawBytes)) {
    throw createCodedError('invalid_input', 'Account credential payload must be a Buffer');
  }
  if (rawBytes.length < 1 || rawBytes.length > MAX_ACCOUNT_BYTES) {
    throw createCodedError(
      'invalid_input',
      `Account credential size must be between 1 and ${MAX_ACCOUNT_BYTES} bytes`,
    );
  }
}

function normalizeLoadedAccount(entry) {
  if (!isPlainObject(entry) || typeof entry.id !== 'string' || !entry.id.trim()) {
    return null;
  }
  return {
    id: entry.id.trim(),
    displayName: typeof entry.displayName === 'string' && entry.displayName.trim() ? entry.displayName.trim() : entry.id.trim(),
    createdAtMs: Number.isFinite(entry.createdAtMs) && entry.createdAtMs >= 0 ? Math.floor(entry.createdAtMs) : 0,
    lastUsedAtMs: Number.isFinite(entry.lastUsedAtMs) && entry.lastUsedAtMs >= 0 ? Math.floor(entry.lastUsedAtMs) : 0,
    lastVerifiedAtMs: Number.isFinite(entry.lastVerifiedAtMs) && entry.lastVerifiedAtMs >= 0 ? Math.floor(entry.lastVerifiedAtMs) : 0,
    state: typeof entry.state === 'string' && entry.state ? entry.state : 'saved',
    deviceBound: Boolean(entry.deviceBound),
    lastError: typeof entry.lastError === 'string' ? entry.lastError : '',
    modelCount: Number.isInteger(entry.modelCount) && entry.modelCount >= 0 ? entry.modelCount : 0,
    active: Boolean(entry.active),
  };
}

export class EncryptedStore {
  constructor(dataDir) {
    if (typeof dataDir !== 'string' || dataDir.trim().length === 0) {
      throw createCodedError('invalid_input', 'dataDir must be a non-empty string');
    }
    this.dataDir = path.resolve(dataDir);
    this._cacheDir = path.join(this.dataDir, 'cache');
    this._masterKeyPath = path.join(this.dataDir, 'master.key');
    this._vaultPath = path.join(this.dataDir, 'vault.enc.json');
    this._settingsPath = path.join(this.dataDir, 'settings.json');

    this._initialized = false;
    this._masterKey = null;
    this._settings = { ...DEFAULT_SETTINGS };
    this._proxy = defaultProxyNonSensitive();
    this._accounts = [];
    this._offlineSessionExpiresAtMs = 0;
    this._vault = {
      pairingKey: '',
      proxyCredentials: defaultProxyCredentials(),
      accounts: {},
    };
    this._writeQueue = Promise.resolve();
  }

  _ensureInitialized() {
    if (!this._initialized || !this._masterKey) {
      throw createCodedError('store_not_initialized', 'EncryptedStore.init() must be called first');
    }
  }

  _enqueueWrite(fn) {
    const run = this._writeQueue.then(fn, fn);
    this._writeQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async _persistVault() {
    const encoded = encryptVaultPayload(this._masterKey, this._vault);
    await atomicWriteFile(this._vaultPath, encoded, 0o600);
  }

  async _persistSettings() {
    const doc = {
      v: SETTINGS_VERSION,
      settings: { ...this._settings },
      proxy: {
        mode: this._proxy.mode,
        scheme: this._proxy.scheme,
        host: this._proxy.host,
        port: this._proxy.port,
      },
      accounts: this._accounts.map(cloneAccount),
      offlineSessionExpiresAtMs: this._offlineSessionExpiresAtMs,
    };
    await atomicWriteFile(this._settingsPath, JSON.stringify(doc, null, 2), 0o600);
  }

  _snapshotState() {
    return {
      settings: { ...this._settings },
      proxy: { ...this._proxy },
      accounts: this._accounts.map(cloneAccount),
      offlineSessionExpiresAtMs: this._offlineSessionExpiresAtMs,
      vault: {
        pairingKey: this._vault.pairingKey,
        proxyCredentials: { ...this._vault.proxyCredentials },
        accounts: { ...this._vault.accounts },
      },
    };
  }

  _restoreState(snapshot) {
    this._settings = snapshot.settings;
    this._proxy = snapshot.proxy;
    this._accounts = snapshot.accounts;
    this._offlineSessionExpiresAtMs = snapshot.offlineSessionExpiresAtMs;
    this._vault = snapshot.vault;
  }

  async _commitDualWrite(snapshot, { order = 'vault-first' } = {}) {
    const persistFirst = order === 'settings-first'
      ? () => this._persistSettings()
      : () => this._persistVault();
    const persistSecond = order === 'settings-first'
      ? () => this._persistVault()
      : () => this._persistSettings();

    let firstCommitted = false;
    try {
      await persistFirst();
      firstCommitted = true;
      await persistSecond();
    } catch (err) {
      this._restoreState(snapshot);
      if (firstCommitted) {
        try {
          await persistFirst();
        } catch {
          // Best-effort disk rollback of first file failed; rethrow original error.
        }
      }
      throw err;
    }
  }

  async init() {
    await ensureDir(this.dataDir, 0o700);
    await ensureDir(this._cacheDir, 0o700);

    let loadedMasterKey = null;
    try {
      const hasMasterKey = await pathExists(this._masterKeyPath);
      const hasVault = await pathExists(this._vaultPath);
      let needsMasterKeyWrite = false;

      if (hasMasterKey) {
        const rawKey = await fs.promises.readFile(this._masterKeyPath);
        try {
          loadedMasterKey = parseMasterKey(rawKey);
        } finally {
          rawKey.fill(0);
        }
        if (process.platform !== 'win32') {
          await fs.promises.chmod(this._masterKeyPath, 0o600);
        }
      } else if (hasVault) {
        throw createCodedError('vault_corrupted', 'Encrypted vault exists but master.key is missing');
      } else {
        loadedMasterKey = crypto.randomBytes(32);
        needsMasterKeyWrite = true;
      }

      let loadedVault;
      let needsVaultWrite = false;
      if (hasVault) {
        const vaultText = await fs.promises.readFile(this._vaultPath, 'utf8');
        const decrypted = decryptVaultPayload(loadedMasterKey, vaultText);
        if (process.platform !== 'win32') {
          await fs.promises.chmod(this._vaultPath, 0o600);
        }

        let pairingKey = typeof decrypted.pairingKey === 'string' && decrypted.pairingKey.length > 0
          ? decrypted.pairingKey
          : '';
        if (!pairingKey) {
          pairingKey = crypto.randomBytes(32).toString('base64url');
          needsVaultWrite = true;
        }

        const rawProxyCreds = isPlainObject(decrypted.proxyCredentials) ? decrypted.proxyCredentials : {};
        const proxyCredentials = {
          username: typeof rawProxyCreds.username === 'string' ? rawProxyCreds.username : '',
          password: typeof rawProxyCreds.password === 'string' ? rawProxyCreds.password : '',
        };

        const accountsMap = {};
        if (isPlainObject(decrypted.accounts)) {
          for (const [id, b64] of Object.entries(decrypted.accounts)) {
            if (typeof b64 === 'string' && b64.length > 0) {
              accountsMap[id] = b64;
            }
          }
        }

        loadedVault = {
          pairingKey,
          proxyCredentials,
          accounts: accountsMap,
        };
      } else {
        loadedVault = {
          pairingKey: crypto.randomBytes(32).toString('base64url'),
          proxyCredentials: defaultProxyCredentials(),
          accounts: {},
        };
        needsVaultWrite = true;
      }

      const hasSettings = await pathExists(this._settingsPath);
      let loadedSettings;
      let loadedProxy;
      let loadedAccounts;
      let loadedOfflineExp;
      let needsSettingsWrite = false;

      if (hasSettings) {
        const settingsText = await fs.promises.readFile(this._settingsPath, 'utf8');
        let parsed;
        try {
          parsed = JSON.parse(settingsText);
        } catch (err) {
          throw createCodedError('settings_corrupted', 'settings.json is malformed JSON', err);
        }
        if (!isPlainObject(parsed)) {
          throw createCodedError('settings_corrupted', 'settings.json must be a JSON object');
        }

        loadedSettings = isPlainObject(parsed.settings)
          ? validateAndMergeSettings(DEFAULT_SETTINGS, parsed.settings)
          : { ...DEFAULT_SETTINGS };

        if (isPlainObject(parsed.proxy)) {
          const mode = String(parsed.proxy.mode ?? 'system').trim().toLowerCase();
          if (VALID_PROXY_MODES.has(mode)) {
            loadedProxy = {
              mode,
              scheme: typeof parsed.proxy.scheme === 'string' ? parsed.proxy.scheme : '',
              host: typeof parsed.proxy.host === 'string' ? parsed.proxy.host : '',
              port: Number.isInteger(parsed.proxy.port) && parsed.proxy.port >= 0 ? parsed.proxy.port : 0,
            };
          } else {
            loadedProxy = defaultProxyNonSensitive();
          }
        } else {
          loadedProxy = defaultProxyNonSensitive();
        }

        loadedAccounts = [];
        if (Array.isArray(parsed.accounts)) {
          for (const entry of parsed.accounts) {
            const normalized = normalizeLoadedAccount(entry);
            if (normalized) {
              loadedAccounts.push(normalized);
            }
          }
        }
        // Enforce at most one active account invariant on reload.
        let seenActive = false;
        for (const acct of loadedAccounts) {
          if (acct.active) {
            if (seenActive) {
              acct.active = false;
            } else {
              seenActive = true;
            }
          }
        }

        const exp = parsed.offlineSessionExpiresAtMs;
        loadedOfflineExp = Number.isFinite(exp) && exp > 0 ? Math.floor(exp) : 0;
      } else {
        loadedSettings = { ...DEFAULT_SETTINGS };
        loadedProxy = defaultProxyNonSensitive();
        loadedAccounts = [];
        loadedOfflineExp = 0;
        needsSettingsWrite = true;
      }

      if (needsMasterKeyWrite) {
        await atomicWriteFile(this._masterKeyPath, loadedMasterKey.toString('base64'), 0o600);
      }
      if (needsVaultWrite) {
        await atomicWriteFile(this._vaultPath, encryptVaultPayload(loadedMasterKey, loadedVault), 0o600);
      }
      if (needsSettingsWrite) {
        const doc = {
          v: SETTINGS_VERSION,
          settings: { ...loadedSettings },
          proxy: {
            mode: loadedProxy.mode,
            scheme: loadedProxy.scheme,
            host: loadedProxy.host,
            port: loadedProxy.port,
          },
          accounts: loadedAccounts.map(cloneAccount),
          offlineSessionExpiresAtMs: loadedOfflineExp,
        };
        await atomicWriteFile(this._settingsPath, JSON.stringify(doc, null, 2), 0o600);
      }

      if (this._masterKey && this._masterKey !== loadedMasterKey) {
        this._masterKey.fill(0);
      }
      this._masterKey = loadedMasterKey;
      loadedMasterKey = null;
      this._vault = loadedVault;
      this._settings = loadedSettings;
      this._proxy = loadedProxy;
      this._accounts = loadedAccounts;
      this._offlineSessionExpiresAtMs = loadedOfflineExp;
      this._initialized = true;
    } catch (err) {
      if (Buffer.isBuffer(loadedMasterKey)) {
        loadedMasterKey.fill(0);
      }
      throw err;
    }
  }

  getCacheDir() {
    return this._cacheDir;
  }

  getPairingKey() {
    this._ensureInitialized();
    return this._vault.pairingKey;
  }

  async rotatePairingKey() {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const snapshot = this._snapshotState();
      try {
        const nextKey = crypto.randomBytes(32).toString('base64url');
        this._vault.pairingKey = nextKey;
        await this._persistVault();
        return nextKey;
      } catch (err) {
        this._restoreState(snapshot);
        throw err;
      }
    });
  }

  getSettings() {
    this._ensureInitialized();
    return { ...this._settings };
  }

  async updateSettings(patch) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const nextSettings = validateAndMergeSettings(this._settings, patch);
      const snapshot = this._snapshotState();
      try {
        this._settings = nextSettings;
        await this._persistSettings();
        return { ...this._settings };
      } catch (err) {
        this._restoreState(snapshot);
        throw err;
      }
    });
  }

  getProxyConfig() {
    this._ensureInitialized();
    return {
      mode: this._proxy.mode,
      scheme: this._proxy.scheme,
      host: this._proxy.host,
      port: this._proxy.port,
      username: this._vault.proxyCredentials.username,
      password: this._vault.proxyCredentials.password,
    };
  }

  getRedactedProxyConfig() {
    this._ensureInitialized();
    return {
      mode: this._proxy.mode,
      scheme: this._proxy.scheme,
      host: this._proxy.host,
      port: this._proxy.port,
      has_auth: Boolean(this._vault.proxyCredentials.username || this._vault.proxyCredentials.password),
    };
  }

  async updateProxyConfig(cfg, preserveExistingCredentials = false) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const { nonSensitive, credentials } = validateAndNormalizeProxy(
        cfg,
        this._vault.proxyCredentials,
        Boolean(preserveExistingCredentials),
      );
      const snapshot = this._snapshotState();
      this._proxy = nonSensitive;
      this._vault.proxyCredentials = credentials;
      const order = nonSensitive.mode === 'system' || nonSensitive.mode === 'direct'
        ? 'settings-first'
        : 'vault-first';
      await this._commitDualWrite(snapshot, { order });
      return this.getRedactedProxyConfig();
    });
  }

  async resetProxyConfig() {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const snapshot = this._snapshotState();
      this._proxy = defaultProxyNonSensitive();
      this._vault.proxyCredentials = defaultProxyCredentials();
      await this._commitDualWrite(snapshot, { order: 'settings-first' });
      return this.getRedactedProxyConfig();
    });
  }

  listAccounts() {
    this._ensureInitialized();
    return this._accounts.map(cloneAccount);
  }

  getActiveAccount() {
    this._ensureInitialized();
    const active = this._accounts.find((a) => a.active);
    return active ? cloneAccount(active) : null;
  }

  getAccountCredential(id) {
    this._ensureInitialized();
    if (typeof id !== 'string' || !id) {
      return null;
    }
    if (!Object.prototype.hasOwnProperty.call(this._vault.accounts, id)) {
      return null;
    }
    return Buffer.from(this._vault.accounts[id], 'base64');
  }

  _generateUniqueAccountId() {
    const existing = new Set(this._accounts.map((a) => a.id));
    for (let i = 0; i < 16; i += 1) {
      const candidate = `acct_${crypto.randomBytes(6).toString('hex')}`;
      if (!existing.has(candidate) && !Object.prototype.hasOwnProperty.call(this._vault.accounts, candidate)) {
        return candidate;
      }
    }
    return `acct_${crypto.randomBytes(6).toString('hex')}`;
  }

  async addAccount(displayName, rawBytes, setActive = true, meta = {}) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      validateCredentialBuffer(rawBytes);
      const safeMeta = isPlainObject(meta) ? meta : {};
      const snapshot = this._snapshotState();
      const id = this._generateUniqueAccountId();
      const trimmedName = typeof displayName === 'string' ? displayName.trim() : '';
      const finalName = trimmedName || `账户 ${this._accounts.length + 1}`;
      const hasActive = this._accounts.some((a) => a.active);
      const shouldActivate = Boolean(setActive) || !hasActive;
      const now = Date.now();

      if (shouldActivate) {
        for (const acct of this._accounts) {
          acct.active = false;
        }
      }

      const record = {
        id,
        displayName: finalName,
        createdAtMs: now,
        lastUsedAtMs: 0,
        lastVerifiedAtMs:
          Number.isFinite(safeMeta.lastVerifiedAtMs) && safeMeta.lastVerifiedAtMs >= 0
            ? Math.floor(safeMeta.lastVerifiedAtMs)
            : 0,
        state: typeof safeMeta.state === 'string' && safeMeta.state ? safeMeta.state : 'saved',
        deviceBound: Boolean(safeMeta.deviceBound),
        lastError: typeof safeMeta.lastError === 'string' ? safeMeta.lastError : '',
        modelCount:
          Number.isInteger(safeMeta.modelCount) && safeMeta.modelCount >= 0 ? safeMeta.modelCount : 0,
        active: shouldActivate,
      };

      this._vault.accounts[id] = rawBytes.toString('base64');
      this._accounts.push(record);
      await this._commitDualWrite(snapshot, { order: 'vault-first' });
      return cloneAccount(record);
    });
  }

  async updateAccountCredentials(id, rawBytes, meta = {}) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      validateCredentialBuffer(rawBytes);
      const target = this._accounts.find((a) => a.id === id);
      if (!target) {
        throw createCodedError('not_found', `Account not found: ${id}`);
      }
      const safeMeta = isPlainObject(meta) ? meta : {};
      const snapshot = this._snapshotState();
      this._vault.accounts[id] = rawBytes.toString('base64');
      target.state = typeof safeMeta.state === 'string' && safeMeta.state ? safeMeta.state : 'saved';
      if (safeMeta.deviceBound !== undefined) {
        target.deviceBound = Boolean(safeMeta.deviceBound);
      }
      target.lastError = typeof safeMeta.lastError === 'string' ? safeMeta.lastError : '';
      if (Number.isFinite(safeMeta.lastVerifiedAtMs) && safeMeta.lastVerifiedAtMs >= 0) {
        target.lastVerifiedAtMs = Math.floor(safeMeta.lastVerifiedAtMs);
      }
      if (Number.isInteger(safeMeta.modelCount) && safeMeta.modelCount >= 0) {
        target.modelCount = safeMeta.modelCount;
      }
      await this._commitDualWrite(snapshot, { order: 'vault-first' });
      return cloneAccount(target);
    });
  }

  async updateAccountRuntimeMeta(id, patch) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      if (!isPlainObject(patch)) {
        throw createCodedError('invalid_input', 'Account metadata patch must be an object');
      }
      const target = this._accounts.find((a) => a.id === id);
      if (!target) {
        return null;
      }
      const snapshot = this._snapshotState();
      try {
        if (patch.state !== undefined) {
          if (typeof patch.state !== 'string') {
            throw createCodedError('invalid_input', 'state must be a string');
          }
          target.state = patch.state;
        }
        if (patch.deviceBound !== undefined) {
          if (typeof patch.deviceBound !== 'boolean') {
            throw createCodedError('invalid_input', 'deviceBound must be a boolean');
          }
          target.deviceBound = patch.deviceBound;
        }
        if (patch.lastError !== undefined) {
          if (typeof patch.lastError !== 'string') {
            throw createCodedError('invalid_input', 'lastError must be a string');
          }
          target.lastError = patch.lastError;
        }
        if (patch.modelCount !== undefined) {
          if (!Number.isInteger(patch.modelCount) || patch.modelCount < 0) {
            throw createCodedError('invalid_input', 'modelCount must be a non-negative integer');
          }
          target.modelCount = patch.modelCount;
        }
        if (patch.lastVerifiedAtMs !== undefined) {
          if (!Number.isFinite(patch.lastVerifiedAtMs) || patch.lastVerifiedAtMs < 0) {
            throw createCodedError('invalid_input', 'lastVerifiedAtMs must be a non-negative number');
          }
          target.lastVerifiedAtMs = Math.floor(patch.lastVerifiedAtMs);
        }
        if (patch.lastUsedAtMs !== undefined) {
          if (!Number.isFinite(patch.lastUsedAtMs) || patch.lastUsedAtMs < 0) {
            throw createCodedError('invalid_input', 'lastUsedAtMs must be a non-negative number');
          }
          target.lastUsedAtMs = Math.floor(patch.lastUsedAtMs);
        }
        await this._persistSettings();
        return cloneAccount(target);
      } catch (err) {
        this._restoreState(snapshot);
        throw err;
      }
    });
  }

  async setActiveAccount(id) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const target = this._accounts.find((a) => a.id === id);
      if (!target) {
        return null;
      }
      const snapshot = this._snapshotState();
      try {
        for (const acct of this._accounts) {
          acct.active = acct.id === id;
        }
        target.lastUsedAtMs = Date.now();
        await this._persistSettings();
        return cloneAccount(target);
      } catch (err) {
        this._restoreState(snapshot);
        throw err;
      }
    });
  }

  async renameAccount(id, displayName) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const trimmed = typeof displayName === 'string' ? displayName.trim() : '';
      if (!trimmed) {
        throw createCodedError('invalid_input', 'Account displayName must be a non-empty string');
      }
      const target = this._accounts.find((a) => a.id === id);
      if (!target) {
        return null;
      }
      const snapshot = this._snapshotState();
      try {
        target.displayName = trimmed;
        await this._persistSettings();
        return cloneAccount(target);
      } catch (err) {
        this._restoreState(snapshot);
        throw err;
      }
    });
  }

  async deleteAccount(id) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const index = this._accounts.findIndex((a) => a.id === id);
      if (index < 0) {
        return false;
      }
      const snapshot = this._snapshotState();
      const [removed] = this._accounts.splice(index, 1);
      delete this._vault.accounts[id];
      if (removed.active && this._accounts.length > 0) {
        this._accounts[0].active = true;
      }
      await this._commitDualWrite(snapshot, { order: 'settings-first' });
      return true;
    });
  }

  async clearAllAccounts() {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      const snapshot = this._snapshotState();
      this._accounts = [];
      this._vault.accounts = {};
      await this._commitDualWrite(snapshot, { order: 'settings-first' });
    });
  }

  getOfflineSession() {
    this._ensureInitialized();
    const exp = this._offlineSessionExpiresAtMs;
    if (!exp || exp <= 0) {
      return { state: 'none', expires_at_ms: 0 };
    }
    if (exp > Date.now()) {
      return { state: 'active', expires_at_ms: exp };
    }
    return { state: 'expired', expires_at_ms: exp };
  }

  async setOfflineSession(expiresAtMs) {
    this._ensureInitialized();
    return this._enqueueWrite(async () => {
      if (typeof expiresAtMs !== 'number' || !Number.isFinite(expiresAtMs) || expiresAtMs < 0) {
        throw createCodedError('invalid_input', 'expiresAtMs must be a non-negative finite number');
      }
      const snapshot = this._snapshotState();
      try {
        this._offlineSessionExpiresAtMs = Math.floor(expiresAtMs);
        await this._persistSettings();
        return this.getOfflineSession();
      } catch (err) {
        this._restoreState(snapshot);
        throw err;
      }
    });
  }
}
