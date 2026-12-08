import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import { StringDecoder } from 'node:string_decoder';

export const SERVICE_STATES = Object.freeze([
  'not_started',
  'starting',
  'running',
  'network_recovering',
  'runtime_recovering',
  'stopping',
  'stopped',
  'reauth_required',
  'fatal_error',
]);

const VALID_WORKER_STATES = new Set([
  'running',
  'network_recovering',
  'runtime_recovering',
  'reauth_required',
  'fatal_error',
]);

const LIVE_ACTIVE_STATES = new Set([
  'running',
  'network_recovering',
  'runtime_recovering',
]);

const NON_RECOVERABLE_START_ERRORS = new Set([
  'port_unavailable',
  'invalid_settings',
  'proxy_config_error',
  'core_initialization_failed',
]);

const EVENT_BUFFER_LIMIT = 128;
const DEFAULT_BACKOFF_MS = Object.freeze([1000, 3000, 8000]);
const DEFAULT_STABLE_RESET_MS = 300000;
const DEFAULT_STARTUP_TIMEOUT_MS = 20000;
const DEFAULT_SHUTDOWN_TIMEOUT_MS = 5000;
const DEFAULT_CONTROL_TIMEOUT_MS = 30000;
const DEFAULT_VALIDATION_TIMEOUT_MS = 10000;
const MAX_CLI_STDOUT_BYTES = 8192;
const MAX_STDERR_LINE_CHARS = 16384;

function createCodedError(code, message, cause) {
  const err = cause ? new Error(message, { cause }) : new Error(message);
  err.code = code;
  return err;
}

function emptyAccountSnapshot() {
  return {
    state: 'empty',
    model_count: 0,
    online: false,
    device_bound: false,
  };
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseReadyUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1') {
      return null;
    }
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    return { baseUrl: rawUrl, port };
  } catch {
    return null;
  }
}

function normalizeBackoffMs(backoffMs) {
  if (!Array.isArray(backoffMs) || backoffMs.length === 0) {
    return [...DEFAULT_BACKOFF_MS];
  }
  return backoffMs.map((ms) => {
    const n = Number(ms);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 1000;
  });
}

export class WorkerSupervisor extends EventEmitter {
  constructor({
    store,
    engineManager,
    wakeLock = null,
    backoffMs = DEFAULT_BACKOFF_MS,
    stableResetMs = DEFAULT_STABLE_RESET_MS,
    idleSleepMsOverride = null,
    startupTimeoutMs = DEFAULT_STARTUP_TIMEOUT_MS,
    shutdownTimeoutMs = DEFAULT_SHUTDOWN_TIMEOUT_MS,
    spawnFn = spawn,
  } = {}) {
    super();

    if (!store || typeof store !== 'object') {
      throw createCodedError('invalid_input', 'WorkerSupervisor requires a store instance');
    }
    if (!engineManager || typeof engineManager !== 'object') {
      throw createCodedError('invalid_input', 'WorkerSupervisor requires an engineManager instance');
    }

    this._store = store;
    this._engineManager = engineManager;
    this._wakeLock = wakeLock;
    this._backoffMs = normalizeBackoffMs(backoffMs);
    this._stableResetMs =
      typeof stableResetMs === 'number' && Number.isFinite(stableResetMs) && stableResetMs >= 0
        ? stableResetMs
        : DEFAULT_STABLE_RESET_MS;
    this._idleSleepMsOverride = idleSleepMsOverride;
    this._startupTimeoutMs =
      typeof startupTimeoutMs === 'number' && Number.isFinite(startupTimeoutMs) && startupTimeoutMs > 0
        ? startupTimeoutMs
        : DEFAULT_STARTUP_TIMEOUT_MS;
    this._shutdownTimeoutMs =
      typeof shutdownTimeoutMs === 'number' && Number.isFinite(shutdownTimeoutMs) && shutdownTimeoutMs > 0
        ? shutdownTimeoutMs
        : DEFAULT_SHUTDOWN_TIMEOUT_MS;
    this._spawnFn = typeof spawnFn === 'function' ? spawnFn : spawn;

    // 9-state lifecycle tracking
    this._state = 'not_started';
    this._internalBaseUrl = '';
    this._internalPort = 0;
    this._startedAtMs = 0;
    this._sleeping = false;
    this._manuallyStopped = false;
    this._recoveryAttempt = 0;
    this._lastError = '';
    this._lastErrorCode = '';
    this._accountSnapshot = emptyAccountSnapshot();
    this._engine = '';
    this._mode = 'offline-fixture';

    // Child process & control channel state
    this._session = null;
    this._childGen = 0;
    this._lifecycleEpoch = 0;
    this._disposed = false;
    this._inFlightStart = null;
    this._inFlightStop = null;
    this._pendingControls = new Map();
    this._ctrlSeq = 0;
    this._accountEventVersion = 0;
    this._accountWaiters = new Set();

    // Activity & timers
    this._activeRequestCount = 0;
    this._recoveryTimer = null;
    this._idleTimer = null;
    this._stableTimer = null;

    // 128-entry event ring buffer
    this._eventBuffer = [];
    this._latestEventSeq = 0;
    this._droppedEvents = 0;
    this._subscribers = new Set();
  }

  _isWorkerAlive() {
    const s = this._session;
    return Boolean(s && s.child && s.child.exitCode === null && !s.closed);
  }

  _isActiveWorkerRunning() {
    return Boolean(
      LIVE_ACTIVE_STATES.has(this._state) &&
        this._isWorkerAlive() &&
        this._session?.ready &&
        !this._inFlightStop,
    );
  }

  _clearRuntimeSessionState(errorMessage = 'AIS worker service stopped.') {
    this._internalBaseUrl = '';
    this._internalPort = 0;
    this._startedAtMs = 0;
    this._clearIdleTimer();
    this._clearStableTimer();
    this._notifyWakeLock(false);
    this._settleAllPendingControls('service_not_running', errorMessage);
    this._flushAccountWaiters();
  }

  _isControlChannelReady() {
    const s = this._session;
    return Boolean(
      s &&
        s.ready &&
        !s.stopping &&
        !s.closed &&
        s.child &&
        s.child.exitCode === null &&
        s.child.stdin &&
        !s.child.stdin.destroyed &&
        !s.child.stdin.writableEnded,
    );
  }

  _notifyWakeLock(running) {
    if (!this._wakeLock || typeof this._wakeLock.onServiceRunning !== 'function') {
      return;
    }
    try {
      this._wakeLock.onServiceRunning(Boolean(running));
    } catch {
      // Never allow wakeLock errors to break supervisor lifecycle.
    }
  }

  _clearRecoveryTimer() {
    if (this._recoveryTimer !== null) {
      clearTimeout(this._recoveryTimer);
      this._recoveryTimer = null;
    }
  }

  _clearIdleTimer() {
    if (this._idleTimer !== null) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
  }

  _clearStableTimer() {
    if (this._stableTimer !== null) {
      clearTimeout(this._stableTimer);
      this._stableTimer = null;
    }
  }

  _getIdleSleepMs() {
    if (this._idleSleepMsOverride !== null && this._idleSleepMsOverride !== undefined) {
      const n = Number(this._idleSleepMsOverride);
      return Number.isFinite(n) && n > 0 ? n : 0;
    }
    try {
      const settings = this._store.getSettings();
      const mins = Number(settings?.idleSleepMinutes || 0);
      return Number.isFinite(mins) && mins > 0 ? Math.floor(mins * 60_000) : 0;
    } catch {
      return 0;
    }
  }

  _armIdleTimer() {
    this._clearIdleTimer();
    if (this._disposed || this._state !== 'running' || !this._isWorkerAlive()) {
      return;
    }
    if (this._activeRequestCount > 0) {
      return;
    }
    const idleMs = this._getIdleSleepMs();
    if (idleMs <= 0) {
      return;
    }
    this._idleTimer = setTimeout(() => {
      this._idleTimer = null;
      if (this._disposed || this._state !== 'running' || !this._isWorkerAlive()) {
        return;
      }
      if (this._activeRequestCount > 0) {
        return;
      }
      this.stop({ manual: false, sleeping: true }).catch(() => {});
    }, idleMs);
    this._idleTimer.unref?.();
  }

  _armStableTimer() {
    this._clearStableTimer();
    if (this._disposed || this._recoveryAttempt <= 0 || this._state !== 'running' || !this._isWorkerAlive()) {
      return;
    }
    this._stableTimer = setTimeout(() => {
      this._stableTimer = null;
      if (!this._disposed && this._state === 'running' && this._isWorkerAlive()) {
        this._recoveryAttempt = 0;
      }
    }, this._stableResetMs);
    this._stableTimer.unref?.();
  }

  _nextSeq(hintSeq = 0) {
    const candidate =
      Number.isSafeInteger(hintSeq) && hintSeq > this._latestEventSeq
        ? hintSeq
        : this._latestEventSeq + 1;
    this._latestEventSeq = candidate;
    return candidate;
  }

  _dispatchToSubscribers(evt) {
    for (const fn of Array.from(this._subscribers)) {
      try {
        fn(evt);
      } catch {
        // Isolate subscriber exceptions so other subscribers still receive events.
      }
    }
    if (this.listenerCount('event') > 0) {
      try {
        this.emit('event', evt);
      } catch {
        // Isolate EventEmitter listener errors.
      }
    }
  }

  _pushEvent(rawEvent, { isFromWorker = false } = {}) {
    const type = typeof rawEvent?.type === 'string' && rawEvent.type ? rawEvent.type : 'unknown';
    const timestampMs =
      Number.isFinite(rawEvent?.timestamp_ms) && rawEvent.timestamp_ms > 0
        ? Math.floor(rawEvent.timestamp_ms)
        : Date.now();
    const payload = rawEvent?.payload !== undefined ? rawEvent.payload : null;

    if (isFromWorker && type === 'events_overflow') {
      const workerDropped =
        Number.isFinite(payload?.dropped_count) && payload.dropped_count > 0
          ? Math.floor(payload.dropped_count)
          : 1;
      this._droppedEvents += workerDropped;
      const seq = this._nextSeq(rawEvent?.seq);
      const evt = { seq, type, timestamp_ms: timestampMs, payload };
      if (this._eventBuffer.length >= EVENT_BUFFER_LIMIT) {
        this._eventBuffer.shift();
      }
      this._eventBuffer.push(evt);
      this._dispatchToSubscribers(evt);
      return evt;
    }

    if (this._eventBuffer.length >= EVENT_BUFFER_LIMIT) {
      this._eventBuffer.shift();
      this._droppedEvents += 1;
      const overflowSeq = ++this._latestEventSeq;
      const overflowEvt = {
        seq: overflowSeq,
        type: 'events_overflow',
        timestamp_ms: Date.now(),
        payload: {
          dropped_count: 1,
          dropped_events: this._droppedEvents,
          resync_required: true,
          latest_seq: overflowSeq,
        },
      };
      this._dispatchToSubscribers(overflowEvt);
    }

    const seq = this._nextSeq(isFromWorker ? rawEvent?.seq : 0);
    const evt = { seq, type, timestamp_ms: timestampMs, payload };
    this._eventBuffer.push(evt);
    this._dispatchToSubscribers(evt);
    return evt;
  }

  emitSyntheticEvent(type, payload = null) {
    return this._pushEvent(
      {
        type: String(type || ''),
        timestamp_ms: Date.now(),
        payload,
      },
      { isFromWorker: false },
    );
  }

  getBufferedEvents() {
    return this._eventBuffer.map((evt) => ({ ...evt }));
  }

  getEventStreamStatus() {
    return {
      latest_seq: this._latestEventSeq,
      dropped_events: this._droppedEvents,
      resync_required: this._droppedEvents > 0,
    };
  }

  subscribeEvents(fn) {
    if (typeof fn !== 'function') {
      throw createCodedError('invalid_input', 'Event subscriber must be a function');
    }
    this._subscribers.add(fn);
    return () => {
      this._subscribers.delete(fn);
    };
  }

  getState() {
    const alive = this._isWorkerAlive();
    const uptimeMs = alive && this._startedAtMs > 0 ? Math.max(0, Date.now() - this._startedAtMs) : 0;
    return {
      state: this._state,
      service_state: this._state,
      internalBaseUrl: this._internalBaseUrl,
      internalPort: this._internalPort,
      uptimeMs,
      sleeping: this._sleeping,
      manuallyStopped: this._manuallyStopped,
      recoveryAttempt: this._recoveryAttempt,
      maxRecoveryAttempts: this._backoffMs.length,
      lastError: this._lastError,
      lastErrorCode: this._lastErrorCode,
      accountSnapshot: this._accountSnapshot ? { ...this._accountSnapshot } : null,
      latestEventSeq: this._latestEventSeq,
      droppedEvents: this._droppedEvents,
      engine: this._engine,
      mode: this._mode,
    };
  }

  _setState(nextState, { emit = true, payload = null } = {}) {
    this._state = nextState;
    if (emit) {
      this.emitSyntheticEvent('service_state_changed', {
        state: nextState,
        base_url: this._internalBaseUrl,
        listen_port: this._internalPort,
        ...(isPlainObject(payload) ? payload : {}),
      });
    }
  }

  _settleAllPendingControls(errorCode, errorMessage) {
    const pending = Array.from(this._pendingControls.values());
    this._pendingControls.clear();
    for (const entry of pending) {
      if (entry.timer !== null) {
        clearTimeout(entry.timer);
      }
      entry.resolve({
        ok: false,
        error_code: errorCode,
        error: errorMessage,
      });
    }
  }

  _flushAccountWaiters() {
    const waiters = Array.from(this._accountWaiters);
    this._accountWaiters.clear();
    for (const wake of waiters) {
      try {
        wake();
      } catch {
        // Ignore waiter errors.
      }
    }
  }

  _waitForAccountSettled(timeoutMs) {
    if (
      !Number.isFinite(timeoutMs) ||
      timeoutMs <= 0 ||
      this._accountSnapshot?.state !== 'verifying' ||
      !this._isControlChannelReady()
    ) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      let done = false;
      let timer = null;
      const finish = () => {
        if (done) return;
        done = true;
        this._accountWaiters.delete(onUpdate);
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        resolve();
      };
      const onUpdate = () => {
        if (this._accountSnapshot?.state !== 'verifying' || !this._isControlChannelReady()) {
          finish();
        }
      };
      this._accountWaiters.add(onUpdate);
      timer = setTimeout(finish, timeoutMs);
      timer.unref?.();
    });
  }

  _persistAccountMetaFromSnapshot(snap) {
    if (!isPlainObject(snap) || typeof this._store.updateAccountRuntimeMeta !== 'function') {
      return;
    }
    let accountId = typeof snap.account_id === 'string' && snap.account_id ? snap.account_id : '';
    if (!accountId) {
      try {
        accountId = this._store.getActiveAccount()?.id || '';
      } catch {
        accountId = '';
      }
    }
    if (!accountId) {
      return;
    }
    const patch = {};
    if (typeof snap.state === 'string' && snap.state) {
      patch.state = snap.state;
    }
    if (typeof snap.device_bound === 'boolean') {
      patch.deviceBound = snap.device_bound;
    }
    if (Number.isInteger(snap.model_count) && snap.model_count >= 0) {
      patch.modelCount = snap.model_count;
    }
    if (typeof snap.last_error === 'string') {
      patch.lastError = snap.last_error;
    }
    if (Number.isFinite(snap.last_verified_ms) && snap.last_verified_ms >= 0) {
      patch.lastVerifiedAtMs = Math.floor(snap.last_verified_ms);
    }
    if (Number.isFinite(snap.last_used_ms) && snap.last_used_ms >= 0) {
      patch.lastUsedAtMs = Math.floor(snap.last_used_ms);
    }
    if (Object.keys(patch).length === 0) {
      return;
    }
    Promise.resolve(this._store.updateAccountRuntimeMeta(accountId, patch)).catch(() => {
      // Best-effort runtime metadata sync; never crash supervisor on storage error.
    });
  }

  _applyAccountSnapshot(snap, { persist = true } = {}) {
    if (!isPlainObject(snap)) {
      return;
    }
    this._accountSnapshot = {
      ...this._accountSnapshot,
      ...snap,
    };
    const state = String(this._accountSnapshot.state || '');
    const isOnline = Boolean(this._accountSnapshot.online || state === 'online_ready');
    this._accountSnapshot.online = isOnline;
    this._mode = isOnline ? 'online' : 'offline-fixture';

    if (state === 'expired' || state === 'restricted') {
      this._clearRecoveryTimer();
      this._clearStableTimer();
      this._clearIdleTimer();
      const errCode =
        typeof snap.last_error === 'string' && snap.last_error
          ? snap.last_error
          : state === 'expired'
            ? 'account_auth_expired'
            : 'account_restricted';
      this._lastErrorCode = errCode;
      this._lastError = errCode;
      if (this._state !== 'stopping' && this._state !== 'stopped') {
        this._state = 'reauth_required';
      }
    } else if (
      this._state === 'reauth_required' &&
      this._isWorkerAlive() &&
      (state === 'online_ready' || state === 'mock_ready' || state === 'verifying' || state === 'empty')
    ) {
      this._lastError = '';
      this._lastErrorCode = '';
      this._setState('running', { emit: true, payload: { reason: 'account_updated' } });
      this._armStableTimer();
      this._armIdleTimer();
    }

    if (persist) {
      this._persistAccountMetaFromSnapshot(this._accountSnapshot);
    }
    if (state !== 'verifying') {
      this._flushAccountWaiters();
    }
  }

  _handleWorkerControlEvent(parsed) {
    const type = parsed?.type;
    const payload = parsed?.payload;

    if (type === 'account_state_changed' && isPlainObject(payload)) {
      this._accountEventVersion += 1;
      this._applyAccountSnapshot(payload, { persist: true });
    } else if (type === 'service_state_changed' && isPlainObject(payload)) {
      const nextWorkerState = typeof payload.state === 'string' ? payload.state : '';
      if (
        VALID_WORKER_STATES.has(nextWorkerState) &&
        this._state !== 'stopping' &&
        this._state !== 'stopped' &&
        this._isWorkerAlive()
      ) {
        this._state = nextWorkerState;
        if (nextWorkerState === 'reauth_required') {
          this._clearRecoveryTimer();
          this._clearStableTimer();
          this._clearIdleTimer();
          this._lastErrorCode =
            typeof payload.reason === 'string' && payload.reason ? payload.reason : 'reauth_required';
          this._lastError = this._lastErrorCode;
        } else if (nextWorkerState === 'running') {
          this._lastError = '';
          this._lastErrorCode = '';
          this._armStableTimer();
          this._armIdleTimer();
        } else {
          this._clearIdleTimer();
        }
      }
    } else if (type === 'recovery_state_changed' && isPlainObject(payload)) {
      if (payload.state === 'reauth_required' && this._state !== 'stopping' && this._state !== 'stopped') {
        this._clearRecoveryTimer();
        this._clearStableTimer();
        this._clearIdleTimer();
        this._state = 'reauth_required';
        if (typeof payload.last_error === 'string' && payload.last_error) {
          this._lastErrorCode = payload.last_error;
          this._lastError = payload.last_error;
        }
      }
    }

    this._pushEvent(parsed, { isFromWorker: true });
  }

  _handleStdoutLine(session, rawLine) {
    if (session !== this._session) {
      return;
    }
    const line = rawLine.trim();
    if (!line) {
      return;
    }

    if (line.startsWith('ready ')) {
      const urlStr = line.slice('ready '.length).trim();
      const parsed = parseReadyUrl(urlStr);
      if (parsed && session.resolveReady) {
        session.ready = true;
        session.resolveReady(parsed);
      }
      return;
    }

    if (line.startsWith('ctrl_reply ')) {
      let reply;
      try {
        reply = JSON.parse(line.slice('ctrl_reply '.length));
      } catch {
        return;
      }
      if (!isPlainObject(reply)) {
        return;
      }
      const id = typeof reply.id === 'string' ? reply.id : '';
      const pending = this._pendingControls.get(id);
      if (pending) {
        this._pendingControls.delete(id);
        if (pending.timer !== null) {
          clearTimeout(pending.timer);
        }
        if (reply.ok && isPlainObject(reply.result)) {
          if (typeof reply.result.engine === 'string' && reply.result.engine) {
            this._engine = reply.result.engine;
          }
          if (typeof reply.result.mode === 'string' && reply.result.mode) {
            this._mode = reply.result.mode;
          }
        }
        pending.resolve(reply);
      }
      return;
    }

    if (line.startsWith('ctrl_event ')) {
      let evt;
      try {
        evt = JSON.parse(line.slice('ctrl_event '.length));
      } catch {
        return;
      }
      if (isPlainObject(evt)) {
        this._handleWorkerControlEvent(evt);
      }
      return;
    }

    if (line.startsWith('account_status ')) {
      const parts = line.slice('account_status '.length).trim().split(/\s+/);
      if (parts.length >= 1 && parts[0]) {
        const state = parts[0];
        const modelCount = parts.length >= 2 ? Number.parseInt(parts[1], 10) : 0;
        const deviceBound = parts.length >= 3 ? parts[2] === '1' : false;
        this._accountEventVersion += 1;
        this._applyAccountSnapshot(
          {
            state,
            model_count: Number.isInteger(modelCount) && modelCount >= 0 ? modelCount : 0,
            device_bound: deviceBound,
            online: state === 'online_ready',
          },
          { persist: true },
        );
      }
      return;
    }

    if (line.startsWith('diagnostics ')) {
      try {
        const diag = JSON.parse(line.slice('diagnostics '.length));
        if (isPlainObject(diag)) {
          if (typeof diag.engine === 'string' && diag.engine) {
            this._engine = diag.engine;
          }
          if (typeof diag.mode === 'string' && diag.mode) {
            this._mode = diag.mode;
          }
        }
      } catch {
        // Ignore malformed diagnostic snapshot.
      }
    }
  }

  _handleStderrLine(session, rawLine) {
    if (session !== this._session) {
      return;
    }
    const line = rawLine.trim();
    const match = line.match(/^start_error\s+([a-z0-9_:-]+)$/i);
    if (match) {
      session.startErrorCode = match[1].toLowerCase();
    }
  }

  _scheduleRecoveryAfterUnexpectedExit(exitCode, signal, startErrorCode) {
    if (
      this._disposed ||
      this._manuallyStopped ||
      this._sleeping ||
      this._state === 'stopping' ||
      this._state === 'stopped'
    ) {
      return;
    }

    // Strict guard #1: never auto-restart on reauth_required or fatal_error
    if (this._state === 'reauth_required' || this._state === 'fatal_error') {
      return;
    }

    // Strict guard #2: never auto-restart on non-recoverable start_error
    if (startErrorCode && NON_RECOVERABLE_START_ERRORS.has(startErrorCode)) {
      this._lastErrorCode = startErrorCode;
      this._lastError = `Worker failed with non-recoverable error: ${startErrorCode}`;
      this._setState('fatal_error', {
        emit: true,
        payload: { reason: startErrorCode, error_code: startErrorCode },
      });
      return;
    }

    // Strict guard #3: never auto-restart if engine is missing
    const engineStatus = this._engineManager.getStatus();
    if (!engineStatus?.installed || !engineStatus?.binaryPath) {
      this._lastErrorCode = 'engine_not_installed';
      this._lastError = 'AIS engine binary is not installed.';
      this._setState('stopped', {
        emit: true,
        payload: { reason: 'engine_not_installed' },
      });
      return;
    }

    this._recoveryAttempt += 1;
    const maxAttempts = this._backoffMs.length;
    if (this._recoveryAttempt <= maxAttempts) {
      const attempt = this._recoveryAttempt;
      const delayMs = this._backoffMs[attempt - 1];
      this._lastErrorCode = 'worker_exited';
      this._lastError = `Worker exited unexpectedly (code=${exitCode ?? 'null'}, signal=${signal ?? 'none'}); retry ${attempt}/${maxAttempts} in ${delayMs}ms.`;
      this._setState('runtime_recovering', {
        emit: true,
        payload: {
          reason: 'unexpected_exit',
          attempt,
          max_attempts: maxAttempts,
          backoff_ms: delayMs,
        },
      });

      this._clearRecoveryTimer();
      this._recoveryTimer = setTimeout(() => {
        this._recoveryTimer = null;
        if (
          this._disposed ||
          this._manuallyStopped ||
          this._sleeping ||
          this._state !== 'runtime_recovering'
        ) {
          return;
        }
        this._startInternal({ reason: 'runtime_recovery', isRecovery: true }).catch(() => {});
      }, delayMs);
      this._recoveryTimer.unref?.();
    } else {
      this._lastErrorCode = 'fatal_error';
      this._lastError = `Worker crashed repeatedly and exhausted ${maxAttempts} recovery attempts.`;
      this._setState('fatal_error', {
        emit: true,
        payload: {
          reason: 'recovery_exhausted',
          attempt: this._recoveryAttempt,
          max_attempts: maxAttempts,
        },
      });
    }
  }

  _onChildClose(session, exitCode, signal) {
    session.closed = true;
    if (session.resolveClosed) {
      session.resolveClosed();
      session.resolveClosed = null;
    }

    if (session !== this._session) {
      return;
    }

    this._session = null;
    this._clearRuntimeSessionState(
      session.stopping ? 'AIS worker service stopped.' : 'AIS worker exited unexpectedly.',
    );

    if (!session.ready && session.rejectReady) {
      const errCode = session.startErrorCode || 'worker_start_failed';
      session.rejectReady(
        createCodedError(
          errCode,
          `Worker exited before ready (code=${exitCode ?? 'null'}, signal=${signal ?? 'none'}, err=${errCode})`,
        ),
      );
      return;
    }

    if (session.stopping) {
      return;
    }

    this._scheduleRecoveryAfterUnexpectedExit(exitCode, signal, session.startErrorCode);
  }

  async _killChildGracefully(session) {
    if (!session || session.closed || !session.child || session.child.exitCode !== null) {
      return;
    }
    const { child } = session;
    session.stopping = true;

    try {
      if (child.stdin && !child.stdin.destroyed && !child.stdin.writableEnded) {
        child.stdin.end();
      }
    } catch {
      // Ignore stdin close errors on exiting process.
    }

    const totalTimeout = this._shutdownTimeoutMs;
    const termDelay = Math.min(3000, Math.max(50, Math.floor(totalTimeout * 0.6)));

    await new Promise((resolve) => {
      let finished = false;
      let termTimer = null;
      let killTimer = null;
      let fallbackTimer = null;

      const done = () => {
        if (finished) return;
        finished = true;
        if (termTimer !== null) clearTimeout(termTimer);
        if (killTimer !== null) clearTimeout(killTimer);
        if (fallbackTimer !== null) clearTimeout(fallbackTimer);
        resolve();
      };

      if (session.closed || child.exitCode !== null) {
        done();
        return;
      }

      session.closedPromise.then(done, done);

      termTimer = setTimeout(() => {
        termTimer = null;
        if (!session.closed && child.exitCode === null) {
          try {
            child.kill('SIGTERM');
          } catch {
            // Process may already have exited.
          }
        }
      }, termDelay);
      termTimer.unref?.();

      killTimer = setTimeout(() => {
        killTimer = null;
        if (!session.closed && child.exitCode === null) {
          try {
            child.kill('SIGKILL');
          } catch {
            // Process may already have exited.
          }
          fallbackTimer = setTimeout(done, 250);
          fallbackTimer.unref?.();
        }
      }, totalTimeout);
      killTimer.unref?.();
    });
  }

  _writeSensitiveLine(stdin, lineString) {
    const buf = Buffer.from(lineString, 'utf8');
    let zeroed = false;
    const wipe = () => {
      if (zeroed) return;
      zeroed = true;
      stdin.removeListener('close', wipe);
      stdin.removeListener('error', wipe);
      buf.fill(0);
    };
    stdin.once('close', wipe);
    stdin.once('error', wipe);
    try {
      stdin.write(buf, wipe);
    } catch (err) {
      wipe();
      throw err;
    }
  }

  async _resolveEngineBinary() {
    let status = this._engineManager.getStatus();
    if (!status?.installed || !status?.binaryPath) {
      status = await this._engineManager.rescan();
    }
    if (!status?.installed || !status?.binaryPath) {
      throw createCodedError('engine_not_installed', 'AIS engine binary is not installed.');
    }
    return status;
  }

  start(options = {}) {
    return this._startInternal({
      reason: typeof options?.reason === 'string' && options.reason ? options.reason : 'manual_start',
      waitForAccountMs:
        typeof options?.waitForAccountMs === 'number' && Number.isFinite(options.waitForAccountMs)
          ? Math.max(0, options.waitForAccountMs)
          : 0,
      isRecovery: false,
    });
  }

  _startInternal({
    reason = 'manual_start',
    waitForAccountMs = 0,
    isRecovery = false,
    preserveRecoveryAttempt = false,
  } = {}) {
    if (this._disposed) {
      return Promise.resolve({
        ok: false,
        state: 'stopped',
        error_code: 'service_not_running',
        error: 'WorkerSupervisor has been disposed.',
      });
    }

    if (this._inFlightStart) {
      const existing = this._inFlightStart;
      if (waitForAccountMs > 0) {
        return existing.then(async (res) => {
          if (res.ok && this._accountSnapshot?.state === 'verifying') {
            await this._waitForAccountSettled(waitForAccountMs);
          }
          if (!res.ok) {
            return res;
          }
          if (this._disposed || !this._isWorkerAlive()) {
            return {
              ok: false,
              state: this._state,
              error_code: 'service_not_running',
              error: 'Service stopped while waiting for account verification.',
            };
          }
          return {
            ok: true,
            state: this._state,
            internalBaseUrl: this._internalBaseUrl,
            internalPort: this._internalPort,
          };
        });
      }
      return existing;
    }

    if (this._isActiveWorkerRunning()) {
      return Promise.resolve({
        ok: true,
        state: this._state,
        internalBaseUrl: this._internalBaseUrl,
        internalPort: this._internalPort,
      });
    }

    const startEpoch = ++this._lifecycleEpoch;
    const promise = this._doStart({
      reason,
      waitForAccountMs,
      isRecovery,
      preserveRecoveryAttempt: Boolean(isRecovery || preserveRecoveryAttempt),
      startEpoch,
    });
    this._inFlightStart = promise;
    promise.finally(() => {
      if (this._inFlightStart === promise) {
        this._inFlightStart = null;
      }
    });
    return promise;
  }

  async _doStart({ reason, waitForAccountMs, isRecovery, preserveRecoveryAttempt, startEpoch }) {
    // Wait for any prior stop to finish cleanly before spawning a new worker.
    if (this._inFlightStop) {
      await this._inFlightStop;
    }

    if (this._disposed || startEpoch !== this._lifecycleEpoch) {
      return {
        ok: false,
        state: this._state,
        error_code: 'service_not_running',
        error: 'Service start was superseded or cancelled.',
      };
    }

    // If an old child is still alive (e.g. manual restart from reauth_required), close it first.
    if (this._session && this._isWorkerAlive()) {
      const oldSession = this._session;
      this._session = null;
      this._clearRuntimeSessionState('AIS worker service restarting.');
      await this._killChildGracefully(oldSession);
      if (this._disposed || startEpoch !== this._lifecycleEpoch) {
        return {
          ok: false,
          state: this._state,
          error_code: 'service_not_running',
          error: 'Service start was superseded or cancelled.',
        };
      }
    }

    this._clearRecoveryTimer();
    this._clearIdleTimer();
    this._clearStableTimer();

    if (!preserveRecoveryAttempt) {
      this._recoveryAttempt = 0;
    }
    this._manuallyStopped = false;
    this._sleeping = false;
    this._lastError = '';
    this._lastErrorCode = '';

    // Verify engine binary exists (rescan if not currently installed).
    let engineStatus;
    try {
      engineStatus = await this._resolveEngineBinary();
    } catch (err) {
      if (this._disposed || startEpoch !== this._lifecycleEpoch) {
        return {
          ok: false,
          state: this._state,
          error_code: 'service_not_running',
          error: 'Service start was cancelled.',
        };
      }
      this._lastErrorCode = 'engine_not_installed';
      this._lastError = err.message;
      this._setState('stopped', {
        emit: true,
        payload: { reason: 'engine_not_installed' },
      });
      return {
        ok: false,
        state: 'stopped',
        error_code: 'engine_not_installed',
        error: err.message,
      };
    }

    if (this._disposed || startEpoch !== this._lifecycleEpoch) {
      return {
        ok: false,
        state: this._state,
        error_code: 'service_not_running',
        error: 'Service start was cancelled.',
      };
    }

    let startupPayload;
    try {
      const cacheDir = this._store.getCacheDir();
      await fs.promises.mkdir(cacheDir, { recursive: true });

      if (this._disposed || startEpoch !== this._lifecycleEpoch) {
        return {
          ok: false,
          state: this._state,
          error_code: 'service_not_running',
          error: 'Service start was cancelled.',
        };
      }

      const settings = this._store.getSettings();
      const proxyConfig = this._store.getProxyConfig();
      const offlineSession = this._store.getOfflineSession();
      startupPayload = {
        pairingKey: this._store.getPairingKey(),
        listen: '127.0.0.1:0',
        cacheDir,
        proxyConfig,
        maxQueueSize: settings.queueMaxSize,
        queueTimeoutMs: settings.queueTimeoutSec * 1000,
        fixtureSessionExpiry: offlineSession.state === 'active' ? offlineSession.expires_at_ms : 0,
        eventsSubscribe: true,
      };
    } catch (err) {
      if (this._disposed || startEpoch !== this._lifecycleEpoch) {
        return {
          ok: false,
          state: this._state,
          error_code: 'service_not_running',
          error: 'Service start was cancelled.',
        };
      }
      const errCode = typeof err?.code === 'string' && err.code ? err.code : 'worker_start_failed';
      this._lastErrorCode = errCode;
      this._lastError = `Failed preparing worker startup configuration: ${err?.message || err}`;
      this._setState('fatal_error', {
        emit: true,
        payload: { reason: errCode, error_code: errCode },
      });
      return {
        ok: false,
        state: 'fatal_error',
        error_code: errCode,
        error: this._lastError,
      };
    }

    this._setState('starting', { emit: true, payload: { reason } });

    const gen = ++this._childGen;
    let child;
    try {
      child = this._spawnFn(engineStatus.binaryPath, [], {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch (err) {
      this._lastErrorCode = 'worker_start_failed';
      this._lastError = `Failed to spawn worker: ${err.message}`;
      this._setState('fatal_error', {
        emit: true,
        payload: { reason: 'worker_start_failed', error_code: 'worker_start_failed' },
      });
      return {
        ok: false,
        state: 'fatal_error',
        error_code: 'worker_start_failed',
        error: this._lastError,
      };
    }

    let resolveClosed;
    const closedPromise = new Promise((resolve) => {
      resolveClosed = resolve;
    });

    const session = {
      gen,
      child,
      ready: false,
      stopping: false,
      closed: false,
      isRecovery,
      startErrorCode: '',
      resolveReady: null,
      rejectReady: null,
      closedPromise,
      resolveClosed,
    };
    this._session = session;
    this._accountSnapshot = emptyAccountSnapshot();
    this._mode = 'offline-fixture';

    const readyPromise = new Promise((resolve, reject) => {
      session.resolveReady = (info) => {
        session.resolveReady = null;
        session.rejectReady = null;
        resolve(info);
      };
      session.rejectReady = (err) => {
        session.resolveReady = null;
        session.rejectReady = null;
        reject(err);
      };
    });

    if (child.stdin) {
      child.stdin.on('error', () => {
        // Ignore EPIPE when child exits while writing.
      });
    }

    // Stream-safe UTF-8 stdout line reader
    if (child.stdout) {
      const stdoutDecoder = new StringDecoder('utf8');
      let stdoutBuf = '';
      child.stdout.on('data', (chunk) => {
        stdoutBuf += stdoutDecoder.write(chunk);
        let nlIdx = stdoutBuf.indexOf('\n');
        while (nlIdx >= 0) {
          const line = stdoutBuf.slice(0, nlIdx).replace(/\r$/, '');
          stdoutBuf = stdoutBuf.slice(nlIdx + 1);
          this._handleStdoutLine(session, line);
          nlIdx = stdoutBuf.indexOf('\n');
        }
      });
      child.stdout.on('end', () => {
        const tail = (stdoutBuf + stdoutDecoder.end()).replace(/\r$/, '');
        stdoutBuf = '';
        if (tail) {
          this._handleStdoutLine(session, tail);
        }
      });
    }

    // Stream-safe UTF-8 stderr line reader (parses only sanitized start_error code)
    if (child.stderr) {
      const stderrDecoder = new StringDecoder('utf8');
      let stderrBuf = '';
      child.stderr.on('data', (chunk) => {
        stderrBuf += stderrDecoder.write(chunk);
        let nlIdx = stderrBuf.indexOf('\n');
        while (nlIdx >= 0) {
          const line = stderrBuf.slice(0, nlIdx).replace(/\r$/, '');
          stderrBuf = stderrBuf.slice(nlIdx + 1);
          this._handleStderrLine(session, line);
          nlIdx = stderrBuf.indexOf('\n');
        }
        if (stderrBuf.length > MAX_STDERR_LINE_CHARS) {
          stderrBuf = stderrBuf.slice(-MAX_STDERR_LINE_CHARS);
        }
      });
      child.stderr.on('end', () => {
        const tail = (stderrBuf + stderrDecoder.end()).replace(/\r$/, '');
        stderrBuf = '';
        if (tail) {
          this._handleStderrLine(session, tail);
        }
      });
    }

    child.on('error', (err) => {
      if (session.rejectReady) {
        session.rejectReady(
          createCodedError('worker_start_failed', `Worker process error: ${err.message}`, err),
        );
      }
      if (!session.closed) {
        this._onChildClose(session, null, null);
      }
    });

    child.on('close', (code, signal) => {
      if (!session.closed) {
        this._onChildClose(session, code, signal);
      }
    });

    // Write initial JSON settings line using a wiped Buffer (never logged).
    try {
      if (!child.stdin || child.stdin.destroyed) {
        throw createCodedError('worker_start_failed', 'Worker stdin pipe unavailable.');
      }
      this._writeSensitiveLine(child.stdin, `${JSON.stringify(startupPayload)}\n`);
    } catch (err) {
      if (session.rejectReady) {
        session.rejectReady(
          createCodedError('worker_start_failed', `Failed writing startup settings: ${err.message}`, err),
        );
      }
    }

    let startupTimer = null;
    const timeoutPromise = new Promise((_, reject) => {
      startupTimer = setTimeout(() => {
        startupTimer = null;
        reject(
          createCodedError(
            'startup_timeout',
            `AIS worker did not report ready within ${this._startupTimeoutMs}ms.`,
          ),
        );
      }, this._startupTimeoutMs);
      startupTimer.unref?.();
    });

    let readyInfo;
    try {
      readyInfo = await Promise.race([readyPromise, timeoutPromise]);
    } catch (err) {
      if (startupTimer !== null) {
        clearTimeout(startupTimer);
        startupTimer = null;
      }

      const stoppedExternally = session.stopping || this._disposed || startEpoch !== this._lifecycleEpoch;
      if (this._session === session) {
        this._session = null;
        this._clearRuntimeSessionState('AIS worker failed during startup.');
      }
      await this._killChildGracefully(session);

      if (stoppedExternally || this._disposed || startEpoch !== this._lifecycleEpoch) {
        return {
          ok: false,
          state: this._state,
          error_code: 'service_not_running',
          error: 'Service stop requested during startup.',
        };
      }

      const errCode =
        session.startErrorCode ||
        (typeof err?.code === 'string' && err.code) ||
        'worker_start_failed';

      if (isRecovery && !NON_RECOVERABLE_START_ERRORS.has(errCode)) {
        this._scheduleRecoveryAfterUnexpectedExit(child.exitCode, null, errCode);
        return {
          ok: false,
          state: this._state,
          error_code: errCode,
          error: err.message,
        };
      }

      this._lastErrorCode = errCode;
      this._lastError = err?.message || `Worker startup failed (${errCode})`;
      this._setState('fatal_error', {
        emit: true,
        payload: { reason: errCode, error_code: errCode },
      });
      return {
        ok: false,
        state: 'fatal_error',
        error_code: errCode,
        error: this._lastError,
      };
    } finally {
      if (startupTimer !== null) {
        clearTimeout(startupTimer);
        startupTimer = null;
      }
    }

    if (this._disposed || startEpoch !== this._lifecycleEpoch || session !== this._session) {
      if (this._session === session) {
        this._session = null;
        this._clearRuntimeSessionState('Service stopped during startup.');
      }
      await this._killChildGracefully(session);
      return {
        ok: false,
        state: this._state,
        error_code: 'service_not_running',
        error: 'Service stopped during startup.',
      };
    }

    this._internalBaseUrl = readyInfo.baseUrl;
    this._internalPort = readyInfo.port;
    this._startedAtMs = Date.now();
    this._setState('running', {
      emit: true,
      payload: {
        reason,
        base_url: this._internalBaseUrl,
        listen_port: this._internalPort,
      },
    });
    this._notifyWakeLock(true);
    this._armStableTimer();
    this._armIdleTimer();

    // Load active account into worker if configured in EncryptedStore.
    const activeAccount = this._store.getActiveAccount();
    if (activeAccount) {
      await this.syncActiveAccount({ forceCancel: true, _clearIfMissing: false });
      if (
        waitForAccountMs > 0 &&
        this._accountSnapshot?.state === 'verifying' &&
        this._session === session &&
        this._isControlChannelReady()
      ) {
        await this._waitForAccountSettled(waitForAccountMs);
      }
    }

    if (this._disposed || startEpoch !== this._lifecycleEpoch || this._session !== session) {
      return {
        ok: false,
        state: this._state,
        error_code: 'service_not_running',
        error: 'Service stopped before startup completed.',
      };
    }

    return {
      ok: true,
      state: this._state,
      internalBaseUrl: this._internalBaseUrl,
      internalPort: this._internalPort,
    };
  }

  async stop({ manual = true, sleeping = false } = {}) {
    this._clearRecoveryTimer();
    this._clearIdleTimer();
    this._clearStableTimer();

    this._manuallyStopped = Boolean(manual);
    this._sleeping = Boolean(sleeping);
    this._lifecycleEpoch += 1;
    this._inFlightStart = null;

    if (this._inFlightStop) {
      await this._inFlightStop;
      return;
    }

    const doStop = async () => {
      const session = this._session;
      this._session = null;

      if (session) {
        session.stopping = true;
        if (session.rejectReady) {
          session.rejectReady(
            createCodedError('service_not_running', 'Service stopped during startup.'),
          );
        }
      }

      this._settleAllPendingControls('service_not_running', 'AIS worker service stopped.');
      this._flushAccountWaiters();

      const hadActiveState =
        session !== null ||
        this._state === 'starting' ||
        this._state === 'running' ||
        this._state === 'network_recovering' ||
        this._state === 'runtime_recovering' ||
        this._state === 'reauth_required';

      if (hadActiveState && this._state !== 'stopping' && this._state !== 'stopped') {
        this._setState('stopping', {
          emit: true,
          payload: { manual: this._manuallyStopped, sleeping: this._sleeping },
        });
      }

      if (session) {
        await this._killChildGracefully(session);
      }

      this._clearRuntimeSessionState('AIS worker service stopped.');

      if (this._state !== 'stopped') {
        this._setState('stopped', {
          emit: true,
          payload: { manual: this._manuallyStopped, sleeping: this._sleeping },
        });
      }
    };

    const stopPromise = doStop();
    this._inFlightStop = stopPromise;
    try {
      await stopPromise;
    } finally {
      if (this._inFlightStop === stopPromise) {
        this._inFlightStop = null;
      }
    }
  }

  clearReauthGate() {
    if (this._disposed || this._isWorkerAlive() || this._state !== 'reauth_required') {
      return false;
    }
    this._clearRecoveryTimer();
    this._clearIdleTimer();
    this._clearStableTimer();
    this._lastError = '';
    this._lastErrorCode = '';
    this._manuallyStopped = false;
    this._sleeping = false;
    this._accountSnapshot = emptyAccountSnapshot();
    this._mode = 'offline-fixture';
    this._setState('stopped', {
      emit: true,
      payload: { reason: 'credentials_updated' },
    });
    return true;
  }

  async ensureRunning({ allowFromManualStop = false, waitForAccountMs = 0 } = {}) {
    if (this._disposed) {
      return {
        ok: false,
        state: 'stopped',
        error_code: 'service_not_running',
        error: 'WorkerSupervisor has been disposed.',
      };
    }

    if (this._isActiveWorkerRunning()) {
      return {
        ok: true,
        state: this._state,
        internalBaseUrl: this._internalBaseUrl,
        internalPort: this._internalPort,
      };
    }

    if (this._state === 'reauth_required') {
      return {
        ok: false,
        state: 'reauth_required',
        error_code: 'reauth_required',
        error: 'Active account requires re-authentication before service can run.',
      };
    }

    if (this._state === 'fatal_error') {
      return {
        ok: false,
        state: 'fatal_error',
        error_code: 'fatal_error',
        error: this._lastError || 'Worker entered fatal_error state; manual restart required.',
      };
    }

    if (this._manuallyStopped && !allowFromManualStop) {
      return {
        ok: false,
        state: 'stopped',
        error_code: 'service_not_running',
        error: 'Service was manually stopped.',
      };
    }

    const wakingFromRecovery = this._state === 'runtime_recovering' && !this._isWorkerAlive();
    const res = await this._startInternal({
      reason: wakingFromRecovery
        ? 'lazy_wake_recovery'
        : this._sleeping
          ? 'lazy_wake_sleep'
          : 'lazy_wake',
      waitForAccountMs,
      isRecovery: wakingFromRecovery,
      preserveRecoveryAttempt: wakingFromRecovery,
    });

    const liveState = res.ok ? this._state : res.state;
    if (liveState === 'reauth_required') {
      return {
        ok: false,
        state: 'reauth_required',
        error_code: 'reauth_required',
        error: 'Active account requires re-authentication before service can run.',
      };
    }
    if (liveState === 'fatal_error') {
      return {
        ok: false,
        state: 'fatal_error',
        error_code: 'fatal_error',
        error:
          (!res.ok && res.error) ||
          this._lastError ||
          'Worker entered fatal_error state; manual restart required.',
      };
    }
    return res;
  }

  async sendControl(method, params = {}, timeoutMs = DEFAULT_CONTROL_TIMEOUT_MS) {
    if (
      !this._isControlChannelReady() ||
      this._state === 'stopping' ||
      this._state === 'stopped' ||
      this._state === 'fatal_error'
    ) {
      return {
        ok: false,
        error_code: 'service_not_running',
        error: 'AIS worker service is not running.',
      };
    }

    const session = this._session;
    const id = `c${++this._ctrlSeq}`;
    const safeTimeoutMs =
      typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? timeoutMs
        : DEFAULT_CONTROL_TIMEOUT_MS;

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (this._pendingControls.delete(id)) {
          resolve({
            ok: false,
            error_code: 'request_timeout',
            error: `Control RPC '${method}' timed out after ${safeTimeoutMs}ms.`,
          });
        }
      }, safeTimeoutMs);
      timer.unref?.();

      this._pendingControls.set(id, { resolve, timer });

      try {
        const line = `ctrl ${JSON.stringify({ id, method, params: params ?? {} })}\n`;
        this._writeSensitiveLine(session.child.stdin, line);
      } catch (err) {
        if (this._pendingControls.delete(id)) {
          clearTimeout(timer);
          resolve({
            ok: false,
            error_code: 'service_not_running',
            error: `Failed to write control RPC: ${err.message}`,
          });
        }
      }
    });
  }

  async sendFixtureSession(expiresAtMs) {
    if (!this._isControlChannelReady()) {
      return {
        ok: false,
        error_code: 'service_not_running',
        error: 'AIS worker service is not running.',
      };
    }
    const exp = Number.isFinite(expiresAtMs) && expiresAtMs > 0 ? Math.floor(expiresAtMs) : 0;
    try {
      this._session.child.stdin.write(`fixture_session ${exp}\n`);
      return { ok: true, expires_at_ms: exp };
    } catch (err) {
      return {
        ok: false,
        error_code: 'service_not_running',
        error: `Failed to write fixture_session: ${err.message}`,
      };
    }
  }

  async _runCliValidator(flag, stdinBuffer, { zeroInputAfterWrite = false } = {}) {
    const engineStatus = await this._resolveEngineBinary();

    return new Promise((resolve, reject) => {
      let child;
      try {
        child = this._spawnFn(engineStatus.binaryPath, [flag], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });
      } catch (err) {
        if (zeroInputAfterWrite && Buffer.isBuffer(stdinBuffer)) {
          stdinBuffer.fill(0);
        }
        reject(createCodedError('validation_failed', `Failed to spawn validator: ${err.message}`, err));
        return;
      }

      let settled = false;
      let killFallbackTimer = null;
      const chunks = [];
      let totalBytes = 0;

      let inputZeroed = false;
      const wipeInput = () => {
        if (!inputZeroed && zeroInputAfterWrite && Buffer.isBuffer(stdinBuffer)) {
          inputZeroed = true;
          stdinBuffer.fill(0);
        }
      };

      const cleanup = () => {
        wipeInput();
        if (timeoutTimer !== null) {
          clearTimeout(timeoutTimer);
          timeoutTimer = null;
        }
        if (killFallbackTimer !== null) {
          clearTimeout(killFallbackTimer);
          killFallbackTimer = null;
        }
      };

      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        cleanup();
        fn(value);
      };

      let timeoutTimer = setTimeout(() => {
        timeoutTimer = null;
        try {
          child.kill('SIGTERM');
        } catch {
          // Ignore kill errors.
        }
        killFallbackTimer = setTimeout(() => {
          killFallbackTimer = null;
          try {
            child.kill('SIGKILL');
          } catch {
            // Ignore kill errors.
          }
        }, 250);
        killFallbackTimer.unref?.();
        finish(
          reject,
          createCodedError(
            'validation_timeout',
            `Validator ${flag} timed out after ${DEFAULT_VALIDATION_TIMEOUT_MS}ms.`,
          ),
        );
      }, DEFAULT_VALIDATION_TIMEOUT_MS);
      timeoutTimer.unref?.();

      if (child.stdin) {
        child.stdin.on('error', () => {
          // Ignore EPIPE when validator closes early.
        });
      }

      if (child.stdout) {
        child.stdout.on('data', (chunk) => {
          if (totalBytes < MAX_CLI_STDOUT_BYTES) {
            const slice =
              totalBytes + chunk.length > MAX_CLI_STDOUT_BYTES
                ? chunk.subarray(0, MAX_CLI_STDOUT_BYTES - totalBytes)
                : chunk;
            chunks.push(slice);
            totalBytes += slice.length;
          }
        });
      }

      if (child.stderr) {
        child.stderr.resume();
      }

      child.on('error', (err) => {
        finish(
          reject,
          createCodedError('validation_failed', `Validator ${flag} process error: ${err.message}`, err),
        );
      });

      child.on('close', (code) => {
        const out = Buffer.concat(chunks, totalBytes).toString('utf8').trim();
        if (code !== 0 && !out) {
          finish(
            reject,
            createCodedError('validation_failed', `Validator ${flag} exited with code ${code}`),
          );
          return;
        }
        finish(resolve, out);
      });

      try {
        if (child.stdin && !child.stdin.destroyed) {
          if (stdinBuffer && stdinBuffer.length > 0) {
            child.stdin.write(stdinBuffer, wipeInput);
          } else {
            wipeInput();
          }
          child.stdin.end();
        } else {
          wipeInput();
        }
      } catch {
        wipeInput();
      }
    });
  }

  async validateAccountRaw(rawBytes) {
    let payload;
    let shouldZero = false;
    if (Buffer.isBuffer(rawBytes)) {
      payload = rawBytes;
    } else if (rawBytes instanceof Uint8Array) {
      payload = Buffer.from(rawBytes);
      shouldZero = true;
    } else if (typeof rawBytes === 'string') {
      payload = Buffer.from(rawBytes, 'utf8');
      shouldZero = true;
    } else {
      throw createCodedError('invalid_input', 'rawBytes must be a Buffer, Uint8Array, or string');
    }

    const out = await this._runCliValidator('--check-account', payload, {
      zeroInputAfterWrite: shouldZero,
    });
    const parts = out.split(/\s+/).filter(Boolean);
    return {
      state: parts[0] || 'invalid',
      deviceBound: parts[1] === 'bound',
    };
  }

  async validateProxyRaw(proxyCfg) {
    const payloadBuf = Buffer.from(JSON.stringify(proxyCfg ?? {}), 'utf8');
    const out = await this._runCliValidator('--validate-proxy', payloadBuf, {
      zeroInputAfterWrite: true,
    });
    return out === 'ok';
  }

  async syncActiveAccount({ forceCancel = false, _clearIfMissing = true } = {}) {
    if (!this._isControlChannelReady()) {
      return {
        ok: false,
        error_code: 'service_not_running',
        error: 'AIS worker service is not running.',
      };
    }

    const active = this._store.getActiveAccount();
    if (!active) {
      const versionBefore = this._accountEventVersion;
      const res = await this.sendControl('account.clear_active', {
        force_cancel: Boolean(forceCancel),
      });
      if (res.ok && isPlainObject(res.result) && this._accountEventVersion === versionBefore) {
        this._applyAccountSnapshot(res.result, { persist: false });
      }
      return res;
    }

    const credBuf = this._store.getAccountCredential(active.id);
    if (!credBuf || credBuf.length === 0) {
      if (credBuf) credBuf.fill(0);
      if (_clearIfMissing) {
        await this.sendControl('account.clear_active', { force_cancel: Boolean(forceCancel) });
      }
      return {
        ok: false,
        error_code: 'account_not_configured',
        error: 'Active account credentials are missing from vault.',
      };
    }

    let credentialsBase64 = '';
    try {
      credentialsBase64 = credBuf.toString('base64');
    } finally {
      credBuf.fill(0);
    }

    const versionBefore = this._accountEventVersion;
    const res = await this.sendControl('account.set_active', {
      account_id: active.id,
      display_name: active.displayName,
      credentials_base64: credentialsBase64,
      force_cancel: Boolean(forceCancel),
    });

    if (res.ok && isPlainObject(res.result) && this._accountEventVersion === versionBefore) {
      this._applyAccountSnapshot(res.result, { persist: true });
    }
    return res;
  }

  notifyActivity() {
    this._armIdleTimer();
  }

  setActiveRequestCount(count) {
    const n = typeof count === 'number' && Number.isFinite(count) ? Math.max(0, Math.floor(count)) : 0;
    this._activeRequestCount = n;
    if (n > 0) {
      this._clearIdleTimer();
    } else {
      this._armIdleTimer();
    }
  }

  async notifyNetworkChanged(reason = 'gateway_error') {
    if (!this._isControlChannelReady()) {
      return {
        ok: false,
        error_code: 'service_not_running',
        error: 'AIS worker service is not running.',
      };
    }
    return this.sendControl('network.changed', {
      reason: typeof reason === 'string' && reason.trim() ? reason.trim() : 'gateway_error',
    });
  }

  async dispose() {
    this._disposed = true;
    this._clearRecoveryTimer();
    this._clearIdleTimer();
    this._clearStableTimer();
    await this.stop({ manual: true, sleeping: false });
    this._subscribers.clear();
    this.removeAllListeners();
  }
}
