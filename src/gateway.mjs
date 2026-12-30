import crypto from 'node:crypto';
import http from 'node:http';

const MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024; // 32 MiB, matching Go localapi maxBody
const HEALTH_PROBE_TIMEOUT_MS = 1500;
const NETWORK_NOTIFY_DEBOUNCE_MS = 5000;
const WAKE_WAIT_FOR_ACCOUNT_MS = 12000;
const IDLE_CLOSE_FALLBACK_MS = 250;

const LIVE_WORKER_STATES = new Set([
  'running',
  'network_recovering',
  'runtime_recovering',
]);

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'proxy-connection',
]);

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SAFE_ERROR_CODE_RE = /^[a-z0-9_:-]{1,64}$/i;

function isClientGone(req, res) {
  return Boolean(
    req.aborted ||
      res.destroyed ||
      res.closed ||
      res.writableEnded ||
      res.socket?.destroyed,
  );
}

function sanitizeErrorCode(code, fallback = 'service_not_running') {
  return typeof code === 'string' && SAFE_ERROR_CODE_RE.test(code) ? code : fallback;
}

function createCodedError(code, message, cause) {
  const err = cause ? new Error(message, { cause }) : new Error(message);
  err.code = code;
  return err;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validatePort(port, { allowEphemeral = false } = {}) {
  if (allowEphemeral && port === 0) {
    return 0;
  }
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw createCodedError('invalid_input', 'listenPort must be an integer between 1024 and 65535');
  }
  return port;
}

function isAllowedHostHeader(hostHeader, boundPort) {
  if (typeof hostHeader !== 'string' || hostHeader.length === 0 || CONTROL_CHAR_RE.test(hostHeader)) {
    return false;
  }
  const portStr = String(boundPort);
  if (hostHeader === `127.0.0.1:${portStr}`) {
    return true;
  }
  if (hostHeader === `[::1]:${portStr}`) {
    return true;
  }
  return hostHeader.toLowerCase() === `localhost:${portStr}`;
}

function isLoopbackOrigin(origin) {
  if (typeof origin !== 'string' || origin.length === 0 || CONTROL_CHAR_RE.test(origin)) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  if (parsed.username !== '' || parsed.password !== '' || parsed.search !== '' || parsed.hash !== '') {
    return false;
  }
  // Ensure there is no path component or trailing slash in Origin header.
  const afterSchemeIdx = parsed.protocol.length + 2;
  if (origin.indexOf('/', afterSchemeIdx) !== -1) {
    return false;
  }
  const hostname = parsed.hostname.toLowerCase();
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '[::1]' || hostname === '::1';
}

function verifyBearerToken(authHeader, expectedKey) {
  const raw = typeof authHeader === 'string' ? authHeader : '';
  const hasBearer = raw.startsWith('Bearer ');
  const provided = hasBearer ? raw.slice('Bearer '.length) : '';
  const expected = typeof expectedKey === 'string' ? expectedKey : '';

  const providedHash = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const expectedHash = crypto.createHash('sha256').update(expected, 'utf8').digest();
  const digestMatches = crypto.timingSafeEqual(providedHash, expectedHash);

  return hasBearer && provided.length > 0 && expected.length > 0 && digestMatches;
}

function collectConnectionStripSet(headers) {
  const strip = new Set(HOP_BY_HOP_HEADERS);
  const conn = headers?.connection;
  if (typeof conn === 'string' && conn.length > 0) {
    for (const part of conn.split(',')) {
      const name = part.trim().toLowerCase();
      if (name) {
        strip.add(name);
      }
    }
  } else if (Array.isArray(conn)) {
    for (const entry of conn) {
      if (typeof entry !== 'string') continue;
      for (const part of entry.split(',')) {
        const name = part.trim().toLowerCase();
        if (name) {
          strip.add(name);
        }
      }
    }
  }
  return strip;
}

function sendJson(res, statusCode, payloadObj, extraHeaders = null) {
  if (res.writableEnded || res.destroyed || res.closed) {
    return;
  }
  const body = JSON.stringify(payloadObj);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...(extraHeaders || {}),
  };
  if (!res.headersSent) {
    res.writeHead(statusCode, headers);
  }
  res.end(body);
}

function sendOpenAIError(res, statusCode, type, code, message, extraHeaders = null) {
  sendJson(
    res,
    statusCode,
    {
      error: {
        message,
        type,
        code,
      },
    },
    extraHeaders,
  );
}

function sendBodyTooLarge(req, res) {
  if (res.writableEnded || res.destroyed) {
    return;
  }
  const body = JSON.stringify({
    error: {
      message: 'The request exceeds 32 MiB.',
      type: 'invalid_request_error',
      code: 'body_too_large',
    },
  });
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    Connection: 'close',
  };
  if (!res.headersSent) {
    res.writeHead(413, headers);
  }
  res.write(body);

  if (req.complete || req.readableEnded || req.destroyed) {
    res.end();
    return;
  }

  // Drain incoming unread bytes briefly in O(1) memory so the client receives
  // the 413 JSON response cleanly before socket teardown (avoids premature TCP RST).
  const maxDiscardBytes = 32 * 1024 * 1024;
  let discarded = 0;
  let finished = false;
  let timer = null;

  const finish = () => {
    if (finished) return;
    finished = true;
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    req.removeListener('data', onData);
    req.removeListener('end', finish);
    req.removeListener('close', finish);
    req.removeListener('error', finish);
    if (!res.writableEnded && !res.destroyed) {
      res.end();
    }
  };

  const onData = (chunk) => {
    discarded += chunk.length;
    if (discarded > maxDiscardBytes) {
      finish();
    }
  };

  timer = setTimeout(finish, 250);
  timer.unref?.();

  req.on('data', onData);
  req.once('end', finish);
  req.once('close', finish);
  req.once('error', finish);
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const contentLengthRaw = req.headers['content-length'];
    if (typeof contentLengthRaw === 'string' && contentLengthRaw.trim().length > 0) {
      const declared = Number(contentLengthRaw.trim());
      if (Number.isFinite(declared) && declared > maxBytes) {
        reject(createCodedError('body_too_large', 'The request exceeds 32 MiB.'));
        return;
      }
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onError);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        chunks.length = 0;
        fail(createCodedError('body_too_large', 'The request exceeds 32 MiB.'));
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(totalBytes === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, totalBytes));
    };

    const onAborted = () => {
      fail(createCodedError('client_aborted', 'Client aborted request body.'));
    };

    const onError = () => {
      fail(createCodedError('request_read_error', 'Failed reading request body.'));
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('aborted', onAborted);
    req.on('error', onError);
  });
}

function probeWorkerHealth(internalPort, timeoutMs = HEALTH_PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: internalPort,
        method: 'GET',
        path: '/health',
        headers: {
          Host: `127.0.0.1:${internalPort}`,
          Connection: 'close',
        },
        agent: false,
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          finish(null);
          return;
        }
        const chunks = [];
        let total = 0;
        const maxProbeBytes = 64 * 1024;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total <= maxProbeBytes) {
            chunks.push(chunk);
          }
        });
        res.on('end', () => {
          if (total > maxProbeBytes) {
            finish(null);
            return;
          }
          try {
            const parsed = JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
            finish(isPlainObject(parsed) ? parsed : null);
          } catch {
            finish(null);
          }
        });
        res.on('error', () => finish(null));
      },
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finish(null);
    });
    req.on('error', () => finish(null));
    req.end();
  });
}

export class LoopbackGateway {
  constructor({
    store,
    workerSupervisor,
    wakeLock = null,
    engineManager,
    version = '1.2.0',
    platformId = '',
    onListenChanged = null,
  } = {}) {
    if (!store || typeof store !== 'object') {
      throw createCodedError('invalid_input', 'LoopbackGateway requires a store instance');
    }
    if (!workerSupervisor || typeof workerSupervisor !== 'object') {
      throw createCodedError('invalid_input', 'LoopbackGateway requires a workerSupervisor instance');
    }
    if (!engineManager || typeof engineManager !== 'object') {
      throw createCodedError('invalid_input', 'LoopbackGateway requires an engineManager instance');
    }

    this._store = store;
    this._workerSupervisor = workerSupervisor;
    this._wakeLock = wakeLock;
    this._engineManager = engineManager;
    this._version = typeof version === 'string' && version ? version : '1.2.0';
    this._platformId = typeof platformId === 'string' ? platformId : '';
    this._onListenChanged = typeof onListenChanged === 'function' ? onListenChanged : null;

    this._server = null;
    this._serverState = null;
    this._drainingServers = new Set();
    this._listening = false;
    this._port = 0;
    this._baseUrl = '';
    this._activeProxyRequests = 0;
    this._activeProxyHandles = new Set();

    this._inFlightWake = null;
    this._lastNetworkNotifyAtMs = 0;
    this._lifecycleQueue = Promise.resolve();
  }

  _enqueueLifecycle(fn) {
    const run = this._lifecycleQueue.then(fn, fn);
    this._lifecycleQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  _safeGetSettings() {
    try {
      const s = this._store.getSettings();
      return isPlainObject(s) ? s : {};
    } catch {
      return {};
    }
  }

  _safeGetPairingKey() {
    try {
      const k = this._store.getPairingKey();
      return typeof k === 'string' ? k : '';
    } catch {
      return '';
    }
  }

  _safeGetSupervisorState() {
    try {
      const s = this._workerSupervisor.getState();
      return isPlainObject(s) ? s : { state: 'stopped', internalPort: 0 };
    } catch {
      return { state: 'stopped', internalPort: 0 };
    }
  }

  _safeGetEngineStatus() {
    try {
      const s = this._engineManager.getStatus();
      return isPlainObject(s) ? s : { installed: false };
    } catch {
      return { installed: false };
    }
  }

  _maybeNotifyNetworkChanged() {
    if (typeof this._workerSupervisor.notifyNetworkChanged !== 'function') {
      return;
    }
    const now = Date.now();
    if (now - this._lastNetworkNotifyAtMs <= NETWORK_NOTIFY_DEBOUNCE_MS) {
      return;
    }
    this._lastNetworkNotifyAtMs = now;
    try {
      Promise.resolve(this._workerSupervisor.notifyNetworkChanged('gateway_upstream_error')).catch(() => {
        // Fire-and-forget best effort.
      });
    } catch {
      // Ignore synchronous errors from supervisor notification.
    }
  }

  _coalescedEnsureRunning() {
    if (this._inFlightWake) {
      return this._inFlightWake;
    }
    const promise = Promise.resolve()
      .then(() =>
        this._workerSupervisor.ensureRunning({
          allowFromManualStop: false,
          waitForAccountMs: WAKE_WAIT_FOR_ACCOUNT_MS,
        }),
      )
      .finally(() => {
        if (this._inFlightWake === promise) {
          this._inFlightWake = null;
        }
      });
    this._inFlightWake = promise;
    return promise;
  }

  _bindServer(port) {
    return new Promise((resolve, reject) => {
      const serverState = {
        port: 0,
        activeRequests: 0,
      };
      const server = http.createServer((req, res) => {
        serverState.activeRequests += 1;
        let countedDown = false;
        const dec = () => {
          if (countedDown) return;
          countedDown = true;
          serverState.activeRequests = Math.max(0, serverState.activeRequests - 1);
        };
        res.once('finish', dec);
        res.once('close', dec);

        this._handleRequest(req, res, serverState.port).catch(() => {
          if (!res.headersSent && !res.writableEnded && !res.destroyed) {
            sendOpenAIError(res, 500, 'server_error', 'internal_error', 'Internal gateway error.');
          } else if (!res.writableEnded && !res.destroyed) {
            res.destroy();
          }
        });
      });

      // Allow long SSE streams while guarding slow headers and idle sockets.
      server.headersTimeout = 10_000;
      server.keepAliveTimeout = 30_000;
      server.requestTimeout = 0;

      const onError = (err) => {
        server.removeListener('listening', onListening);
        if (err && (err.code === 'EADDRINUSE' || err.code === 'EACCES')) {
          reject(createCodedError('port_unavailable', 'Local listen port is unavailable.', err));
        } else {
          reject(createCodedError('port_unavailable', 'Failed to bind local gateway port.', err));
        }
      };

      const onListening = () => {
        server.removeListener('error', onError);
        const addr = server.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : 0;
        serverState.port = actualPort;
        resolve({ server, serverState, port: actualPort });
      };

      server.once('error', onError);
      server.once('listening', onListening);
      server.listen({ host: '127.0.0.1', port });
    });
  }

  _closeServerGracefully(server, serverState, { forceAll = false } = {}) {
    if (!server) {
      return Promise.resolve();
    }

    const closePromise = new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        this._drainingServers.delete(server);
        resolve();
      };

      this._drainingServers.add(server);
      try {
        server.close(finish);
      } catch {
        finish();
        return;
      }

      if (typeof server.closeIdleConnections === 'function') {
        try {
          server.closeIdleConnections();
        } catch {
          // Ignore closeIdleConnections errors.
        }
      }

      if (forceAll && typeof server.closeAllConnections === 'function') {
        try {
          server.closeAllConnections();
        } catch {
          // Ignore closeAllConnections errors.
        }
      }
    });

    if (forceAll) {
      return closePromise;
    }

    // If old server has active in-flight requests (e.g. SSE), let them drain in background.
    if (serverState && serverState.activeRequests > 0) {
      return Promise.resolve();
    }

    // Otherwise wait briefly for idle server to finish closing, forcing stray raw sockets if needed.
    return new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        if (fallbackTimer !== null) {
          clearTimeout(fallbackTimer);
          fallbackTimer = null;
        }
        resolve();
      };

      closePromise.then(finish, finish);

      let fallbackTimer = setTimeout(() => {
        fallbackTimer = null;
        if (typeof server.closeAllConnections === 'function') {
          try {
            server.closeAllConnections();
          } catch {
            // Ignore errors.
          }
        }
        finish();
      }, IDLE_CLOSE_FALLBACK_MS);
      fallbackTimer.unref?.();
    });
  }

  start(port, options = {}) {
    return this._enqueueLifecycle(async () => {
      const targetPort = validatePort(port, { allowEphemeral: Boolean(options?.allowEphemeral) });

      if (this._listening && this._server) {
        if (targetPort !== 0 && targetPort === this._port) {
          return { port: this._port, baseUrl: this._baseUrl };
        }
        throw createCodedError('already_listening', 'LoopbackGateway is already listening; use switchPort() to change port.');
      }

      const bound = await this._bindServer(targetPort);
      this._server = bound.server;
      this._serverState = bound.serverState;
      this._port = bound.port;
      this._baseUrl = `http://127.0.0.1:${bound.port}/v1`;
      this._listening = true;

      return {
        port: this._port,
        baseUrl: this._baseUrl,
      };
    });
  }

  switchPort(newPort, options = {}) {
    return this._enqueueLifecycle(async () => {
      let targetPort;
      try {
        targetPort = validatePort(newPort, { allowEphemeral: Boolean(options?.allowEphemeral) });
      } catch (err) {
        return {
          ok: false,
          error_code: err.code || 'invalid_input',
          error: err.message || 'listenPort must be an integer between 1024 and 65535',
        };
      }

      if (this._listening && this._server && targetPort !== 0 && targetPort === this._port) {
        return {
          ok: true,
          port: this._port,
          baseUrl: this._baseUrl,
        };
      }

      // Bind the new server FIRST; if it fails, old server stays completely untouched.
      let bound;
      try {
        bound = await this._bindServer(targetPort);
      } catch {
        return {
          ok: false,
          error_code: 'port_unavailable',
          error: 'Local listen port is unavailable.',
        };
      }

      const prevServer = this._server;
      const prevServerState = this._serverState;
      const previousPort = this._port;

      this._server = bound.server;
      this._serverState = bound.serverState;
      this._port = bound.port;
      this._baseUrl = `http://127.0.0.1:${bound.port}/v1`;
      this._listening = true;

      if (prevServer) {
        await this._closeServerGracefully(prevServer, prevServerState, { forceAll: false });
      }

      if (this._onListenChanged) {
        try {
          this._onListenChanged({
            listening: true,
            port: this._port,
            baseUrl: this._baseUrl,
            previousPort,
            reconfigure_client_hint: true,
          });
        } catch {
          // Isolate callback errors.
        }
      }

      return {
        ok: true,
        port: this._port,
        baseUrl: this._baseUrl,
        reconfigure_client_hint: true,
      };
    });
  }

  stop() {
    return this._enqueueLifecycle(async () => {
      const activeServer = this._server;
      const activeServerState = this._serverState;

      this._server = null;
      this._serverState = null;
      this._listening = false;
      this._port = 0;
      this._baseUrl = '';

      // Abort any active proxied streams so upstream requests cancel and WakeLocks release cleanly.
      for (const abortHandle of Array.from(this._activeProxyHandles)) {
        try {
          abortHandle();
        } catch {
          // Ignore individual abort errors.
        }
      }
      this._activeProxyHandles.clear();

      const closeTasks = [];
      if (activeServer) {
        closeTasks.push(this._closeServerGracefully(activeServer, activeServerState, { forceAll: true }));
      }
      for (const draining of Array.from(this._drainingServers)) {
        if (draining !== activeServer) {
          closeTasks.push(this._closeServerGracefully(draining, null, { forceAll: true }));
        }
      }
      await Promise.all(closeTasks);
    });
  }

  getListenInfo() {
    return {
      listening: this._listening,
      port: this._port,
      baseUrl: this._baseUrl,
      activeProxyRequests: this._activeProxyRequests,
    };
  }

  async _handleRequest(req, res, boundPort) {
    // 1. Strict Host header check (before routing, auth, or wake).
    if (!isAllowedHostHeader(req.headers.host, boundPort)) {
      sendOpenAIError(res, 403, 'invalid_request_error', 'forbidden_host', 'Forbidden host header');
      return;
    }

    const rawUrl = typeof req.url === 'string' ? req.url : '';
    if (!rawUrl.startsWith('/') || CONTROL_CHAR_RE.test(rawUrl)) {
      sendOpenAIError(res, 404, 'invalid_request_error', 'not_found', 'Not found');
      return;
    }

    const qIdx = rawUrl.indexOf('?');
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const method = (req.method || '').toUpperCase();

    // 2. Allowed routes ONLY
    if (pathname === '/health') {
      await this._handleHealth(req, res, method, boundPort);
      return;
    }

    const isAllowedApiRoute =
      (method === 'GET' && pathname === '/v1/models') ||
      (method === 'POST' && pathname === '/v1/chat/completions') ||
      (method === 'GET' && pathname === '/v1/diagnostics');

    if (!isAllowedApiRoute) {
      sendOpenAIError(res, 404, 'invalid_request_error', 'not_found', 'Not found');
      return;
    }

    await this._handleAuthorizedApi(req, res, method, pathname, rawUrl);
  }

  async _handleHealth(req, res, method, boundPort) {
    const originHeader = req.headers.origin;
    const hasOrigin = typeof originHeader === 'string' && originHeader.length > 0;
    const baseHeaders = {
      Vary: 'Origin',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    };

    if (hasOrigin) {
      if (!isLoopbackOrigin(originHeader)) {
        res.writeHead(403, baseHeaders);
        res.end();
        return;
      }
      baseHeaders['Access-Control-Allow-Origin'] = originHeader;
    }

    if (method === 'OPTIONS') {
      if (!hasOrigin) {
        res.writeHead(403, baseHeaders);
        res.end();
        return;
      }
      const reqMethod = req.headers['access-control-request-method'];
      if (typeof reqMethod === 'string' && reqMethod.trim().length > 0 && reqMethod.trim().toUpperCase() !== 'GET') {
        res.writeHead(405, {
          ...baseHeaders,
          Allow: 'GET, OPTIONS',
        });
        res.end();
        return;
      }
      res.writeHead(204, {
        ...baseHeaders,
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
      });
      res.end();
      return;
    }

    if (method !== 'GET') {
      res.writeHead(405, {
        ...baseHeaders,
        Allow: 'GET, OPTIONS',
      });
      res.end();
      return;
    }

    const supState = this._safeGetSupervisorState();
    const settings = this._safeGetSettings();
    const engineStatus = this._safeGetEngineStatus();

    let workerHealth = null;
    const canProbeWorker =
      Number.isInteger(supState.internalPort) &&
      supState.internalPort > 0 &&
      supState.state !== 'stopped' &&
      supState.state !== 'not_started' &&
      supState.state !== 'stopping';

    if (canProbeWorker) {
      workerHealth = await probeWorkerHealth(supState.internalPort, HEALTH_PROBE_TIMEOUT_MS);
    }

    const workerAlive = Boolean(workerHealth);
    const effectiveState =
      workerAlive && typeof workerHealth.service_state === 'string' && workerHealth.service_state
        ? workerHealth.service_state
        : supState.state || 'not_started';

    const merged = {
      ...(workerAlive ? workerHealth : {}),
      ok: true,
      service: 'ais-companion',
      protocol: 1,
      version: this._version,
      mode:
        workerAlive && typeof workerHealth.mode === 'string' && workerHealth.mode
          ? workerHealth.mode
          : 'offline-fixture',
      engine:
        (workerAlive && typeof workerHealth.engine === 'string' && workerHealth.engine) ||
        supState.engine ||
        'mag-client-spidermonkey-fixture',
      service_state: effectiveState,
      base_url: `http://127.0.0.1:${boundPort}/v1`,
      listen_port: boundPort,
      account_state:
        (workerAlive && typeof workerHealth.account_state === 'string' && workerHealth.account_state) ||
        supState.accountSnapshot?.state ||
        'empty',
      online_models:
        workerAlive && typeof workerHealth.online_models === 'number' ? workerHealth.online_models : 0,
      queue_waiting:
        workerAlive && typeof workerHealth.queue_waiting === 'number' ? workerHealth.queue_waiting : 0,
      queue_capacity:
        workerAlive && typeof workerHealth.queue_capacity === 'number'
          ? workerHealth.queue_capacity
          : settings.queueMaxSize ?? 4,
      host_mode: 'st-server-plugin',
      platform_id: this._platformId,
      worker_alive: workerAlive,
      sleeping: Boolean(supState.sleeping),
      lazy_wake_enabled: Boolean(settings.lazyWakeEnabled),
      engine_ready: Boolean(engineStatus?.installed),
    };

    sendJson(res, 200, merged, baseHeaders);
  }

  _sendWakeFailure(res, wakeRes) {
    const state = wakeRes?.state || '';
    const errCode = sanitizeErrorCode(
      wakeRes?.error_code,
      state === 'reauth_required'
        ? 'reauth_required'
        : state === 'fatal_error'
          ? 'fatal_error'
          : 'service_not_running',
    );

    if (state === 'reauth_required' || errCode === 'reauth_required') {
      sendOpenAIError(
        res,
        401,
        'authentication_error',
        'reauth_required',
        'Active account requires re-authentication before service can handle requests.',
      );
      return;
    }

    if (state === 'fatal_error' || errCode === 'fatal_error') {
      sendOpenAIError(
        res,
        500,
        'server_error',
        'fatal_error',
        'AIS worker service encountered a fatal error; manual restart is required.',
      );
      return;
    }

    if (errCode === 'engine_not_installed') {
      sendOpenAIError(
        res,
        503,
        'service_unavailable',
        'engine_not_installed',
        'AIS engine binary is not installed.',
      );
      return;
    }

    sendOpenAIError(
      res,
      503,
      'service_unavailable',
      errCode,
      'AIS worker service is currently unavailable.',
    );
  }

  async _handleAuthorizedApi(req, res, method, pathname, rawUrl) {
    // Step A (Auth FIRST — Review Focus #2): NEVER wake worker or acquire WakeLock on auth failure.
    const hasOrigin = typeof req.headers.origin === 'string' && req.headers.origin.length > 0;
    const expectedKey = this._safeGetPairingKey();
    const authOk = !hasOrigin && verifyBearerToken(req.headers.authorization, expectedKey);

    if (!authOk) {
      sendOpenAIError(
        res,
        401,
        'authentication_error',
        'unauthorized',
        'Invalid or missing pairing key.',
        { 'WWW-Authenticate': 'Bearer' },
      );
      return;
    }

    // Step B (Fast state checks before body read / wake)
    const supState = this._safeGetSupervisorState();
    const settings = this._safeGetSettings();
    const engineStatus = this._safeGetEngineStatus();

    if (supState.state === 'reauth_required') {
      sendOpenAIError(
        res,
        401,
        'authentication_error',
        'reauth_required',
        'Active account requires re-authentication before service can handle requests.',
      );
      return;
    }

    if (supState.state === 'fatal_error') {
      sendOpenAIError(
        res,
        500,
        'server_error',
        'fatal_error',
        'AIS worker service encountered a fatal error; manual restart is required.',
      );
      return;
    }

    let isWorkerLive =
      LIVE_WORKER_STATES.has(supState.state) &&
      Number.isInteger(supState.internalPort) &&
      supState.internalPort > 0;

    if (!isWorkerLive) {
      if (!engineStatus?.installed) {
        sendOpenAIError(
          res,
          503,
          'service_unavailable',
          'engine_not_installed',
          'AIS engine binary is not installed.',
        );
        return;
      }
      if (supState.manuallyStopped) {
        sendOpenAIError(
          res,
          503,
          'service_unavailable',
          'service_not_running',
          'AIS worker service is stopped.',
        );
        return;
      }
      if (!settings.lazyWakeEnabled) {
        sendOpenAIError(
          res,
          503,
          'service_unavailable',
          'service_not_running',
          'AIS worker service is not running.',
        );
        return;
      }
    }

    // Buffer bounded request body (up to 32 MiB) so 1-time ECONNREFUSED retry can replay verbatim.
    let bodyBuf = Buffer.alloc(0);
    if (method === 'POST') {
      try {
        bodyBuf = await readRequestBody(req, MAX_REQUEST_BODY_BYTES);
      } catch (err) {
        if (err?.code === 'body_too_large') {
          sendBodyTooLarge(req, res);
          return;
        }
        return;
      }
    }

    if (isClientGone(req, res)) {
      return;
    }

    // Perform Single-Flight lazy wake if worker is not currently live.
    let targetPort = isWorkerLive ? supState.internalPort : 0;
    if (!isWorkerLive) {
      let wakeRes;
      try {
        wakeRes = await this._coalescedEnsureRunning();
      } catch {
        wakeRes = { ok: false, error_code: 'service_not_running' };
      }

      if (isClientGone(req, res)) {
        return;
      }

      if (!wakeRes || !wakeRes.ok) {
        this._sendWakeFailure(res, wakeRes);
        return;
      }

      const freshState = this._safeGetSupervisorState();
      targetPort =
        Number.isInteger(wakeRes.internalPort) && wakeRes.internalPort > 0
          ? wakeRes.internalPort
          : freshState.internalPort;

      if (!Number.isInteger(targetPort) || targetPort <= 0) {
        sendOpenAIError(
          res,
          503,
          'service_unavailable',
          'service_not_running',
          'AIS worker service is not ready.',
        );
        return;
      }
    }

    // Step C + D: Request tracking, WakeLock, zero-buffer SSE streaming proxy, abort propagation, 1-time retry.
    const proxyOpts = {
      method,
      pathname,
      rawUrl,
      bodyBuf,
      initialPort: targetPort,
    };
    bodyBuf = null;
    await this._proxyToWorker(req, res, proxyOpts);
  }

  _proxyToWorker(req, res, proxyOpts) {
    const { method, pathname, rawUrl, initialPort } = proxyOpts;
    let pendingBody = proxyOpts.bodyBuf;
    proxyOpts.bodyBuf = null;
    return new Promise((resolve) => {
      // Step C: Request Tracking & WakeLock
      this._activeProxyRequests += 1;
      try {
        this._workerSupervisor.setActiveRequestCount?.(this._activeProxyRequests);
      } catch {
        // Ignore tracking errors.
      }
      try {
        this._workerSupervisor.notifyActivity?.();
      } catch {
        // Ignore activity errors.
      }

      let releaseWake = null;
      if (pathname === '/v1/chat/completions' && typeof this._wakeLock?.beginRequest === 'function') {
        try {
          releaseWake = this._wakeLock.beginRequest();
        } catch {
          releaseWake = null;
        }
      }

      let cleanedUp = false;
      let clientAborted = false;
      let headersReceived = false;
      let currentUpstreamReq = null;
      let currentUpstreamRes = null;

      const destroyUpstream = () => {
        if (currentUpstreamRes) {
          const uRes = currentUpstreamRes;
          currentUpstreamRes = null;
          try {
            uRes.unpipe(res);
          } catch {
            // Ignore unpipe errors.
          }
          try {
            uRes.destroy();
          } catch {
            // Ignore destroy errors.
          }
        }
        if (currentUpstreamReq) {
          const uReq = currentUpstreamReq;
          currentUpstreamReq = null;
          try {
            uReq.destroy();
          } catch {
            // Ignore destroy errors.
          }
        }
      };

      const cleanup = () => {
        if (cleanedUp) {
          return;
        }
        cleanedUp = true;
        pendingBody = null;

        this._activeProxyHandles.delete(onClientAbort);
        req.removeListener('aborted', onClientAbort);
        res.removeListener('close', onResClose);
        res.removeListener('finish', onResFinish);
        res.removeListener('error', onResError);

        this._activeProxyRequests = Math.max(0, this._activeProxyRequests - 1);
        try {
          this._workerSupervisor.setActiveRequestCount?.(this._activeProxyRequests);
        } catch {
          // Ignore tracking errors.
        }
        try {
          this._workerSupervisor.notifyActivity?.();
        } catch {
          // Ignore activity errors.
        }
        if (typeof releaseWake === 'function') {
          const fn = releaseWake;
          releaseWake = null;
          try {
            fn();
          } catch {
            // Ignore WakeLock release errors.
          }
        }
        resolve();
      };

      const onClientAbort = () => {
        if (clientAborted) {
          return;
        }
        clientAborted = true;
        destroyUpstream();
        cleanup();
      };

      const onResClose = () => {
        if (!res.writableEnded) {
          onClientAbort();
          return;
        }
        cleanup();
      };

      const onResFinish = () => {
        cleanup();
      };

      const onResError = () => {
        onClientAbort();
      };

      this._activeProxyHandles.add(onClientAbort);
      req.on('aborted', onClientAbort);
      res.on('close', onResClose);
      res.on('finish', onResFinish);
      res.on('error', onResError);

      if (isClientGone(req, res)) {
        onClientAbort();
        return;
      }

      const attemptProxy = (targetPort, attempt) => {
        if (clientAborted || cleanedUp || isClientGone(req, res)) {
          cleanup();
          return;
        }

        const reqStrip = collectConnectionStripSet(req.headers);
        const upstreamHeaders = {};
        for (const [k, v] of Object.entries(req.headers)) {
          const lower = k.toLowerCase();
          if (
            v === undefined ||
            reqStrip.has(lower) ||
            lower === 'host' ||
            lower === 'authorization' ||
            lower === 'origin' ||
            lower === 'cookie' ||
            lower === 'content-length' ||
            lower === 'expect'
          ) {
            continue;
          }
          upstreamHeaders[lower] = v;
        }
        upstreamHeaders.host = `127.0.0.1:${targetPort}`;
        upstreamHeaders.authorization = `Bearer ${this._safeGetPairingKey()}`;
        upstreamHeaders.connection = 'close';
        if (method === 'POST' || (pendingBody && pendingBody.length > 0)) {
          upstreamHeaders['content-length'] = String(pendingBody ? pendingBody.length : 0);
        }

        const upstreamReq = http.request({
          hostname: '127.0.0.1',
          port: targetPort,
          method,
          path: rawUrl,
          headers: upstreamHeaders,
          agent: false,
        });

        currentUpstreamReq = upstreamReq;

        upstreamReq.on('response', (upstreamRes) => {
          if (upstreamReq !== currentUpstreamReq) {
            upstreamRes.resume();
            upstreamRes.destroy();
            return;
          }
          if (clientAborted || cleanedUp || isClientGone(req, res)) {
            upstreamRes.resume();
            upstreamRes.destroy();
            cleanup();
            return;
          }

          headersReceived = true;
          pendingBody = null;
          currentUpstreamRes = upstreamRes;

          const statusCode = upstreamRes.statusCode || 502;
          if (statusCode === 502 || statusCode === 503) {
            this._maybeNotifyNetworkChanged();
          }

          const resStrip = collectConnectionStripSet(upstreamRes.headers);
          const outHeaders = {};
          for (const [k, v] of Object.entries(upstreamRes.headers)) {
            const lower = k.toLowerCase();
            if (v === undefined || resStrip.has(lower)) {
              continue;
            }
            outHeaders[lower] = v;
          }

          const contentType = String(upstreamRes.headers['content-type'] || '').toLowerCase();
          const isEventStream = contentType.includes('text/event-stream');

          if (!outHeaders['x-content-type-options']) {
            outHeaders['x-content-type-options'] = 'nosniff';
          }
          if (!outHeaders['cache-control']) {
            outHeaders['cache-control'] = 'no-store';
          }
          if (isEventStream) {
            outHeaders['x-accel-buffering'] = 'no';
            delete outHeaders['content-length'];
          }

          res.socket?.setNoDelay?.(true);
          res.writeHead(statusCode, outHeaders);
          res.flushHeaders();

          upstreamRes.on('error', () => {
            if (!res.writableEnded && !res.destroyed) {
              res.destroy();
            }
            cleanup();
          });

          upstreamRes.on('aborted', () => {
            if (!res.writableEnded && !res.destroyed) {
              res.destroy();
            }
            cleanup();
          });

          upstreamRes.on('close', () => {
            if (!upstreamRes.complete && !res.writableEnded && !res.destroyed) {
              res.destroy();
              cleanup();
            }
          });

          // Zero-buffer streaming pipe directly to client response.
          upstreamRes.pipe(res);
        });

        upstreamReq.on('error', async (err) => {
          if (upstreamReq !== currentUpstreamReq) {
            return;
          }
          currentUpstreamReq = null;

          if (clientAborted || cleanedUp || isClientGone(req, res)) {
            cleanup();
            return;
          }

          if (headersReceived || res.headersSent) {
            if (!res.writableEnded && !res.destroyed) {
              res.destroy();
            }
            cleanup();
            return;
          }

          // 1-time transparent ECONNREFUSED / ECONNRESET recovery before headers are sent.
          const isRetryableConnErr = err?.code === 'ECONNREFUSED' || err?.code === 'ECONNRESET';
          if (attempt === 0 && isRetryableConnErr) {
            const curSettings = this._safeGetSettings();
            const curSupState = this._safeGetSupervisorState();
            const curEngine = this._safeGetEngineStatus();

            const canRetry =
              Boolean(curSettings.lazyWakeEnabled) &&
              !curSupState.manuallyStopped &&
              curSupState.state !== 'reauth_required' &&
              curSupState.state !== 'fatal_error' &&
              Boolean(curEngine?.installed);

            if (canRetry) {
              let wakeRes;
              try {
                wakeRes = await this._coalescedEnsureRunning();
              } catch {
                wakeRes = { ok: false, error_code: 'service_not_running' };
              }

              if (clientAborted || cleanedUp || isClientGone(req, res)) {
                cleanup();
                return;
              }

              if (!wakeRes || !wakeRes.ok) {
                this._sendWakeFailure(res, wakeRes);
                cleanup();
                return;
              }

              const retryPort =
                Number.isInteger(wakeRes.internalPort) && wakeRes.internalPort > 0
                  ? wakeRes.internalPort
                  : this._safeGetSupervisorState().internalPort;

              if (Number.isInteger(retryPort) && retryPort > 0) {
                attemptProxy(retryPort, 1);
                return;
              }
            }
          }

          sendOpenAIError(
            res,
            502,
            'server_error',
            'upstream_unreachable',
            'Upstream AIS worker connection failed.',
          );
          cleanup();
        });

        if (pendingBody && pendingBody.length > 0) {
          upstreamReq.write(pendingBody);
        }
        upstreamReq.end();
      };

      attemptProxy(initialPort, 0);
    });
  }
}
