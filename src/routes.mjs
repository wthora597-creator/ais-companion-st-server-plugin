import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_UI_HTML_PATH = path.resolve(__dirname, '..', 'ui', 'index.html');

const UI_CSP_HEADER =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; frame-ancestors 'self'";

const MISSING_UI_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AIS 本地伴侣 — 控制面板尚未构建</title>
  <style>
    :root { color-scheme: dark light; }
    body { margin: 0; padding: 32px; font-family: system-ui, -apple-system, sans-serif; background: #1c1b20; color: #ebe7ee; line-height: 1.6; }
    .card { max-width: 600px; margin: 48px auto; padding: 24px 28px; border: 1px solid #34313b; border-left: 3px solid #b8a0d1; border-radius: 8px; background: #222028; }
    h1 { margin: 0 0 12px; font-size: 20px; }
    code { padding: 2px 6px; border-radius: 4px; background: #131218; color: #eac182; }
    @media (prefers-color-scheme: light) {
      body { background: #f4f3f7; color: #1d1b24; }
      .card { border-color: rgba(29, 27, 36, 0.16); border-left-color: #69448a; background: #faf9fc; }
      code { background: #e3e0ea; color: #684387; }
    }
  </style>
</head>
<body>
  <div class="card">
    <h1>AIS 本地伴侣控制面板 UI 资源尚未就绪</h1>
    <p>服务端插件已正常加载，但未找到内嵌前端页面文件 <code>server-plugin/ui/index.html</code>。</p>
    <p>请在项目根目录构建单文件控制台并同步到插件 <code>ui/index.html</code> 后刷新此页面。</p>
  </div>
</body>
</html>`;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function sendJson(res, statusCode, payload, extraHeaders = null) {
  if (res.writableEnded || res.destroyed || res.closed) {
    return;
  }
  const body = JSON.stringify(payload);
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

function sendBodyTooLarge(req, res) {
  if (res.writableEnded || res.destroyed || res.closed) {
    return;
  }
  const body = JSON.stringify({
    ok: false,
    error_code: 'body_too_large',
    error: '请求体大小超过允许的上限。',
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

  let finished = false;
  let discarded = 0;
  const maxDiscard = 2 * 1024 * 1024;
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
    if (discarded > maxDiscard) {
      finish();
    }
  };

  timer = setTimeout(finish, 200);
  timer.unref?.();

  req.on('data', onData);
  req.once('end', finish);
  req.once('close', finish);
  req.once('error', finish);
}

function formatDownloadTimestamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return [
    date.getUTCFullYear(),
    pad(date.getUTCMonth() + 1),
    pad(date.getUTCDate()),
    '-',
    pad(date.getUTCHours()),
    pad(date.getUTCMinutes()),
    pad(date.getUTCSeconds()),
  ].join('');
}

function readJsonBody(req, maxBytes) {
  const contentLengthRaw = req.headers?.['content-length'];
  if (typeof contentLengthRaw === 'string' && contentLengthRaw.trim().length > 0) {
    const declared = Number(contentLengthRaw.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      const err = new Error('RPC body too large');
      err.code = 'body_too_large';
      return Promise.reject(err);
    }
  }

  const streamConsumed = Boolean(req.readableEnded || req.complete);

  // Reuse pre-parsed req.body when Express body-parser already consumed the request stream.
  if (req.body !== undefined) {
    if (req.body === null) {
      if (streamConsumed) {
        const err = new Error('JSON body cannot be null');
        err.code = 'invalid_json';
        return Promise.reject(err);
      }
    } else if (Buffer.isBuffer(req.body)) {
      if (req.body.length > maxBytes) {
        const err = new Error('RPC body too large');
        err.code = 'body_too_large';
        return Promise.reject(err);
      }
      try {
        return Promise.resolve(JSON.parse(req.body.toString('utf8')));
      } catch (cause) {
        const err = new Error('Malformed JSON body', { cause });
        err.code = 'invalid_json';
        return Promise.reject(err);
      }
    } else if (typeof req.body === 'string') {
      if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
        const err = new Error('RPC body too large');
        err.code = 'body_too_large';
        return Promise.reject(err);
      }
      try {
        return Promise.resolve(JSON.parse(req.body));
      } catch (cause) {
        const err = new Error('Malformed JSON body', { cause });
        err.code = 'invalid_json';
        return Promise.reject(err);
      }
    } else if (typeof req.body === 'object') {
      const hasBodyContent = Array.isArray(req.body)
        ? req.body.length > 0
        : Object.keys(req.body).length > 0;
      if (hasBodyContent || streamConsumed) {
        const encodedLen = Buffer.byteLength(JSON.stringify(req.body), 'utf8');
        if (encodedLen > maxBytes) {
          const err = new Error('RPC body too large');
          err.code = 'body_too_large';
          return Promise.reject(err);
        }
        return Promise.resolve(req.body);
      }
    } else if (streamConsumed) {
      const err = new Error('JSON body must be an object');
      err.code = 'invalid_json';
      return Promise.reject(err);
    }
  } else if (streamConsumed) {
    const err = new Error('Empty JSON body');
    err.code = 'invalid_json';
    return Promise.reject(err);
  }

  return new Promise((resolve, reject) => {

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onError);
    };

    const fail = (code, message, cause) => {
      if (settled) return;
      settled = true;
      cleanup();
      const err = cause ? new Error(message, { cause }) : new Error(message);
      err.code = code;
      reject(err);
    };

    const onData = (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        chunks.length = 0;
        fail('body_too_large', 'RPC body too large');
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      const raw = totalBytes === 0 ? '' : Buffer.concat(chunks, totalBytes).toString('utf8');
      if (!raw.trim()) {
        const err = new Error('Empty JSON body');
        err.code = 'invalid_json';
        reject(err);
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (cause) {
        const err = new Error('Malformed JSON body', { cause });
        err.code = 'invalid_json';
        reject(err);
      }
    };

    const onAborted = () => fail('client_aborted', 'Client aborted request');
    const onError = (cause) => fail('request_read_error', 'Failed reading request body', cause);

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('aborted', onAborted);
    req.on('error', onError);
  });
}

function isNonAdminRequest(req) {
  if (!req || req.user === undefined || req.user === null) {
    return false;
  }
  return req.user?.profile?.admin !== true;
}

function wrapAdminGuard(handler) {
  return async (req, res) => {
    if (isNonAdminRequest(req)) {
      sendJson(res, 403, {
        ok: false,
        error_code: 'forbidden',
        error: '仅 SillyTavern 管理员可访问 AIS 本地伴侣控制面板。',
      });
      return;
    }

    try {
      await handler(req, res);
    } catch {
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        sendJson(res, 500, {
          ok: false,
          error_code: 'runtime_error',
          error: '插件处理请求时发生内部错误。',
        });
      } else if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    }
  };
}

export function mountRoutes(
  router,
  controller,
  { uiHtmlPath = DEFAULT_UI_HTML_PATH, maxRpcBodyBytes = 524288, heartbeatMs = 25000 } = {},
) {
  if (!router || typeof router.get !== 'function' || typeof router.post !== 'function') {
    throw new Error('mountRoutes requires an Express-compatible router with .get() and .post()');
  }
  if (!controller || typeof controller !== 'object') {
    throw new Error('mountRoutes requires a PluginController instance');
  }

  const resolvedUiPath = path.resolve(uiHtmlPath || DEFAULT_UI_HTML_PATH);
  const safeMaxBody =
    Number.isInteger(maxRpcBodyBytes) && maxRpcBodyBytes > 0 ? maxRpcBodyBytes : 524288;
  const safeHeartbeatMs =
    typeof heartbeatMs === 'number' && Number.isFinite(heartbeatMs) && heartbeatMs >= 20 ? heartbeatMs : 25000;

  router.get(
    '/meta',
    wrapAdminGuard(async (_req, res) => {
      const meta = controller.getMeta();
      sendJson(res, 200, meta);
    }),
  );

  router.get(
    '/ui',
    wrapAdminGuard(async (_req, res) => {
      const htmlHeaders = {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': UI_CSP_HEADER,
      };
      try {
        const content = await fs.promises.readFile(resolvedUiPath);
        if (res.writableEnded || res.destroyed || res.closed) {
          return;
        }
        res.writeHead(200, {
          ...htmlHeaders,
          'Content-Length': String(content.length),
        });
        res.end(content);
      } catch {
        if (res.writableEnded || res.destroyed || res.closed) {
          return;
        }
        const fallbackBuf = Buffer.from(MISSING_UI_HTML, 'utf8');
        res.writeHead(503, {
          ...htmlHeaders,
          'Content-Length': String(fallbackBuf.length),
        });
        res.end(fallbackBuf);
      }
    }),
  );

  router.post(
    '/rpc',
    wrapAdminGuard(async (req, res) => {
      let body;
      try {
        body = await readJsonBody(req, safeMaxBody);
      } catch (err) {
        if (err?.code === 'body_too_large') {
          sendBodyTooLarge(req, res);
          return;
        }
        if (err?.code === 'client_aborted') {
          return;
        }
        sendJson(res, 400, {
          ok: false,
          error_code: 'invalid_input',
          error: '请求体必须是有效的 JSON 对象。',
        });
        return;
      }

      if (!isPlainObject(body)) {
        sendJson(res, 400, {
          ok: false,
          error_code: 'invalid_input',
          error: '请求体必须是 JSON 对象。',
        });
        return;
      }

      const action = typeof body.action === 'string' ? body.action.trim() : '';
      if (!action) {
        sendJson(res, 400, {
          ok: false,
          error_code: 'invalid_input',
          error: '缺少有效的 action 字符串字段。',
        });
        return;
      }

      if (body.params !== undefined && body.params !== null && !isPlainObject(body.params)) {
        sendJson(res, 400, {
          ok: false,
          error_code: 'invalid_input',
          error: 'params 字段必须是 JSON 对象。',
        });
        return;
      }

      const rpcResult = await controller.dispatchRpc(action, body.params ?? {});
      sendJson(res, 200, rpcResult);
    }),
  );

  router.get(
    '/events',
    wrapAdminGuard(async (req, res) => {
      let closed = false;
      let unsubscribe = null;
      let unhookDispose = null;
      let heartbeatTimer = null;

      const isStreamClosed = () => Boolean(closed || res.writableEnded || res.destroyed || res.closed);

      const cleanup = () => {
        if (closed) return;
        closed = true;
        if (heartbeatTimer !== null) {
          clearInterval(heartbeatTimer);
          heartbeatTimer = null;
        }
        if (typeof unsubscribe === 'function') {
          const fn = unsubscribe;
          unsubscribe = null;
          try {
            fn();
          } catch {
            // Ignore unsubscribe errors.
          }
        }
        if (typeof unhookDispose === 'function') {
          const fn = unhookDispose;
          unhookDispose = null;
          try {
            fn();
          } catch {
            // Ignore dispose unhook errors.
          }
        }
        req.removeListener('close', cleanup);
        req.removeListener('aborted', cleanup);
        res.removeListener('close', cleanup);
        res.removeListener('error', cleanup);
      };

      const writeEvent = (evt) => {
        if (isStreamClosed()) {
          cleanup();
          return;
        }
        try {
          const seq = Number.isFinite(evt?.seq) ? evt.seq : 0;
          res.write(`id: ${seq}\ndata: ${JSON.stringify(evt)}\n\n`);
        } catch {
          cleanup();
        }
      };

      // Attach disconnect listeners BEFORE writing or replaying buffered events so early disconnects never leak.
      req.on('close', cleanup);
      req.on('aborted', cleanup);
      res.on('close', cleanup);
      res.on('error', cleanup);

      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
        'X-Content-Type-Options': 'nosniff',
      });
      res.socket?.setNoDelay?.(true);
      if (typeof res.flushHeaders === 'function') {
        res.flushHeaders();
      }
      try {
        res.write(': connected\n\n');
      } catch {
        cleanup();
        return;
      }

      if (isStreamClosed()) {
        cleanup();
        return;
      }

      // Support optional Last-Event-ID replay from supervisor ring buffer.
      const lastEventIdRaw = req.headers?.['last-event-id'];
      const lastEventId =
        typeof lastEventIdRaw === 'string' && /^\d+$/.test(lastEventIdRaw.trim())
          ? Number.parseInt(lastEventIdRaw.trim(), 10)
          : 0;
      if (lastEventId > 0 && typeof controller.getBufferedEvents === 'function') {
        for (const evt of controller.getBufferedEvents()) {
          if (isStreamClosed()) {
            break;
          }
          if (evt.seq > lastEventId) {
            writeEvent(evt);
          }
        }
      }

      if (isStreamClosed()) {
        cleanup();
        return;
      }

      unsubscribe = controller.subscribeEvents(writeEvent);

      if (typeof controller.onDispose === 'function') {
        unhookDispose = controller.onDispose(() => {
          cleanup();
          if (!res.writableEnded && !res.destroyed) {
            try {
              res.end();
            } catch {
              // Ignore close errors.
            }
          }
        });
      }

      heartbeatTimer = setInterval(() => {
        if (isStreamClosed()) {
          cleanup();
          return;
        }
        try {
          res.write(': heartbeat\n\n');
        } catch {
          cleanup();
        }
      }, safeHeartbeatMs);
      heartbeatTimer.unref?.();
    }),
  );

  router.get(
    '/diagnostics/download',
    wrapAdminGuard(async (_req, res) => {
      const report = await controller.getRedactedDiagnostics();
      const filename = `ais-companion-diagnostics-${formatDownloadTimestamp()}.json`;
      const body = JSON.stringify(report, null, 2);
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(Buffer.byteLength(body, 'utf8')),
        'Content-Disposition': `attachment; filename="${filename}"`,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(body);
    }),
  );

  return router;
}
