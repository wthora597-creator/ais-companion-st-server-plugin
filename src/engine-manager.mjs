import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import tls from 'node:tls';
import zlib from 'node:zlib';

import { detectPlatform, ensureExecutable } from './platform.mjs';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 5;
const MAX_CHECKSUMS_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 60000;
const USER_AGENT = 'ais-companion-st-server-plugin/1.2.0';

const KNOWN_ERROR_CODES = new Set([
  'busy',
  'invalid_input',
  'unsupported_platform',
  'engine_verify_failed',
  'engine_download_failed',
  'not_executable',
  'cancelled',
]);

function createCodedError(code, message, cause) {
  const err = cause ? new Error(message, { cause }) : new Error(message);
  err.code = code;
  return err;
}

function isAbortError(err) {
  return Boolean(
    err &&
      (err.name === 'AbortError' ||
        err.code === 'ABORT_ERR' ||
        err.code === 'cancelled'),
  );
}

function validateSafeFilename(value, fieldName) {
  if (typeof value !== 'string') {
    throw createCodedError('invalid_input', `${fieldName} must be a non-empty string`);
  }
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed !== value ||
    CONTROL_CHAR_RE.test(value) ||
    value === '.' ||
    value === '..' ||
    value.includes('..') ||
    value.includes('/') ||
    value.includes('\\') ||
    path.basename(value) !== value ||
    path.posix.basename(value) !== value ||
    path.win32.basename(value) !== value
  ) {
    throw createCodedError(
      'invalid_input',
      `Invalid ${fieldName}: path traversal or directory separators are forbidden`,
    );
  }
  return value;
}

async function isRegularFile(filePath) {
  try {
    const stat = await fs.promises.stat(filePath);
    return stat.isFile();
  } catch {
    return false;
  }
}

function waitStreamClosed(stream) {
  if (!stream || stream.closed) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    stream.once('close', done);
    stream.once('error', done);
    if (stream.destroyed && stream.closed) {
      done();
    }
  });
}

async function unlinkQuietly(filePath) {
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      await fs.promises.unlink(filePath);
      return;
    } catch (err) {
      if (!err || err.code === 'ENOENT') {
        return;
      }
      if ((err.code === 'EBUSY' || err.code === 'EPERM') && attempt < 5) {
        await new Promise((r) => setTimeout(r, 20 * (attempt + 1)));
        continue;
      }
      return;
    }
  }
}

async function cleanupTempFiles(tempFiles) {
  const paths = Array.from(tempFiles);
  for (const filePath of paths) {
    await unlinkQuietly(filePath);
    tempFiles.delete(filePath);
  }
}

function stripIpv6Brackets(host) {
  if (typeof host === 'string' && host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  return host;
}

function formatHostPort(host, port) {
  const bare = stripIpv6Brackets(host);
  return bare.includes(':') ? `[${bare}]:${port}` : `${bare}:${port}`;
}

function ipv6ToBuffer(ip) {
  const bare = stripIpv6Brackets(ip).split('%')[0];
  const parts = bare.split('::');
  if (parts.length > 2) {
    throw createCodedError('engine_download_failed', `Invalid IPv6 address: ${ip}`);
  }

  const expandHalf = (half) => {
    if (!half) return [];
    const tokens = half.split(':');
    const out = [];
    for (const token of tokens) {
      if (token.includes('.')) {
        const octets = token.split('.').map((n) => Number(n));
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
          throw createCodedError('engine_download_failed', `Invalid IPv4-mapped IPv6 address: ${ip}`);
        }
        out.push((octets[0] << 8) | octets[1]);
        out.push((octets[2] << 8) | octets[3]);
      } else {
        const val = Number.parseInt(token, 16);
        if (!Number.isInteger(val) || val < 0 || val > 0xffff) {
          throw createCodedError('engine_download_failed', `Invalid IPv6 group: ${ip}`);
        }
        out.push(val);
      }
    }
    return out;
  };

  const left = expandHalf(parts[0]);
  const right = parts.length === 2 ? expandHalf(parts[1]) : [];
  const missing = 8 - (left.length + right.length);
  if ((parts.length === 1 && missing !== 0) || (parts.length === 2 && missing < 0)) {
    throw createCodedError('engine_download_failed', `Invalid IPv6 length: ${ip}`);
  }

  const groups = parts.length === 2 ? [...left, ...new Array(missing).fill(0), ...right] : left;
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i += 1) {
    buf.writeUInt16BE(groups[i], i * 2);
  }
  return buf;
}

function matchesNoProxy(targetUrl, noProxyRaw) {
  if (!noProxyRaw || typeof noProxyRaw !== 'string') {
    return false;
  }
  const hostname = stripIpv6Brackets(targetUrl.hostname).toLowerCase();
  const targetPort =
    targetUrl.port || (targetUrl.protocol === 'https:' ? '443' : '80');

  const entries = noProxyRaw
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);

  for (const entry of entries) {
    if (entry === '*') {
      return true;
    }
    let patternHost = entry;
    let patternPort = '';
    if (!net.isIPv6(entry)) {
      const lastColon = entry.lastIndexOf(':');
      if (lastColon > 0 && !entry.endsWith(']')) {
        const maybePort = entry.slice(lastColon + 1);
        if (/^\d+$/.test(maybePort)) {
          patternHost = entry.slice(0, lastColon);
          patternPort = maybePort;
        }
      }
    }
    patternHost = stripIpv6Brackets(patternHost);
    if (patternPort && patternPort !== targetPort) {
      continue;
    }
    if (patternHost.startsWith('.')) {
      const suffix = patternHost.slice(1);
      if (hostname === suffix || hostname.endsWith(patternHost)) {
        return true;
      }
    } else if (hostname === patternHost || hostname.endsWith(`.${patternHost}`)) {
      return true;
    }
  }
  return false;
}

function parseProxyUrlString(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) {
    return null;
  }
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    return null;
  }
  const proto = parsed.protocol.toLowerCase();
  let scheme;
  let defaultPort;
  if (proto === 'http:') {
    scheme = 'http';
    defaultPort = 80;
  } else if (proto === 'https:') {
    scheme = 'https';
    defaultPort = 443;
  } else if (proto === 'socks5:' || proto === 'socks5h:') {
    scheme = 'socks5';
    defaultPort = 1080;
  } else {
    return null;
  }

  const host = stripIpv6Brackets(parsed.hostname);
  if (!host) {
    return null;
  }
  const port = parsed.port ? Number(parsed.port) : defaultPort;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const safeDecode = (value) => {
    if (!value) return '';
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  };

  return {
    scheme,
    host,
    port,
    username: safeDecode(parsed.username),
    password: safeDecode(parsed.password),
  };
}

function resolveEffectiveProxy(proxyConfig, targetUrl, envVars) {
  const cfg = proxyConfig && typeof proxyConfig === 'object' ? proxyConfig : { mode: 'system' };
  const mode = String(cfg.mode || 'system').trim().toLowerCase();

  if (mode === 'direct') {
    return null;
  }

  if (mode === 'system') {
    const noProxy = envVars?.NO_PROXY || envVars?.no_proxy || '';
    if (matchesNoProxy(targetUrl, noProxy)) {
      return null;
    }
    const raw =
      targetUrl.protocol === 'https:'
        ? envVars?.HTTPS_PROXY || envVars?.https_proxy || envVars?.ALL_PROXY || envVars?.all_proxy || ''
        : envVars?.HTTP_PROXY || envVars?.http_proxy || envVars?.ALL_PROXY || envVars?.all_proxy || '';
    return parseProxyUrlString(raw);
  }

  if (mode === 'http' || mode === 'socks5') {
    const host = stripIpv6Brackets(String(cfg.host || '').trim());
    const port = Number(cfg.port);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw createCodedError('invalid_input', 'Configured proxy has invalid host or port');
    }
    const scheme =
      mode === 'socks5'
        ? 'socks5'
        : String(cfg.scheme || 'http').trim().toLowerCase() === 'https'
          ? 'https'
          : 'http';
    return {
      scheme,
      host,
      port,
      username: typeof cfg.username === 'string' ? cfg.username : '',
      password: typeof cfg.password === 'string' ? cfg.password : '',
    };
  }

  return null;
}

function buildProxyAuthHeader(proxy) {
  if (!proxy || (!proxy.username && !proxy.password)) {
    return '';
  }
  const encoded = Buffer.from(`${proxy.username}:${proxy.password}`, 'utf8').toString('base64');
  return `Basic ${encoded}`;
}

class SocketByteReader {
  constructor(socket, signal, timeoutMs) {
    this._socket = socket;
    this._signal = signal;
    this._buf = Buffer.alloc(0);
    this._waiter = null;
    this._ended = false;
    this._error = null;
    this._timer = null;

    this._onData = (chunk) => {
      this._buf = this._buf.length === 0 ? chunk : Buffer.concat([this._buf, chunk]);
      this._flushWaiter();
    };
    this._onError = (err) => {
      this._fail(err);
    };
    this._onClose = () => {
      this._ended = true;
      this._fail(createCodedError('engine_download_failed', 'Proxy socket closed unexpectedly'));
    };
    this._onAbort = () => {
      this._fail(createCodedError('cancelled', 'Download cancelled'));
    };

    socket.on('data', this._onData);
    socket.on('error', this._onError);
    socket.on('close', this._onClose);
    if (signal) {
      if (signal.aborted) {
        this._onAbort();
      } else {
        signal.addEventListener('abort', this._onAbort, { once: true });
      }
    }

    if (timeoutMs > 0) {
      this._timer = setTimeout(() => {
        this._fail(createCodedError('engine_download_failed', 'Proxy handshake timed out'));
      }, timeoutMs);
      if (typeof this._timer.unref === 'function') {
        this._timer.unref();
      }
    }
  }

  _fail(err) {
    if (!this._error) {
      this._error = err;
    }
    if (this._waiter) {
      const { reject } = this._waiter;
      this._waiter = null;
      reject(this._error);
    }
  }

  _flushWaiter() {
    if (!this._waiter) return;
    if (this._buf.length >= this._waiter.needed) {
      this._socket.pause();
      const { needed, resolve } = this._waiter;
      this._waiter = null;
      const out = this._buf.subarray(0, needed);
      this._buf = this._buf.subarray(needed);
      resolve(out);
    }
  }

  readExact(needed) {
    if (this._error) {
      return Promise.reject(this._error);
    }
    if (this._buf.length >= needed) {
      const out = this._buf.subarray(0, needed);
      this._buf = this._buf.subarray(needed);
      return Promise.resolve(out);
    }
    if (this._ended) {
      return Promise.reject(
        createCodedError('engine_download_failed', 'Proxy socket ended before handshake completed'),
      );
    }
    return new Promise((resolve, reject) => {
      this._waiter = { needed, resolve, reject };
      this._socket.resume();
    });
  }

  detach() {
    if (this._timer !== null) {
      clearTimeout(this._timer);
      this._timer = null;
    }
    this._socket.pause();
    this._socket.removeListener('data', this._onData);
    this._socket.removeListener('error', this._onError);
    this._socket.removeListener('close', this._onClose);
    if (this._signal) {
      this._signal.removeEventListener('abort', this._onAbort);
    }
    if (this._buf.length > 0) {
      const leftover = this._buf;
      this._buf = Buffer.alloc(0);
      this._socket.unshift(leftover);
    }
  }
}

function guardTunnelSocket(socket) {
  let handoffError = null;
  const onError = (err) => {
    handoffError = err;
  };
  socket.on('error', onError);
  return {
    claim() {
      socket.removeListener('error', onError);
      if (handoffError) {
        if (!socket.destroyed) {
          socket.destroy();
        }
        throw createCodedError(
          'engine_download_failed',
          `Proxy tunnel socket error: ${handoffError.message}`,
          handoffError,
        );
      }
      if (socket.destroyed) {
        throw createCodedError('engine_download_failed', 'Proxy tunnel socket closed during handoff');
      }
      return socket;
    },
  };
}

async function openSocks5Tunnel(proxy, targetHost, targetPort, signal, timeoutMs) {
  if (signal?.aborted) {
    throw createCodedError('cancelled', 'Download cancelled');
  }

  const socket = net.connect({ host: proxy.host, port: proxy.port });
  let reader = null;

  try {
    await new Promise((resolve, reject) => {
      const onAbort = () => {
        cleanup();
        socket.destroy();
        reject(createCodedError('cancelled', 'Download cancelled'));
      };
      const onError = (err) => {
        cleanup();
        reject(createCodedError('engine_download_failed', `SOCKS5 connect failed: ${err.message}`, err));
      };
      const onConnect = () => {
        cleanup();
        resolve();
      };
      let timer = null;
      const cleanup = () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        socket.removeListener('error', onError);
        socket.removeListener('connect', onConnect);
        if (signal) signal.removeEventListener('abort', onAbort);
      };

      socket.once('error', onError);
      socket.once('connect', onConnect);
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          cleanup();
          socket.destroy();
          reject(createCodedError('engine_download_failed', 'SOCKS5 proxy connection timed out'));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      }
    });

    reader = new SocketByteReader(socket, signal, timeoutMs);

    const hasAuth = Boolean(proxy.username || proxy.password);
    const greeting = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]);
    socket.write(greeting);

    const greetReply = await reader.readExact(2);
    if (greetReply[0] !== 0x05) {
      throw createCodedError('engine_download_failed', `Invalid SOCKS5 version reply: ${greetReply[0]}`);
    }
    const chosenMethod = greetReply[1];

    if (chosenMethod === 0x02) {
      if (!hasAuth) {
        throw createCodedError('engine_download_failed', 'SOCKS5 proxy requires username/password authentication');
      }
      const userBuf = Buffer.from(proxy.username, 'utf8');
      const passBuf = Buffer.from(proxy.password, 'utf8');
      if (userBuf.length > 255 || passBuf.length > 255) {
        throw createCodedError('invalid_input', 'SOCKS5 username/password exceeds 255 bytes');
      }
      const authReq = Buffer.concat([
        Buffer.from([0x01, userBuf.length]),
        userBuf,
        Buffer.from([passBuf.length]),
        passBuf,
      ]);
      socket.write(authReq);

      const authReply = await reader.readExact(2);
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
        throw createCodedError('engine_download_failed', 'SOCKS5 username/password authentication failed');
      }
    } else if (chosenMethod !== 0x00) {
      throw createCodedError(
        'engine_download_failed',
        `SOCKS5 proxy rejected authentication methods (0x${chosenMethod.toString(16)})`,
      );
    }

    const bareHost = stripIpv6Brackets(targetHost);
    let addrPart;
    if (net.isIPv4(bareHost)) {
      const octets = bareHost.split('.').map((n) => Number(n));
      addrPart = Buffer.from([0x01, ...octets]);
    } else if (net.isIPv6(bareHost)) {
      addrPart = Buffer.concat([Buffer.from([0x04]), ipv6ToBuffer(bareHost)]);
    } else {
      const hostBuf = Buffer.from(bareHost, 'utf8');
      if (hostBuf.length > 255) {
        throw createCodedError('invalid_input', 'Target hostname exceeds SOCKS5 limit');
      }
      addrPart = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
    }

    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]));

    const reqHead = await reader.readExact(4);
    if (reqHead[0] !== 0x05 || reqHead[1] !== 0x00) {
      throw createCodedError(
        'engine_download_failed',
        `SOCKS5 CONNECT failed with reply code 0x${reqHead[1].toString(16)}`,
      );
    }
    const atyp = reqHead[3];
    if (atyp === 0x01) {
      await reader.readExact(6);
    } else if (atyp === 0x04) {
      await reader.readExact(18);
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1);
      await reader.readExact(lenBuf[0] + 2);
    } else {
      throw createCodedError('engine_download_failed', `Unknown SOCKS5 reply ATYP: ${atyp}`);
    }

    reader.detach();
    reader = null;
    return guardTunnelSocket(socket);
  } catch (err) {
    if (reader) {
      reader.detach();
    }
    if (!socket.destroyed) {
      socket.destroy();
    }
    throw err;
  }
}

async function openHttpConnectTunnel(proxy, targetHost, targetPort, signal, timeoutMs, ca) {
  if (signal?.aborted) {
    throw createCodedError('cancelled', 'Download cancelled');
  }

  const transport = proxy.scheme === 'https' ? https : http;
  const authority = formatHostPort(targetHost, targetPort);
  const authHeader = buildProxyAuthHeader(proxy);
  const headers = { Host: authority };
  if (authHeader) {
    headers['Proxy-Authorization'] = authHeader;
  }

  return new Promise((resolve, reject) => {
    const req = transport.request({
      host: proxy.host,
      port: proxy.port,
      method: 'CONNECT',
      path: authority,
      headers,
      agent: false,
      ...(proxy.scheme === 'https' && ca ? { ca } : {}),
    });

    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener('abort', onAbort);
      req.setTimeout(0);
      fn(value);
    };

    const onAbort = () => {
      req.destroy();
      finish(reject, createCodedError('cancelled', 'Download cancelled'));
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => {
        req.destroy();
        finish(reject, createCodedError('engine_download_failed', 'HTTP proxy CONNECT timed out'));
      });
    }

    req.on('connect', (proxyRes, socket, head) => {
      if (settled) {
        socket.destroy();
        return;
      }
      if (proxyRes.statusCode !== 200) {
        socket.destroy();
        finish(
          reject,
          createCodedError(
            'engine_download_failed',
            `HTTP proxy CONNECT failed with status ${proxyRes.statusCode}`,
          ),
        );
        return;
      }
      socket.pause();
      if (head && head.length > 0) {
        socket.unshift(head);
      }
      finish(resolve, guardTunnelSocket(socket));
    });

    req.on('response', (proxyRes) => {
      proxyRes.resume();
      proxyRes.destroy();
      finish(
        reject,
        createCodedError(
          'engine_download_failed',
          `HTTP proxy CONNECT rejected with HTTP ${proxyRes.statusCode}`,
        ),
      );
    });

    req.on('error', (err) => {
      finish(
        reject,
        createCodedError('engine_download_failed', `HTTP proxy CONNECT error: ${err.message}`, err),
      );
    });

    req.end();
  });
}

async function openSingleRequest(targetUrl, { proxy, signal, timeoutMs, ca }) {
  if (signal?.aborted) {
    throw createCodedError('cancelled', 'Download cancelled');
  }

  const isHttpsTarget = targetUrl.protocol === 'https:';
  const targetPort = targetUrl.port ? Number(targetUrl.port) : isHttpsTarget ? 443 : 80;
  const bareTargetHost = stripIpv6Brackets(targetUrl.hostname);

  let transport;
  let reqOptions;
  let ownedSocket = null;

  if (!proxy) {
    transport = isHttpsTarget ? https : http;
    reqOptions = {
      protocol: targetUrl.protocol,
      hostname: bareTargetHost,
      port: targetPort,
      method: 'GET',
      path: `${targetUrl.pathname}${targetUrl.search}`,
      headers: {
        'User-Agent': USER_AGENT,
        Connection: 'close',
      },
      agent: false,
      ...(isHttpsTarget && ca ? { ca } : {}),
    };
  } else if (proxy.scheme === 'socks5') {
    const guarded = await openSocks5Tunnel(proxy, bareTargetHost, targetPort, signal, timeoutMs);
    const rawSocket = guarded.claim();
    ownedSocket = rawSocket;
    if (signal?.aborted) {
      if (!rawSocket.destroyed) rawSocket.destroy();
      throw createCodedError('cancelled', 'Download cancelled');
    }
    let streamSocket = rawSocket;
    if (isHttpsTarget) {
      const tlsOptions = {
        socket: rawSocket,
        host: bareTargetHost,
        ...(ca ? { ca } : {}),
      };
      if (!net.isIP(bareTargetHost)) {
        tlsOptions.servername = bareTargetHost;
      }
      try {
        streamSocket = tls.connect(tlsOptions);
      } catch (err) {
        if (!rawSocket.destroyed) rawSocket.destroy();
        throw err;
      }
      ownedSocket = streamSocket;
    }
    transport = isHttpsTarget ? https : http;
    // Omit `agent` so Node invokes `createConnection` directly instead of constructing a default Agent.
    reqOptions = {
      protocol: targetUrl.protocol,
      hostname: bareTargetHost,
      port: targetPort,
      method: 'GET',
      path: `${targetUrl.pathname}${targetUrl.search}`,
      headers: {
        Host: targetUrl.host,
        'User-Agent': USER_AGENT,
        Connection: 'close',
      },
      createConnection: () => {
        if (!isHttpsTarget) {
          const resumeWhenReady = () => {
            process.nextTick(() => {
              if (!streamSocket.destroyed) {
                streamSocket.resume();
              }
            });
          };
          if (streamSocket.listenerCount('data') > 0) {
            resumeWhenReady();
          } else {
            const onNewListener = (ev) => {
              if (ev === 'data') {
                streamSocket.removeListener('newListener', onNewListener);
                resumeWhenReady();
              }
            };
            streamSocket.on('newListener', onNewListener);
            streamSocket.once('close', () => {
              streamSocket.removeListener('newListener', onNewListener);
            });
          }
        }
        return streamSocket;
      },
    };
  } else if (isHttpsTarget) {
    // HTTPS over HTTP/HTTPS proxy uses CONNECT tunnel + TLS upgrade.
    const guarded = await openHttpConnectTunnel(
      proxy,
      bareTargetHost,
      targetPort,
      signal,
      timeoutMs,
      ca,
    );
    const tunnelSocket = guarded.claim();
    ownedSocket = tunnelSocket;
    if (signal?.aborted) {
      if (!tunnelSocket.destroyed) tunnelSocket.destroy();
      throw createCodedError('cancelled', 'Download cancelled');
    }
    const tlsOptions = {
      socket: tunnelSocket,
      host: bareTargetHost,
      ...(ca ? { ca } : {}),
    };
    if (!net.isIP(bareTargetHost)) {
      tlsOptions.servername = bareTargetHost;
    }
    let tlsSocket;
    try {
      tlsSocket = tls.connect(tlsOptions);
    } catch (err) {
      if (!tunnelSocket.destroyed) tunnelSocket.destroy();
      throw err;
    }
    ownedSocket = tlsSocket;
    transport = https;
    // Omit `agent` so Node invokes `createConnection` directly instead of constructing a default Agent.
    reqOptions = {
      protocol: 'https:',
      hostname: bareTargetHost,
      port: targetPort,
      method: 'GET',
      path: `${targetUrl.pathname}${targetUrl.search}`,
      headers: {
        Host: targetUrl.host,
        'User-Agent': USER_AGENT,
        Connection: 'close',
      },
      createConnection: () => tlsSocket,
    };
  } else {
    // Plain HTTP over HTTP/HTTPS forward proxy uses absolute-form request target.
    transport = proxy.scheme === 'https' ? https : http;
    const headers = {
      Host: targetUrl.host,
      'User-Agent': USER_AGENT,
      Connection: 'close',
    };
    const authHeader = buildProxyAuthHeader(proxy);
    if (authHeader) {
      headers['Proxy-Authorization'] = authHeader;
    }
    reqOptions = {
      hostname: proxy.host,
      port: proxy.port,
      method: 'GET',
      path: targetUrl.href,
      headers,
      agent: false,
      ...(proxy.scheme === 'https' && ca ? { ca } : {}),
    };
  }

  return new Promise((resolve, reject) => {
    const req = transport.request(reqOptions);
    let settled = false;

    const cleanupPreResponse = () => {
      if (signal) signal.removeEventListener('abort', onAbortPreResponse);
      req.setTimeout(0);
    };

    const destroyAll = () => {
      req.destroy();
      if (ownedSocket && !ownedSocket.destroyed) {
        ownedSocket.destroy();
      }
    };

    const onAbortPreResponse = () => {
      if (settled) return;
      settled = true;
      cleanupPreResponse();
      destroyAll();
      reject(createCodedError('cancelled', 'Download cancelled'));
    };

    if (signal) {
      if (signal.aborted) {
        onAbortPreResponse();
        return;
      }
      signal.addEventListener('abort', onAbortPreResponse, { once: true });
    }

    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => {
        if (settled) return;
        settled = true;
        cleanupPreResponse();
        destroyAll();
        reject(
          createCodedError(
            'engine_download_failed',
            `Request timed out: ${targetUrl.origin}${targetUrl.pathname}`,
          ),
        );
      });
    }

    req.on('response', (res) => {
      if (settled) {
        res.resume();
        res.destroy();
        return;
      }
      settled = true;
      cleanupPreResponse();
      resolve({ req, res, ownedSocket });
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanupPreResponse();
      if (ownedSocket && !ownedSocket.destroyed) {
        ownedSocket.destroy();
      }
      if (signal?.aborted) {
        reject(createCodedError('cancelled', 'Download cancelled', err));
      } else {
        reject(createCodedError('engine_download_failed', `HTTP request failed: ${err.message}`, err));
      }
    });

    req.end();
  });
}

async function openWithRedirects(initialUrl, { getProxyConfig, envVars, signal, timeoutMs, ca }) {
  let currentUrl = new URL(initialUrl);
  if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
    throw createCodedError('invalid_input', `Unsupported download URL scheme: ${currentUrl.protocol}`);
  }

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const proxyConfig = typeof getProxyConfig === 'function' ? getProxyConfig() : { mode: 'system' };
    const effectiveProxy = resolveEffectiveProxy(proxyConfig, currentUrl, envVars);
    const { req, res, ownedSocket } = await openSingleRequest(currentUrl, {
      proxy: effectiveProxy,
      signal,
      timeoutMs,
      ca,
    });

    if (REDIRECT_STATUSES.has(res.statusCode) && res.headers.location) {
      res.resume();
      res.destroy();
      req.destroy();
      if (ownedSocket && !ownedSocket.destroyed) {
        ownedSocket.destroy();
      }

      if (hop === MAX_REDIRECTS) {
        throw createCodedError('engine_download_failed', `Too many redirects (>${MAX_REDIRECTS})`);
      }

      let nextUrl;
      try {
        nextUrl = new URL(res.headers.location, currentUrl);
      } catch (err) {
        throw createCodedError('engine_download_failed', 'Invalid redirect Location URL', err);
      }
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        throw createCodedError(
          'engine_download_failed',
          `Redirect to disallowed protocol: ${nextUrl.protocol}`,
        );
      }
      currentUrl = nextUrl;
      continue;
    }

    return { req, res, finalUrl: currentUrl, ownedSocket };
  }

  throw createCodedError('engine_download_failed', 'Redirect loop exhausted');
}

async function fetchText(
  url,
  { getProxyConfig, envVars, signal, timeoutMs, ca, maxBytes = MAX_CHECKSUMS_BYTES },
) {
  const { req, res, ownedSocket } = await openWithRedirects(url, {
    getProxyConfig,
    envVars,
    signal,
    timeoutMs,
    ca,
  });

  const chunks = [];
  let total = 0;

  const onAbort = () => {
    res.destroy();
    req.destroy();
    if (ownedSocket && !ownedSocket.destroyed) {
      ownedSocket.destroy();
    }
  };

  if (signal) {
    if (signal.aborted) {
      onAbort();
      throw createCodedError('cancelled', 'Download cancelled');
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    if (res.statusCode !== 200) {
      res.resume();
      res.destroy();
      return { statusCode: res.statusCode, text: '' };
    }

    if (timeoutMs > 0) {
      res.setTimeout(timeoutMs, () => {
        res.destroy(createCodedError('engine_download_failed', 'Checksums response stream timed out'));
      });
    }

    for await (const chunk of res) {
      total += chunk.length;
      if (total > maxBytes) {
        res.destroy();
        throw createCodedError('engine_verify_failed', `Checksums file exceeds max size (${maxBytes} bytes)`);
      }
      chunks.push(chunk);
    }

    if (!res.complete) {
      throw createCodedError('engine_verify_failed', 'Checksums response truncated before completion');
    }

    return {
      statusCode: res.statusCode,
      text: Buffer.concat(chunks, total).toString('utf8'),
    };
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw createCodedError('cancelled', 'Download cancelled', err);
    }
    throw err;
  } finally {
    res.setTimeout(0);
    if (signal) {
      signal.removeEventListener('abort', onAbort);
    }
    if (!res.destroyed) res.destroy();
    if (!req.destroyed) req.destroy();
    if (ownedSocket && !ownedSocket.destroyed) ownedSocket.destroy();
  }
}

function parseSha256Sums(content, assetName) {
  const lines = String(content || '').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const match = line.match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
    if (!match) {
      continue;
    }
    const digest = match[1].toLowerCase();
    const fileCol = match[2].trim();
    if (fileCol === assetName || fileCol === `./${assetName}`) {
      return digest;
    }
  }
  return '';
}

export class EngineManager {
  constructor({
    pluginDir,
    dataDir,
    manifestPath,
    platformInfo,
    getProxyConfig,
    onProgress,
    envVars = process.env,
  } = {}) {
    if (typeof pluginDir !== 'string' || pluginDir.trim().length === 0) {
      throw createCodedError('invalid_input', 'pluginDir must be a non-empty string');
    }
    if (typeof dataDir !== 'string' || dataDir.trim().length === 0) {
      throw createCodedError('invalid_input', 'dataDir must be a non-empty string');
    }

    this._pluginDir = path.resolve(pluginDir);
    this._dataDir = path.resolve(dataDir);
    this._manualBinDir = path.join(this._dataDir, 'bin');
    this._manifestPath = manifestPath
      ? path.resolve(manifestPath)
      : path.join(this._pluginDir, 'engine-manifest.json');
    this._envVars = envVars ?? {};
    this._platformInfo = platformInfo || detectPlatform({ envVars: this._envVars });
    this._getProxyConfig = typeof getProxyConfig === 'function' ? getProxyConfig : null;
    this._onProgress = typeof onProgress === 'function' ? onProgress : null;

    const manifestRaw = fs.readFileSync(this._manifestPath, 'utf8');
    const manifest = JSON.parse(manifestRaw);
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
      throw createCodedError('invalid_input', 'engine-manifest.json must be a JSON object');
    }
    this._manifest = manifest;

    const platformsMap =
      manifest.platforms && typeof manifest.platforms === 'object' ? manifest.platforms : {};
    this._platformEntry =
      this._platformInfo.platformId && platformsMap[this._platformInfo.platformId]
        ? platformsMap[this._platformInfo.platformId]
        : null;

    this._supported = Boolean(this._platformInfo.supported && this._platformEntry);
    this._expectedBinaryName =
      typeof this._platformEntry?.binaryName === 'string'
        ? this._platformEntry.binaryName
        : this._platformInfo.binaryName || '';
    this._assetName =
      typeof this._platformEntry?.assetName === 'string' ? this._platformEntry.assetName : '';
    this._version = typeof manifest.version === 'string' ? manifest.version : '';
    this._releaseTag = typeof manifest.releaseTag === 'string' ? manifest.releaseTag : '';

    this._installed = false;
    this._source = 'none';
    this._binaryPath = '';
    this._downloadState = 'idle';
    this._bytesDownloaded = 0;
    this._totalBytes = 0;
    this._progressPercent = 0;
    this._verifiedSha256 = '';
    this._errorCode = '';
    this._error = '';

    this._activeDownload = null;
  }

  _validateManifestEntry() {
    if (!this._platformEntry) {
      return;
    }
    validateSafeFilename(this._platformEntry.binaryName, 'manifest.binaryName');
    validateSafeFilename(this._platformEntry.assetName, 'manifest.assetName');
    if (this._manifest.checksumsAsset !== undefined && this._manifest.checksumsAsset !== '') {
      validateSafeFilename(this._manifest.checksumsAsset, 'manifest.checksumsAsset');
    }
  }

  _emitProgress() {
    if (!this._onProgress) {
      return;
    }
    try {
      this._onProgress(this.getStatus());
    } catch {
      // Never allow consumer progress listener errors to break engine download.
    }
  }

  getStatus() {
    return {
      platformId: this._platformInfo.platformId,
      supported: this._supported,
      installed: this._installed,
      source: this._source,
      binaryPath: this._binaryPath,
      expectedBinaryName: this._expectedBinaryName,
      manualBinDir: this._manualBinDir,
      version: this._version,
      releaseTag: this._releaseTag,
      assetName: this._assetName,
      downloadState: this._downloadState,
      bytesDownloaded: this._bytesDownloaded,
      totalBytes: this._totalBytes,
      progressPercent: this._progressPercent,
      verifiedSha256: this._verifiedSha256,
      errorCode: this._errorCode,
      error: this._error,
    };
  }

  async rescan() {
    if (this._platformEntry) {
      this._validateManifestEntry();
    }

    const envBinary = String(this._envVars?.AIS_SERVICE_BINARY || '').trim();
    if (envBinary.length > 0) {
      const resolvedEnvPath = path.resolve(envBinary);
      if (await isRegularFile(resolvedEnvPath)) {
        this._installed = true;
        this._source = 'env';
        this._binaryPath = resolvedEnvPath;
        return this.getStatus();
      }
    }

    if (this._expectedBinaryName) {
      validateSafeFilename(this._expectedBinaryName, 'expectedBinaryName');

      const pluginCandidate = path.join(this._pluginDir, 'bin', this._expectedBinaryName);
      if (await isRegularFile(pluginCandidate)) {
        this._installed = true;
        this._source = 'plugin_bin';
        this._binaryPath = pluginCandidate;
        return this.getStatus();
      }

      const dataCandidate = path.join(this._dataDir, 'bin', this._expectedBinaryName);
      if (await isRegularFile(dataCandidate)) {
        this._installed = true;
        this._source = 'data_bin';
        this._binaryPath = dataCandidate;
        return this.getStatus();
      }
    }

    this._installed = false;
    this._source = 'none';
    this._binaryPath = '';
    return this.getStatus();
  }

  cancelDownload() {
    if (!this._activeDownload) {
      return { cancelled: false };
    }
    const session = this._activeDownload;
    session.cancelled = true;
    this._downloadState = 'cancelled';
    this._errorCode = 'cancelled';
    this._error = 'Download cancelled';
    session.controller.abort();
    this._emitProgress();
    return { cancelled: true };
  }

  async _resolveExpectedSha256(baseUrl, signal, timeoutMs, ca) {
    const manifestSha =
      typeof this._platformEntry?.sha256 === 'string' ? this._platformEntry.sha256.trim() : '';

    if (manifestSha.length > 0) {
      if (!SHA256_HEX_RE.test(manifestSha)) {
        throw createCodedError(
          'engine_verify_failed',
          'Manifest sha256 entry is not a valid 64-character hex digest',
        );
      }
      return manifestSha.toLowerCase();
    }

    const checksumsAsset =
      typeof this._manifest.checksumsAsset === 'string' ? this._manifest.checksumsAsset.trim() : '';
    if (!checksumsAsset) {
      throw createCodedError(
        'engine_verify_failed',
        'No SHA-256 digest in manifest and no checksumsAsset configured',
      );
    }

    const checksumsUrl = `${baseUrl}/${encodeURIComponent(checksumsAsset)}`;
    let fetched;
    try {
      fetched = await fetchText(checksumsUrl, {
        getProxyConfig: this._getProxyConfig,
        envVars: this._envVars,
        signal,
        timeoutMs,
        ca,
      });
    } catch (err) {
      if (signal.aborted || isAbortError(err)) {
        throw createCodedError('cancelled', 'Download cancelled', err);
      }
      if (err && err.code === 'engine_verify_failed') {
        throw err;
      }
      throw createCodedError(
        'engine_verify_failed',
        `Failed to fetch checksums file ${checksumsAsset}: ${err.message}`,
        err,
      );
    }

    if (fetched.statusCode !== 200) {
      throw createCodedError(
        'engine_verify_failed',
        `Checksums file ${checksumsAsset} returned HTTP ${fetched.statusCode}`,
      );
    }

    const parsed = parseSha256Sums(fetched.text, this._assetName);
    if (!parsed || !SHA256_HEX_RE.test(parsed)) {
      throw createCodedError(
        'engine_verify_failed',
        `SHA-256 digest for ${this._assetName} not found in ${checksumsAsset}`,
      );
    }
    return parsed;
  }

  async downloadEngine(options = {}) {
    if (this._activeDownload) {
      throw createCodedError('busy', 'An engine download is already in progress');
    }

    if (!this._supported || !this._platformEntry) {
      const err = createCodedError(
        'unsupported_platform',
        `Unsupported platform for engine download: ${this._platformInfo.platformId || this._platformInfo.osLabel}`,
      );
      this._downloadState = 'failed';
      this._errorCode = err.code;
      this._error = err.message;
      this._emitProgress();
      throw err;
    }

    try {
      this._validateManifestEntry();
    } catch (err) {
      this._downloadState = 'failed';
      this._errorCode = err.code || 'invalid_input';
      this._error = err.message;
      this._emitProgress();
      throw err;
    }

    const rawBase =
      options?.releaseBaseUrl ||
      this._envVars?.AIS_ENGINE_RELEASE_BASE ||
      `https://github.com/${this._manifest.releaseRepo}/releases/download/${this._manifest.releaseTag}`;
    const baseUrl = String(rawBase || '').trim().replace(/\/+$/, '');

    try {
      const parsedBase = new URL(baseUrl);
      if (parsedBase.protocol !== 'http:' && parsedBase.protocol !== 'https:') {
        throw new Error('Disallowed URL scheme');
      }
    } catch (cause) {
      const err = createCodedError('invalid_input', `Invalid release base URL: ${baseUrl}`, cause);
      this._downloadState = 'failed';
      this._errorCode = err.code;
      this._error = err.message;
      this._emitProgress();
      throw err;
    }

    const timeoutMs =
      typeof options?.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_TIMEOUT_MS;
    const ca = options?.ca;

    const controller = new AbortController();
    const { signal } = controller;
    const tempFiles = new Set();
    const session = { controller, tempFiles, cancelled: false };
    this._activeDownload = session;

    this._downloadState = 'downloading';
    this._bytesDownloaded = 0;
    this._totalBytes = 0;
    this._progressPercent = 0;
    this._verifiedSha256 = '';
    this._errorCode = '';
    this._error = '';
    this._emitProgress();

    const binaryName = this._expectedBinaryName;
    const assetName = this._assetName;

    try {
      const expectedSha256 = await this._resolveExpectedSha256(baseUrl, signal, timeoutMs, ca);
      if (signal.aborted || session.cancelled) {
        throw createCodedError('cancelled', 'Download cancelled');
      }

      const binDir = this._manualBinDir;
      await fs.promises.mkdir(binDir, { recursive: true });

      const rand = crypto.randomBytes(8).toString('hex');
      const downloadGzPath = path.join(binDir, `${binaryName}.download.${rand}.gz`);
      const tmpOutPath = path.join(binDir, `${binaryName}.tmp.${rand}`);
      const finalPath = path.join(binDir, binaryName);
      tempFiles.add(downloadGzPath);
      tempFiles.add(tmpOutPath);

      const assetUrl = `${baseUrl}/${encodeURIComponent(assetName)}`;
      const { req, res, ownedSocket } = await openWithRedirects(assetUrl, {
        getProxyConfig: this._getProxyConfig,
        envVars: this._envVars,
        signal,
        timeoutMs,
        ca,
      });

      const onAbortAsset = () => {
        res.destroy();
        req.destroy();
        if (ownedSocket && !ownedSocket.destroyed) {
          ownedSocket.destroy();
        }
      };
      signal.addEventListener('abort', onAbortAsset, { once: true });

      let writeStream = null;
      const hash = crypto.createHash('sha256');
      let expectedLength = 0;

      try {
        if (res.statusCode !== 200) {
          res.resume();
          res.destroy();
          throw createCodedError(
            'engine_download_failed',
            `Engine asset download returned HTTP ${res.statusCode}`,
          );
        }

        const contentLengthHeader = res.headers['content-length'];
        if (contentLengthHeader !== undefined) {
          const trimmedLen = String(contentLengthHeader).trim();
          if (/^\d+$/.test(trimmedLen)) {
            const parsedLen = Number(trimmedLen);
            if (Number.isSafeInteger(parsedLen) && parsedLen > 0) {
              expectedLength = parsedLen;
              this._totalBytes = parsedLen;
            }
          }
        }
        this._emitProgress();

        if (timeoutMs > 0) {
          res.setTimeout(timeoutMs, () => {
            res.destroy(createCodedError('engine_download_failed', 'Engine download stream timed out'));
          });
        }

        writeStream = fs.createWriteStream(downloadGzPath, { flags: 'wx', mode: 0o600 });
        const self = this;
        const hashProgressTransform = new Transform({
          transform(chunk, _encoding, callback) {
            hash.update(chunk);
            self._bytesDownloaded += chunk.length;
            if (self._totalBytes > 0) {
              self._progressPercent = Math.min(
                100,
                Math.floor((self._bytesDownloaded / self._totalBytes) * 100),
              );
            }
            self._emitProgress();
            callback(null, chunk);
          },
        });

        await pipeline(res, hashProgressTransform, writeStream, { signal });

        if (!res.complete || (expectedLength > 0 && this._bytesDownloaded !== expectedLength)) {
          throw createCodedError(
            'engine_download_failed',
            'Engine download stream ended prematurely before receiving complete payload',
          );
        }
      } catch (err) {
        if (signal.aborted || session.cancelled || isAbortError(err)) {
          throw createCodedError('cancelled', 'Download cancelled', err);
        }
        if (err && KNOWN_ERROR_CODES.has(err.code)) {
          throw err;
        }
        throw createCodedError('engine_download_failed', `Engine download failed: ${err.message}`, err);
      } finally {
        res.setTimeout(0);
        signal.removeEventListener('abort', onAbortAsset);
        if (writeStream) {
          await waitStreamClosed(writeStream);
        }
        if (!res.destroyed) res.destroy();
        if (!req.destroyed) req.destroy();
        if (ownedSocket && !ownedSocket.destroyed) ownedSocket.destroy();
      }

      if (signal.aborted || session.cancelled) {
        throw createCodedError('cancelled', 'Download cancelled');
      }

      // Verify SHA-256 on downloaded .gz payload
      this._downloadState = 'verifying';
      this._emitProgress();

      const actualSha256 = hash.digest('hex').toLowerCase();
      const expectedBuf = Buffer.from(expectedSha256, 'hex');
      const actualBuf = Buffer.from(actualSha256, 'hex');
      if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
        throw createCodedError(
          'engine_verify_failed',
          `SHA-256 mismatch for ${assetName}: expected ${expectedSha256}, got ${actualSha256}`,
        );
      }

      // Decompress verified .gz into temp binary file
      const readGz = fs.createReadStream(downloadGzPath);
      const gunzip = zlib.createGunzip();
      const writeBin = fs.createWriteStream(tmpOutPath, { flags: 'wx', mode: 0o700 });
      try {
        await pipeline(readGz, gunzip, writeBin, { signal });
      } catch (err) {
        if (signal.aborted || session.cancelled || isAbortError(err)) {
          throw createCodedError('cancelled', 'Download cancelled', err);
        }
        throw createCodedError(
          'engine_verify_failed',
          `Failed to decompress gzip archive ${assetName}: ${err.message}`,
          err,
        );
      } finally {
        await Promise.all([waitStreamClosed(readGz), waitStreamClosed(writeBin)]);
      }

      const outStat = await fs.promises.stat(tmpOutPath);
      if (!outStat.isFile() || outStat.size === 0) {
        throw createCodedError(
          'engine_verify_failed',
          `Decompressed engine binary is empty: ${binaryName}`,
        );
      }

      if (signal.aborted || session.cancelled) {
        throw createCodedError('cancelled', 'Download cancelled');
      }

      await ensureExecutable(tmpOutPath);

      if (signal.aborted || session.cancelled) {
        throw createCodedError('cancelled', 'Download cancelled');
      }

      // Atomic replace of final binary path
      await fs.promises.rename(tmpOutPath, finalPath);
      tempFiles.delete(tmpOutPath);

      // Remove compressed download temp
      await unlinkQuietly(downloadGzPath);
      tempFiles.delete(downloadGzPath);

      this._verifiedSha256 = actualSha256;
      this._progressPercent = 100;
      this._errorCode = '';
      this._error = '';
      this._downloadState = 'ready';

      await this.rescan();
      if (this._activeDownload === session) {
        this._activeDownload = null;
      }
      this._emitProgress();
      return this.getStatus();
    } catch (err) {
      await cleanupTempFiles(tempFiles);

      if (session.cancelled || signal.aborted || isAbortError(err)) {
        const cancelErr =
          err && err.code === 'cancelled' ? err : createCodedError('cancelled', 'Download cancelled', err);
        this._downloadState = 'cancelled';
        this._errorCode = 'cancelled';
        this._error = cancelErr.message;
        this._emitProgress();
        throw cancelErr;
      }

      const finalErr =
        err && typeof err.code === 'string' && KNOWN_ERROR_CODES.has(err.code)
          ? err
          : createCodedError('engine_download_failed', err?.message || 'Engine download failed', err);
      this._downloadState = 'failed';
      this._errorCode = finalErr.code;
      this._error = finalErr.message;
      this._emitProgress();
      throw finalErr;
    } finally {
      await cleanupTempFiles(tempFiles);
      if (this._activeDownload === session) {
        this._activeDownload = null;
      }
    }
  }
}
