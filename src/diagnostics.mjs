const SENSITIVE_KEYS = new Set([
  'password',
  'username',
  'pairingkey',
  'pairing_key',
  'credentials_base64',
  'credentialsbase64',
  'credentials',
  'cookie',
  'cookies',
  'cookie_header',
  'raw_cookie',
  'set-cookie',
  'set_cookie',
  'authorization',
  'proxy-authorization',
  'proxy_authorization',
  'masterkey',
  'master_key',
  'internalport',
  'internal_port',
  'internalbaseurl',
  'internal_base_url',
]);

const ERROR_CATALOG = Object.freeze({
  service_not_running: Object.freeze({
    code: 'service_not_running',
    http_status: 503,
    category: 'service',
    title: '本地服务未启动',
    message: 'AIS 本地伴侣核心工作进程尚未启动或已停止。',
    suggestion: '请在控制面板点击「启动服务」，或开启请求懒唤醒后再从酒馆发起请求。',
  }),
  engine_not_installed: Object.freeze({
    code: 'engine_not_installed',
    http_status: 503,
    category: 'engine',
    title: '核心引擎尚未安装',
    message: '未找到适用于当前运行平台的 ais-service 核心引擎二进制文件。',
    suggestion: '请在控制面板点击「下载核心引擎」，或按界面指引将对应平台的二进制文件手动放入插件 bin 目录后重新扫描。',
  }),
  engine_download_failed: Object.freeze({
    code: 'engine_download_failed',
    http_status: 502,
    category: 'engine',
    title: '核心引擎下载失败',
    message: '下载 ais-service 核心引擎压缩包期间发生网络中断、代理异常或远程源不可达。',
    suggestion: '请检查网络连接与插件代理配置后重试，或手动下载官方发行包放入数据目录的 bin 文件夹。',
  }),
  engine_verify_failed: Object.freeze({
    code: 'engine_verify_failed',
    http_status: 400,
    category: 'engine',
    title: '核心引擎校验失败',
    message: '下载的引擎文件未通过 SHA-256 完整性校验或压缩包已损坏，已自动拒绝并清理临时文件。',
    suggestion: '请勿使用被篡改或截断的文件，请重新从官方发行源下载并校验。',
  }),
  port_unavailable: Object.freeze({
    code: 'port_unavailable',
    http_status: 503,
    category: 'service',
    title: '本地监听端口被占用',
    message: '配置的 127.0.0.1 本地环回网关端口已被其他程序占用或无权限绑定。',
    suggestion: '请在控制面板「网络设置」中更换其他可用端口（1024-65535），或关闭占用该端口的程序。',
  }),
  unauthorized: Object.freeze({
    code: 'unauthorized',
    http_status: 401,
    category: 'auth',
    title: '配对认证失败',
    message: '请求缺少有效的 Bearer 配对密钥，或携带了非法跨源 Origin 请求头。',
    suggestion: '请从控制面板复制当前配对密钥并填入 SillyTavern 的 Custom OpenAI API Key 栏位。',
  }),
  reauth_required: Object.freeze({
    code: 'reauth_required',
    http_status: 401,
    category: 'account',
    title: '需要重新认证账户',
    message: '当前活动 Google 账户会话已失效或访问受限，服务已停止自动重试等待处理。',
    suggestion: '请在浏览器重新登录 Google AI Studio，导出最新 Cookie/会话文件并在控制面板更新凭据或切换账户。',
  }),
  network_recovering: Object.freeze({
    code: 'network_recovering',
    http_status: 503,
    category: 'network',
    title: '网络恢复中',
    message: '检测到网络环境、VPN 或代理发生变化，伴侣正在重新建立上游连接。',
    suggestion: '请稍候片刻待状态恢复为运行中后再发起请求，无需手动重启 SillyTavern。',
  }),
  runtime_recovering: Object.freeze({
    code: 'runtime_recovering',
    http_status: 503,
    category: 'runtime',
    title: '核心运行时恢复中',
    message: '核心工作进程发生短暂异常，宿主正在按有限退避策略自动恢复运行。',
    suggestion: '请稍候数秒等待状态恢复为运行中；若持续失败请导出脱敏诊断报告排查。',
  }),
  fatal_error: Object.freeze({
    code: 'fatal_error',
    http_status: 500,
    category: 'runtime',
    title: '不可自动恢复故障',
    message: '核心服务发生无法自动恢复的严重错误，已终止自动重启循环。',
    suggestion: '请导出脱敏诊断报告定位原因，修复配置或重新安装引擎后手动点击启动服务。',
  }),
  invalid_input: Object.freeze({
    code: 'invalid_input',
    http_status: 400,
    category: 'request',
    title: '请求参数无效',
    message: '提供的配置参数、会话凭据格式或请求内容不符合要求。',
    suggestion: '请核对输入格式、端口范围（1024-65535）及 Cookie 完整性后重试。',
  }),
  proxy_config_error: Object.freeze({
    code: 'proxy_config_error',
    http_status: 400,
    category: 'network',
    title: '代理配置错误',
    message: '上游代理模式、协议类型、主机地址、端口或认证参数无效。',
    suggestion: '请核对代理模式（跟随系统/直连/HTTP/SOCKS5）以及合法主机名和端口（1-65535）。',
  }),
  busy: Object.freeze({
    code: 'busy',
    http_status: 409,
    category: 'scheduler',
    title: '服务正忙',
    message: '当前已有正在执行的模型请求或引擎下载任务，无法立即执行冲突操作。',
    suggestion: '请等待当前任务完成，或在确认安全后选择强制取消再重试。',
  }),
  not_found: Object.freeze({
    code: 'not_found',
    http_status: 404,
    category: 'request',
    title: '接口或目标不存在',
    message: '请求的路由、控制操作或指定的账户/模型记录不存在。',
    suggestion: '请刷新控制面板状态，或确认插件与前端版本一致。',
  }),
  vault_corrupted: Object.freeze({
    code: 'vault_corrupted',
    http_status: 500,
    category: 'storage',
    title: '加密凭据库损坏',
    message: '本地加密凭据库（vault.enc.json）或主密钥（master.key）校验失败或文件丢失。',
    suggestion: '为防止静默覆盖数据已拒绝自动重置；请检查备份文件，或在确认放弃旧凭据后手动清理数据目录重新初始化。',
  }),
  forbidden: Object.freeze({
    code: 'forbidden',
    http_status: 403,
    category: 'auth',
    title: '无权访问控制面板',
    message: '仅 SillyTavern 管理员账户可访问 AIS 本地伴侣服务端插件控制接口。',
    suggestion: '请使用具有管理员权限的 SillyTavern 账号登录后再操作插件面板。',
  }),
  account_not_configured: Object.freeze({
    code: 'account_not_configured',
    http_status: 403,
    category: 'account',
    title: '尚未配置活动账户',
    message: '当前没有已启用的在线账户，无法调用在线模型。',
    suggestion: '请在控制面板导入 Google AI Studio Cookie 或会话文件并设为活动账户。',
  }),
  account_auth_expired: Object.freeze({
    code: 'account_auth_expired',
    http_status: 401,
    category: 'account',
    title: '账户会话已失效',
    message: '当前 Google 账户会话已过期或被上游吊销。',
    suggestion: '请在浏览器重新登录 Google AI Studio，导出最新 Cookie 并更新该账户凭据。',
  }),
  account_restricted: Object.freeze({
    code: 'account_restricted',
    http_status: 403,
    category: 'account',
    title: '账户访问受限',
    message: 'Google AI Studio 拒绝了当前账户的访问权限。',
    suggestion: '请检查该 Google 账户在 AI Studio 网页端的状态与地区限制，或切换其他账户。',
  }),
  unsupported_platform: Object.freeze({
    code: 'unsupported_platform',
    http_status: 400,
    category: 'engine',
    title: '当前平台暂不支持自动下载引擎',
    message: '检测到当前操作系统或 CPU 架构不在预编译核心引擎清单中。',
    suggestion: '请通过环境变量 AIS_SERVICE_BINARY 指定自行编译的核心引擎二进制路径。',
  }),
  not_executable: Object.freeze({
    code: 'not_executable',
    http_status: 500,
    category: 'engine',
    title: '引擎文件不可执行',
    message: '核心引擎二进制文件缺少执行权限，或所在分区挂载了 noexec（如 Android /sdcard）。',
    suggestion: '请将插件数据目录移至可执行分区（如 Termux $HOME 内部存储）并确保文件具备 0755 权限。',
  }),
  cancelled: Object.freeze({
    code: 'cancelled',
    http_status: 499,
    category: 'client',
    title: '操作已取消',
    message: '当前请求或下载任务已被用户主动取消。',
    suggestion: '如需继续，可随时重新发起。',
  }),
  request_timeout: Object.freeze({
    code: 'request_timeout',
    http_status: 504,
    category: 'upstream',
    title: '请求超时',
    message: '核心工作进程或上游服务未在超时时间内返回响应。',
    suggestion: '请检查网络与代理状态，或缩短上下文后重试。',
  }),
  body_too_large: Object.freeze({
    code: 'body_too_large',
    http_status: 413,
    category: 'request',
    title: '请求体过大',
    message: '提交的请求体超过安全大小上限。',
    suggestion: '请精简请求内容或确认导入的会话文件不超过 256 KiB。',
  }),
  settings_corrupted: Object.freeze({
    code: 'settings_corrupted',
    http_status: 500,
    category: 'storage',
    title: '配置文件损坏',
    message: '插件 settings.json 文件格式损坏，无法解析。',
    suggestion: '请检查或修复数据目录中的 settings.json 文件后重启插件。',
  }),
  worker_start_failed: Object.freeze({
    code: 'worker_start_failed',
    http_status: 500,
    category: 'runtime',
    title: '核心进程启动失败',
    message: '无法拉起 ais-service 子进程或子进程在就绪前异常退出。',
    suggestion: '请确认核心引擎与当前系统架构匹配且具备执行权限，并导出诊断报告查看详情。',
  }),
  startup_timeout: Object.freeze({
    code: 'startup_timeout',
    http_status: 504,
    category: 'runtime',
    title: '核心进程启动超时',
    message: 'ais-service 子进程未在预期时间内完成初始化并报告就绪。',
    suggestion: '请检查系统资源占用与引擎完整性后重试启动。',
  }),
  network_error: Object.freeze({
    code: 'network_error',
    http_status: 502,
    category: 'network',
    title: '网络连接失败',
    message: '无法正常连接 Google AI Studio 上游服务。',
    suggestion: '请检查本机网络连通性、VPN 或代理配置后重试。',
  }),
  proxy_connect_error: Object.freeze({
    code: 'proxy_connect_error',
    http_status: 502,
    category: 'network',
    title: '代理连接失败',
    message: '无法连接到已配置的代理服务器，或代理认证失败。',
    suggestion: '请确认代理服务已运行、协议类型匹配，且用户名密码正确。',
  }),
  quota: Object.freeze({
    code: 'quota',
    http_status: 429,
    category: 'upstream',
    title: '上游限流或配额不足',
    message: '上游 Google AI Studio 返回限流或配额超限（429）。',
    suggestion: '请稍等片刻后重试，或降低请求频率。',
  }),
  queue_full: Object.freeze({
    code: 'queue_full',
    http_status: 429,
    category: 'scheduler',
    title: '本地请求队列已满',
    message: '当前已有正在执行的请求且等待队列已达上限。',
    suggestion: '请等待现有请求完成或适当调大排队容量。',
  }),
  queue_timeout: Object.freeze({
    code: 'queue_timeout',
    http_status: 504,
    category: 'scheduler',
    title: '请求排队超时',
    message: '请求在本地 FIFO 队列中等待超过配置的超时时间。',
    suggestion: '请等待前序长文本生成完成后重试，或在配置中调大排队超时时间。',
  }),
  core_initialization_failed: Object.freeze({
    code: 'core_initialization_failed',
    http_status: 500,
    category: 'runtime',
    title: '核心运行时异常',
    message: '核心引擎或内置运行时初始化失败。',
    suggestion: '请导出脱敏诊断报告检查运行环境，并尝试重新安装或重启核心服务。',
  }),
  runtime_error: Object.freeze({
    code: 'runtime_error',
    http_status: 500,
    category: 'runtime',
    title: '内部运行异常',
    message: '插件执行控制操作时遇到意外错误。',
    suggestion: '请稍后重试；若持续复现，请导出脱敏诊断报告排查。',
  }),
});

const PLUGIN_SPECIFIC_CODES = new Set([
  'engine_not_installed',
  'engine_download_failed',
  'engine_verify_failed',
  'unsupported_platform',
  'not_executable',
  'vault_corrupted',
  'settings_corrupted',
  'forbidden',
]);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function isPluginSpecificErrorCode(code) {
  const normalized = typeof code === 'string' ? code.trim() : '';
  if (!normalized) return false;
  if (PLUGIN_SPECIFIC_CODES.has(normalized)) return true;
  const colonIdx = normalized.indexOf(':');
  if (colonIdx > 0) {
    return PLUGIN_SPECIFIC_CODES.has(normalized.slice(0, colonIdx));
  }
  return false;
}

export function explainErrorFallback(code) {
  const normalized = typeof code === 'string' ? code.trim() : '';
  if (!normalized) {
    return {
      code: 'ok',
      http_status: 200,
      category: 'ok',
      title: '正常',
      message: '无错误。',
      suggestion: '',
    };
  }

  if (Object.prototype.hasOwnProperty.call(ERROR_CATALOG, normalized)) {
    return { ...ERROR_CATALOG[normalized] };
  }

  const colonIdx = normalized.indexOf(':');
  if (colonIdx > 0) {
    const base = normalized.slice(0, colonIdx);
    const detail = normalized.slice(colonIdx + 1);
    if (Object.prototype.hasOwnProperty.call(ERROR_CATALOG, detail)) {
      return { ...ERROR_CATALOG[detail], code: normalized };
    }
    if (Object.prototype.hasOwnProperty.call(ERROR_CATALOG, base)) {
      return { ...ERROR_CATALOG[base], code: normalized };
    }
  }

  return {
    code: normalized,
    http_status: 502,
    category: 'unknown',
    title: '请求处理失败',
    message: `发生未知或内部错误（${normalized}）。`,
    suggestion: '请重试操作；若持续出现，请导出脱敏诊断报告排查。',
  };
}

function scrubString(text, internalPort = 0) {
  let out = text
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, 'Bearer [REDACTED]')
    .replace(/\bBasic\s+[A-Za-z0-9+/=]{6,}/gi, 'Basic [REDACTED]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^@/\s]+)@/gi, '$1[REDACTED]@')
    .replace(
      /((?:__Secure-[13]PSID(?:TS|CC|RTS)?|__Secure-[13]PAPISID|SAPISID|APISID|SSID|HSID|SIDCC|SID)\s*=\s*)[^;\s,"'\\]+/gi,
      '$1[REDACTED]',
    );

  if (Number.isInteger(internalPort) && internalPort > 0) {
    out = out.split(`127.0.0.1:${internalPort}`).join('127.0.0.1:[internal]');
    out = out.split(`localhost:${internalPort}`).join('localhost:[internal]');
  }
  return out;
}

export function scrubSensitiveData(value, { internalPort = 0 } = {}, seen = new WeakSet()) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return scrubString(value, internalPort);
  }
  if (typeof value !== 'object') {
    return value;
  }
  if (Buffer.isBuffer(value)) {
    return '[REDACTED_BUFFER]';
  }
  if (seen.has(value)) {
    return null;
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => scrubSensitiveData(item, { internalPort }, seen));
  }

  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEYS.has(k.toLowerCase())) {
      continue;
    }
    out[k] = scrubSensitiveData(v, { internalPort }, seen);
  }
  return out;
}

export function redactEngineStatus(engineStatus, platformInfo = null) {
  const s = isPlainObject(engineStatus) ? engineStatus : {};
  return {
    platformId: s.platformId ?? platformInfo?.platformId ?? null,
    supported: Boolean(s.supported),
    installed: Boolean(s.installed),
    source: typeof s.source === 'string' && s.source ? s.source : 'none',
    expectedBinaryName: typeof s.expectedBinaryName === 'string' ? s.expectedBinaryName : '',
    version: typeof s.version === 'string' ? s.version : '',
    releaseTag: typeof s.releaseTag === 'string' ? s.releaseTag : '',
    assetName: typeof s.assetName === 'string' ? s.assetName : '',
    downloadState: typeof s.downloadState === 'string' && s.downloadState ? s.downloadState : 'idle',
    bytesDownloaded: Number.isFinite(s.bytesDownloaded) ? Math.max(0, Math.floor(s.bytesDownloaded)) : 0,
    totalBytes: Number.isFinite(s.totalBytes) ? Math.max(0, Math.floor(s.totalBytes)) : 0,
    progressPercent: Number.isFinite(s.progressPercent) ? Math.max(0, Math.min(100, Math.floor(s.progressPercent))) : 0,
    verifiedSha256: typeof s.verifiedSha256 === 'string' ? s.verifiedSha256 : '',
    errorCode: typeof s.errorCode === 'string' ? s.errorCode : '',
    error: typeof s.error === 'string' ? scrubString(s.error) : '',
  };
}

function safeCall(fn, fallback = null) {
  try {
    return typeof fn === 'function' ? fn() : fallback;
  } catch {
    return fallback;
  }
}

export function buildPluginDiagnosticReport({
  version = '1.1.0',
  platformInfo = {},
  store = null,
  engineManager = null,
  wakeLock = null,
  supervisor = null,
  gateway = null,
  workerDiag = null,
} = {}) {
  const settings = safeCall(() => store?.getSettings?.(), {}) || {};
  const redactedProxyRaw = safeCall(() => store?.getRedactedProxyConfig?.(), null);
  const activeAccount = safeCall(() => store?.getActiveAccount?.(), null);
  const engineStatus = safeCall(() => engineManager?.getStatus?.(), {}) || {};
  const wakeStatus = safeCall(() => wakeLock?.getStatus?.(), {
    supported: false,
    mode: settings.wakeLockMode || 'auto',
    held: false,
    activeRequests: 0,
  });
  const supState = safeCall(() => supervisor?.getState?.(), {}) || {};
  const streamStatus = safeCall(() => supervisor?.getEventStreamStatus?.(), null);
  const gwInfo = safeCall(() => gateway?.getListenInfo?.(), {}) || {};

  const configuredPort = Number.isInteger(settings.listenPort) && settings.listenPort > 0 ? settings.listenPort : 41891;
  const publicListenPort =
    gwInfo.listening && Number.isInteger(gwInfo.port) && gwInfo.port > 0 ? gwInfo.port : configuredPort;
  const publicBaseUrl =
    gwInfo.listening && typeof gwInfo.baseUrl === 'string' && gwInfo.baseUrl
      ? gwInfo.baseUrl
      : `http://127.0.0.1:${publicListenPort}/v1`;

  const workerInternalPort =
    Number.isInteger(supState.internalPort) && supState.internalPort > 0 && supState.internalPort !== publicListenPort
      ? supState.internalPort
      : 0;

  const baseFromWorker = isPlainObject(workerDiag)
    ? scrubSensitiveData(workerDiag, { internalPort: workerInternalPort })
    : {};

  // Preserve worker runtime engine string under runtime_engine before replacing `engine` with redacted plugin engine status.
  const runtimeEngine =
    (typeof baseFromWorker.engine === 'string' && baseFromWorker.engine) ||
    (typeof supState.engine === 'string' && supState.engine) ||
    '';

  const effectiveServiceState =
    (typeof baseFromWorker.service_state === 'string' && baseFromWorker.service_state) ||
    (typeof supState.service_state === 'string' && supState.service_state) ||
    (typeof supState.state === 'string' && supState.state) ||
    'not_started';

  const effectiveProxy = {
    mode: redactedProxyRaw?.mode || baseFromWorker.proxy?.mode || 'system',
    scheme: redactedProxyRaw?.scheme ?? baseFromWorker.proxy?.scheme ?? '',
    host: redactedProxyRaw?.host ?? baseFromWorker.proxy?.host ?? '',
    port: Number.isInteger(redactedProxyRaw?.port)
      ? redactedProxyRaw.port
      : Number.isInteger(baseFromWorker.proxy?.port)
        ? baseFromWorker.proxy.port
        : 0,
    has_auth: Boolean(redactedProxyRaw?.has_auth ?? baseFromWorker.proxy?.has_auth),
  };

  const droppedEvents = Math.max(
    Number.isFinite(streamStatus?.dropped_events) ? streamStatus.dropped_events : 0,
    Number.isFinite(supState.droppedEvents) ? supState.droppedEvents : 0,
    Number.isFinite(baseFromWorker.dropped_events) ? baseFromWorker.dropped_events : 0,
  );
  const latestEventSeq = Math.max(
    Number.isFinite(streamStatus?.latest_seq) ? streamStatus.latest_seq : 0,
    Number.isFinite(supState.latestEventSeq) ? supState.latestEventSeq : 0,
  );

  const accountState =
    (typeof baseFromWorker.account_state === 'string' && baseFromWorker.account_state) ||
    (typeof supState.accountSnapshot?.state === 'string' && supState.accountSnapshot.state) ||
    (typeof activeAccount?.state === 'string' && activeAccount.state) ||
    'empty';

  const onlineModels =
    typeof baseFromWorker.online_models === 'number'
      ? baseFromWorker.online_models
      : typeof supState.accountSnapshot?.model_count === 'number'
        ? supState.accountSnapshot.model_count
        : typeof activeAccount?.modelCount === 'number'
          ? activeAccount.modelCount
          : 0;

  const lastErrorCode =
    (typeof supState.lastErrorCode === 'string' && supState.lastErrorCode) ||
    (typeof baseFromWorker.last_error_code === 'string' && baseFromWorker.last_error_code) ||
    '';
  const lastError =
    (typeof baseFromWorker.last_error === 'string' && baseFromWorker.last_error) ||
    (typeof supState.lastError === 'string' && scrubString(supState.lastError, workerInternalPort)) ||
    '';

  const report = {
    ...baseFromWorker,
    service: 'ais-companion',
    version: typeof version === 'string' && version ? version : '1.1.0',
    host_mode: 'st-server-plugin',
    platform_id: platformInfo?.platformId || '',
    os_label: platformInfo?.osLabel || '',
    is_termux: Boolean(platformInfo?.isTermux),
    state: effectiveServiceState,
    service_state: effectiveServiceState,
    sleeping: Boolean(supState.sleeping),
    manually_stopped: Boolean(supState.manuallyStopped),
    uptime_ms:
      typeof baseFromWorker.uptime_ms === 'number'
        ? baseFromWorker.uptime_ms
        : Number.isFinite(supState.uptimeMs)
          ? supState.uptimeMs
          : 0,
    listen_port: publicListenPort,
    base_url: publicBaseUrl,
    gateway_listening: Boolean(gwInfo.listening),
    mode:
      (typeof baseFromWorker.mode === 'string' && baseFromWorker.mode) ||
      (typeof supState.mode === 'string' && supState.mode) ||
      'offline-fixture',
    runtime_engine: runtimeEngine,
    proxy: effectiveProxy,
    engine: redactEngineStatus(engineStatus, platformInfo),
    wakelock: {
      supported: Boolean(wakeStatus?.supported),
      mode: typeof wakeStatus?.mode === 'string' ? wakeStatus.mode : settings.wakeLockMode || 'auto',
      held: Boolean(wakeStatus?.held),
      activeRequests: Number.isFinite(wakeStatus?.activeRequests) ? wakeStatus.activeRequests : 0,
    },
    keepalive: {
      autoStartService: Boolean(settings.autoStartService),
      lazyWakeEnabled: Boolean(settings.lazyWakeEnabled),
      idleSleepMinutes: Number.isFinite(settings.idleSleepMinutes) ? settings.idleSleepMinutes : 0,
      wakeLockMode: typeof settings.wakeLockMode === 'string' ? settings.wakeLockMode : 'auto',
    },
    dropped_events: droppedEvents,
    latest_event_seq: latestEventSeq,
    account_id:
      (typeof baseFromWorker.account_id === 'string' && baseFromWorker.account_id) ||
      (typeof activeAccount?.id === 'string' ? activeAccount.id : ''),
    account_state: accountState,
    account_device_bound:
      typeof baseFromWorker.account_device_bound === 'boolean'
        ? baseFromWorker.account_device_bound
        : Boolean(supState.accountSnapshot?.device_bound ?? activeAccount?.deviceBound),
    online_models: onlineModels,
    last_error: lastError,
    last_error_code: lastErrorCode,
    last_error_explanation:
      baseFromWorker.last_error_explanation ||
      (lastErrorCode ? explainErrorFallback(lastErrorCode) : null),
    generated_at_ms: Date.now(),
  };

  return scrubSensitiveData(report, { internalPort: workerInternalPort });
}
