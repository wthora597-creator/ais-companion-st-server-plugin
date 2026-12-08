import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { PluginController } from './src/controller.mjs';
import { mountRoutes } from './src/routes.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function readPluginVersion() {
  try {
    const pkgPath = path.join(__dirname, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (typeof pkg?.version === 'string' && pkg.version.trim()) {
      return pkg.version.trim();
    }
  } catch {
    // Fall back to default plugin version.
  }
  return '1.1.0';
}

export const info = {
  id: 'ais-companion',
  name: 'AIS 本地伴侣',
  description: '全平台 AIS 本地伴侣服务端托管插件（支持请求懒唤醒与移动端软保活）',
};

let activeController = null;
let processExitHook = null;

function detachProcessCleanup() {
  if (processExitHook) {
    process.removeListener('exit', processExitHook);
    processExitHook = null;
  }
}

function attachProcessCleanup() {
  if (processExitHook) {
    return;
  }
  // Best-effort synchronous orphan cleanup if host exits abruptly without invoking exit().
  // Deliberately avoids registering SIGINT/SIGTERM listeners so SillyTavern owns signal handling.
  processExitHook = () => {
    if (activeController && typeof activeController._killWorkerSync === 'function') {
      activeController._killWorkerSync();
    }
  };
  process.on('exit', processExitHook);
}

export async function init(router, options = {}) {
  if (activeController) {
    await exit();
  }

  const { uiHtmlPath, routeOptions, ...controllerOptions } =
    options && typeof options === 'object' ? options : {};

  const controller = new PluginController({
    pluginDir: __dirname,
    version: readPluginVersion(),
    ...controllerOptions,
  });

  await controller.init();

  const resolvedUiPath = uiHtmlPath || path.join(__dirname, 'ui', 'index.html');
  try {
    mountRoutes(router, controller, {
      uiHtmlPath: resolvedUiPath,
      ...(routeOptions && typeof routeOptions === 'object' ? routeOptions : {}),
    });
  } catch (err) {
    await controller.dispose().catch(() => {});
    throw err;
  }

  activeController = controller;
  attachProcessCleanup();
}

export async function exit() {
  const controller = activeController;
  activeController = null;
  detachProcessCleanup();
  if (controller) {
    await controller.dispose();
  }
}

export default { info, init, exit };
