import fs from 'node:fs';
import path from 'node:path';

export const SUPPORTED_PLATFORMS = Object.freeze({
  'android-arm64': Object.freeze({
    platformId: 'android-arm64',
    binaryName: 'ais-service-android-arm64',
    osLabel: 'Android Termux (ARM64)',
  }),
  'android-x86_64': Object.freeze({
    platformId: 'android-x86_64',
    binaryName: 'ais-service-android-x86_64',
    osLabel: 'Android Termux (x86_64)',
  }),
  'windows-amd64': Object.freeze({
    platformId: 'windows-amd64',
    binaryName: 'ais-service-windows-amd64.exe',
    osLabel: 'Windows (x64)',
  }),
  'linux-amd64': Object.freeze({
    platformId: 'linux-amd64',
    binaryName: 'ais-service-linux-amd64',
    osLabel: 'Linux (x64)',
  }),
  'linux-arm64': Object.freeze({
    platformId: 'linux-arm64',
    binaryName: 'ais-service-linux-arm64',
    osLabel: 'Linux (ARM64)',
  }),
  'darwin-arm64': Object.freeze({
    platformId: 'darwin-arm64',
    binaryName: 'ais-service-darwin-arm64',
    osLabel: 'macOS (Apple Silicon)',
  }),
  'darwin-amd64': Object.freeze({
    platformId: 'darwin-amd64',
    binaryName: 'ais-service-darwin-amd64',
    osLabel: 'macOS (Intel x64)',
  }),
});

/**
 * Detect current runtime platform, including Android Termux environments where
 * Node.js may report either `android` or `linux` with TERMUX_VERSION / PREFIX.
 */
export function detectPlatform(opts = {}) {
  const {
    platform = process.platform,
    arch = process.arch,
    envVars = process.env,
  } = opts ?? {};

  const env = envVars ?? {};
  const isTermux =
    platform === 'android' ||
    Boolean(env.TERMUX_VERSION) ||
    String(env.PREFIX || '').includes('com.termux');

  let spec = null;
  if (isTermux) {
    if (arch === 'arm64') {
      spec = SUPPORTED_PLATFORMS['android-arm64'];
    } else if (arch === 'x64') {
      spec = SUPPORTED_PLATFORMS['android-x86_64'];
    }
  } else if (platform === 'win32' && arch === 'x64') {
    spec = SUPPORTED_PLATFORMS['windows-amd64'];
  } else if (platform === 'linux' && arch === 'x64') {
    spec = SUPPORTED_PLATFORMS['linux-amd64'];
  } else if (platform === 'linux' && arch === 'arm64') {
    spec = SUPPORTED_PLATFORMS['linux-arm64'];
  } else if (platform === 'darwin' && arch === 'arm64') {
    spec = SUPPORTED_PLATFORMS['darwin-arm64'];
  } else if (platform === 'darwin' && arch === 'x64') {
    spec = SUPPORTED_PLATFORMS['darwin-amd64'];
  }

  if (!spec) {
    return {
      platformId: null,
      supported: false,
      isTermux,
      binaryName: '',
      osLabel: `${platform}/${arch}`,
    };
  }

  return {
    platformId: spec.platformId,
    supported: true,
    isTermux,
    binaryName: spec.binaryName,
    osLabel: spec.osLabel,
  };
}

/**
 * Resolve plugin runtime data directory.
 * Prefers AIS_PLUGIN_DATA_DIR when non-empty; otherwise `<pluginDir>/.data`.
 */
export function resolveDataDir(pluginDir, envVars = process.env) {
  const override = String(envVars?.AIS_PLUGIN_DATA_DIR || '').trim();
  if (override.length > 0) {
    return path.resolve(override);
  }
  return path.join(pluginDir, '.data');
}

/**
 * Ensure the given file exists and is executable on the target platform.
 * On non-Windows platforms, applies chmod 0o755 and verifies X_OK access
 * (raising a clear error if the partition is mounted `noexec`, e.g. Android /sdcard).
 */
export async function ensureExecutable(filePath, platform = process.platform) {
  const stat = await fs.promises.stat(filePath);
  if (!stat.isFile()) {
    const err = new Error(`Target path is not a regular file: ${filePath}`);
    err.code = 'not_executable';
    throw err;
  }

  if (platform === 'win32') {
    await fs.promises.access(filePath, fs.constants.F_OK);
    return;
  }

  await fs.promises.chmod(filePath, 0o755);
  try {
    await fs.promises.access(filePath, fs.constants.X_OK);
  } catch (cause) {
    const err = new Error(
      `Binary is not executable after chmod 0755 (filesystem may be mounted noexec): ${filePath}`,
      { cause },
    );
    err.code = 'not_executable';
    throw err;
  }
}
