import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const VALID_MODES = new Set(['auto', 'always', 'off']);

function createCodedError(code, message, cause) {
  const err = cause ? new Error(message, { cause }) : new Error(message);
  err.code = code;
  return err;
}

function validateMode(mode) {
  if (typeof mode !== 'string' || !VALID_MODES.has(mode)) {
    throw createCodedError('invalid_input', "WakeLock mode must be one of 'auto', 'always', or 'off'");
  }
  return mode;
}

function validateNonNegativeMs(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw createCodedError('invalid_input', `${name} must be a non-negative finite number`);
  }
  return value;
}

function defaultCommandExists(cmd) {
  if (!cmd || typeof cmd !== 'string') {
    return false;
  }
  const pathEnv = process.env.PATH || '';
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const isWin = process.platform === 'win32';
  for (const dir of dirs) {
    const candidate = path.join(dir, cmd);
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        continue;
      }
      if (!isWin) {
        fs.accessSync(candidate, fs.constants.X_OK);
      }
      return true;
    } catch {
      // Keep scanning PATH entries.
    }
  }
  return false;
}

function defaultSpawn(cmd, args = []) {
  return spawn(cmd, args, {
    stdio: 'ignore',
    windowsHide: true,
  });
}

export class WakeLockController {
  constructor({
    isTermux = false,
    mode = 'auto',
    releaseDelayMs = 15000,
    maxHoldMs = 1200000,
    spawnFn,
    commandExistsFn,
    logger = null,
  } = {}) {
    this._mode = validateMode(mode);
    this._releaseDelayMs = validateNonNegativeMs(releaseDelayMs, 'releaseDelayMs');
    this._maxHoldMs = validateNonNegativeMs(maxHoldMs, 'maxHoldMs');
    this._isTermux = Boolean(isTermux);
    this._spawnFn = typeof spawnFn === 'function' ? spawnFn : defaultSpawn;
    this._logger = logger;

    if (this._isTermux) {
      const checkExists = typeof commandExistsFn === 'function' ? commandExistsFn : defaultCommandExists;
      try {
        this._supported = Boolean(
          checkExists('termux-wake-lock') && checkExists('termux-wake-unlock'),
        );
      } catch (err) {
        this._logError('WakeLock capability probe failed', err);
        this._supported = false;
      }
    } else {
      this._supported = false;
    }

    this._held = false;
    this._activeRequests = 0;
    this._serviceRunning = false;
    this._disposed = false;
    this._releaseTimer = null;
    this._maxHoldTimer = null;
  }

  _logError(context, err) {
    if (this._logger && typeof this._logger.warn === 'function') {
      try {
        this._logger.warn(`[WakeLockController] ${context}: ${err?.message || err}`);
      } catch {
        // Never allow logger errors to propagate.
      }
    }
  }

  _clearReleaseTimer() {
    if (this._releaseTimer !== null) {
      clearTimeout(this._releaseTimer);
      this._releaseTimer = null;
    }
  }

  _clearMaxHoldTimer() {
    if (this._maxHoldTimer !== null) {
      clearTimeout(this._maxHoldTimer);
      this._maxHoldTimer = null;
    }
  }

  _invokeCommand(cmd) {
    if (!this._supported) {
      return false;
    }
    try {
      const result = this._spawnFn(cmd, []);
      if (result && typeof result.on === 'function') {
        result.on('error', (err) => {
          this._logError(`Command ${cmd} emitted error`, err);
        });
        if (typeof result.unref === 'function') {
          result.unref();
        }
      } else if (result && typeof result.then === 'function') {
        result.catch((err) => {
          this._logError(`Command ${cmd} promise rejected`, err);
        });
      }
      return true;
    } catch (err) {
      this._logError(`Command ${cmd} threw synchronously`, err);
      return false;
    }
  }

  _acquireLock() {
    if (!this._supported || this._disposed || this._held) {
      return;
    }
    if (this._invokeCommand('termux-wake-lock')) {
      this._held = true;
    }
  }

  _releaseLock() {
    this._clearReleaseTimer();
    this._clearMaxHoldTimer();
    if (!this._held) {
      return;
    }
    this._held = false;
    if (this._supported) {
      this._invokeCommand('termux-wake-unlock');
    }
  }

  _scheduleRelease() {
    this._clearReleaseTimer();
    if (this._disposed || !this._held) {
      return;
    }
    this._releaseTimer = setTimeout(() => {
      this._releaseTimer = null;
      if (!this._disposed && this._mode === 'auto' && this._activeRequests === 0 && this._held) {
        this._releaseLock();
      }
    }, this._releaseDelayMs);
    if (typeof this._releaseTimer.unref === 'function') {
      this._releaseTimer.unref();
    }
  }

  _armMaxHoldTimer() {
    this._clearMaxHoldTimer();
    if (this._disposed || !this._held || this._maxHoldMs <= 0) {
      return;
    }
    this._maxHoldTimer = setTimeout(() => {
      this._maxHoldTimer = null;
      if (!this._disposed && this._mode === 'auto' && this._held) {
        this._releaseLock();
      }
    }, this._maxHoldMs);
    if (typeof this._maxHoldTimer.unref === 'function') {
      this._maxHoldTimer.unref();
    }
  }

  getStatus() {
    return {
      supported: this._supported,
      mode: this._mode,
      held: this._held,
      activeRequests: this._activeRequests,
    };
  }

  setMode(mode) {
    const nextMode = validateMode(mode);
    this._mode = nextMode;
    if (this._disposed) {
      return;
    }

    if (nextMode === 'off') {
      this._releaseLock();
      return;
    }

    if (nextMode === 'always') {
      this._clearReleaseTimer();
      this._clearMaxHoldTimer();
      if (this._serviceRunning) {
        this._acquireLock();
      } else if (this._held) {
        this._releaseLock();
      }
      return;
    }

    // nextMode === 'auto'
    this._clearReleaseTimer();
    if (this._activeRequests > 0) {
      if (!this._held) {
        this._acquireLock();
      }
      if (this._held) {
        this._armMaxHoldTimer();
      }
    } else if (this._held) {
      this._clearMaxHoldTimer();
      this._scheduleRelease();
    }
  }

  onServiceRunning(running) {
    this._serviceRunning = Boolean(running);
    if (this._disposed || !this._supported) {
      return;
    }
    if (this._mode === 'always') {
      if (this._serviceRunning) {
        this._acquireLock();
      } else {
        this._releaseLock();
      }
    }
  }

  beginRequest() {
    if (this._disposed) {
      return () => {};
    }

    this._activeRequests += 1;

    if (this._mode === 'auto') {
      this._clearReleaseTimer();
      if (this._supported) {
        if (!this._held) {
          this._acquireLock();
        }
        if (this._held) {
          this._armMaxHoldTimer();
        }
      }
    }

    let released = false;
    return () => {
      if (released) {
        return;
      }
      released = true;
      if (this._disposed) {
        return;
      }
      if (this._activeRequests > 0) {
        this._activeRequests -= 1;
      }
      if (this._mode === 'auto' && this._activeRequests === 0 && this._held) {
        this._scheduleRelease();
      }
    };
  }

  dispose() {
    if (this._disposed) {
      return;
    }
    this._disposed = true;
    this._clearReleaseTimer();
    this._clearMaxHoldTimer();
    this._activeRequests = 0;
    this._releaseLock();
  }
}
