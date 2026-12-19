'use strict';

/**
 * Regression tests verifying:
 * 1. `withCleanup` executes every remaining cleanup callback in LIFO order even
 *    when a cleanup callback throws (preserving the primary error if present,
 *    otherwise throwing an AggregateError).
 * 2. When Chrome fails to launch during E2E setup (across both E2E tests), the
 *    test runner exits promptly with a non-zero status and leaves zero
 *    test-owned child processes, listening loopback ports, or temp dirs behind.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function isPidGone(pid) {
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err && err.code === 'ESRCH';
  }
}

async function assertPidGoneWithin(pid, label, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (isPidGone(pid)) return;
    await wait(100);
  }
  assert.fail(`Expected ${label} process (pid=${pid}) to be exited within ${timeoutMs}ms`);
}

async function assertPathGoneWithin(targetPath, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!fs.existsSync(targetPath)) return;
    await wait(100);
  }
  assert.fail(`Expected temp dir ${targetPath} to be removed within ${timeoutMs}ms`);
}

function assertPortClosed(port, label) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Timed out verifying ${label} port ${port} is closed`));
    }, 2000);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.destroy();
      reject(new Error(`Expected ${label} port ${port} to be closed, but connection succeeded`));
    });
    socket.once('error', () => {
      clearTimeout(timer);
      socket.destroy();
      resolve();
    });
  });
}

test('withCleanup continues remaining cleanups when a cleanup callback throws', async () => {
  const prevLibOnly = process.env.TEACHINGHUB_E2E_LIB_ONLY;
  let withCleanup;
  try {
    process.env.TEACHINGHUB_E2E_LIB_ONLY = '1';
    ({ withCleanup } = require('./e2e_chrome_isolation.js'));
  } finally {
    if (prevLibOnly === undefined) delete process.env.TEACHINGHUB_E2E_LIB_ONLY;
    else process.env.TEACHINGHUB_E2E_LIB_ONLY = prevLibOnly;
  }

  // Case 1: primary error thrown + later cleanup throws -> earlier cleanup still runs in LIFO and primary error wins.
  const order1 = [];
  const primaryErr = new Error('primary-failure');
  await assert.rejects(
    () =>
      withCleanup(async (register) => {
        register(() => { order1.push('first'); });
        register(() => {
          order1.push('second-throws');
          throw new Error('cleanup-failure');
        });
        throw primaryErr;
      }),
    (err) => err === primaryErr
  );
  assert.deepEqual(order1, ['second-throws', 'first']);

  // Case 2: body succeeds + later cleanup throws -> earlier cleanup still runs in LIFO and AggregateError is thrown.
  const order2 = [];
  await assert.rejects(
    () =>
      withCleanup(async (register) => {
        register(() => { order2.push('first'); });
        register(() => {
          order2.push('second-throws');
          throw new Error('cleanup-only-failure');
        });
      }),
    (err) => err instanceof AggregateError && err.errors.length === 1 && err.errors[0].message === 'cleanup-only-failure'
  );
  assert.deepEqual(order2, ['second-throws', 'first']);
});

test('E2E startup failure exits promptly non-zero and leaves no test-owned process, port, or tempdir', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-e2e-cleanup-'));
  const logFile = path.join(tmpDir, 'resources.jsonl');
  t.after(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  const childEnv = { ...process.env };
  delete childEnv.NODE_TEST_CONTEXT;
  delete childEnv.TEACHINGHUB_E2E_LIB_ONLY;
  // Use the Node binary itself as CHROME_BIN so launch fails cross-platform immediately.
  childEnv.CHROME_BIN = process.execPath;
  childEnv.TEACHINGHUB_E2E_RESOURCE_LOG = logFile;

  const targetScript = path.join(__dirname, 'e2e_chrome_isolation.js');
  const child = spawn(
    process.execPath,
    ['--test', targetScript],
    {
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe']
    }
  );

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk.toString('utf8'); });
  child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });

  const timeoutMs = 30000;
  let timedOut = false;
  const exitResult = await new Promise((resolve) => {
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
      }
    }, timeoutMs);
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal });
    });
  });

  const combined = `${stdout}\n${stderr}`;
  assert.equal(
    timedOut,
    false,
    `E2E startup failure hung past ${timeoutMs}ms instead of exiting promptly:\n${combined}`
  );
  assert.notEqual(
    exitResult.code,
    0,
    `Expected non-zero exit code when Chrome fails to launch, got ${exitResult.code}:\n${combined}`
  );
  assert.match(
    combined,
    /Chrome exited prematurely|Chrome CDP startup timeout/,
    `Expected Chrome startup failure error in output:\n${combined}`
  );

  assert.equal(fs.existsSync(logFile), true, `Expected resource log file to exist:\n${combined}`);
  const entries = fs.readFileSync(logFile, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  const hubEntries = entries.filter((e) => e.kind === 'hub');
  const evilEntries = entries.filter((e) => e.kind === 'evil');
  const tmpdirEntries = entries.filter((e) => e.kind === 'tmpdir');
  assert.ok(hubEntries.length >= 2, `Expected at least 2 started hub entries in resource log: ${JSON.stringify(entries)}`);
  assert.ok(evilEntries.length >= 1, `Expected at least 1 evil receiver entry in resource log: ${JSON.stringify(entries)}`);
  assert.ok(tmpdirEntries.length >= 1, `Expected at least 1 tmpdir entry in resource log: ${JSON.stringify(entries)}`);

  for (const entry of entries) {
    if (Number.isInteger(entry.pid)) {
      await assertPidGoneWithin(entry.pid, entry.kind || 'resource');
    }
    if (Number.isInteger(entry.hubPort)) {
      await assertPortClosed(entry.hubPort, 'hub');
    }
    if (Number.isInteger(entry.stagePort)) {
      await assertPortClosed(entry.stagePort, 'stage');
    }
    if (Number.isInteger(entry.port)) {
      await assertPortClosed(entry.port, entry.kind || 'service');
    }
    if (entry.kind === 'tmpdir' && typeof entry.path === 'string') {
      await assertPathGoneWithin(entry.path);
    }
  }
});
