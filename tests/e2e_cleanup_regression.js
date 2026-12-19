'use strict';

/**
 * Regression test verifying that when Chrome fails to launch during E2E setup,
 * the test runner exits promptly with a non-zero status and leaves zero
 * test-owned child processes or listening loopback ports behind.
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

test('E2E startup failure exits promptly non-zero and leaves no test-owned process or port', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-e2e-cleanup-'));
  const logFile = path.join(tmpDir, 'resources.jsonl');
  t.after(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const childEnv = { ...process.env };
  delete childEnv.NODE_TEST_CONTEXT;
  // Use the Node binary itself as CHROME_BIN so launch fails cross-platform immediately.
  childEnv.CHROME_BIN = process.execPath;
  childEnv.TEACHINGHUB_E2E_RESOURCE_LOG = logFile;

  const targetScript = path.join(__dirname, 'e2e_chrome_isolation.js');
  const child = spawn(
    process.execPath,
    ['--test', '--test-name-pattern=^Real Chrome E2E:', targetScript],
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
  assert.ok(hubEntries.length >= 1, `Expected at least one started hub entry in resource log: ${JSON.stringify(entries)}`);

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
  }
});
