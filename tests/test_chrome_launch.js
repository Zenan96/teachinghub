'use strict';

/**
 * Deterministic cross-platform unit & lifecycle tests for `launchChrome` and `CDPClient`.
 *
 * Covers delayed CDP readiness (chunk-split stderr and DevToolsActivePort fallback),
 * delayed /json/list page-target registration, premature exits, bounded timeouts,
 * spawn errors, sanitized diagnostic redaction, mid-command WebSocket drops,
 * and guaranteed process + temp-dir cleanup without launching a real browser.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const prevLibOnly = process.env.TEACHINGHUB_E2E_LIB_ONLY;
process.env.TEACHINGHUB_E2E_LIB_ONLY = '1';
const {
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
} = require('./e2e_chrome_isolation.js');
if (prevLibOnly === undefined) delete process.env.TEACHINGHUB_E2E_LIB_ONLY;
else process.env.TEACHINGHUB_E2E_LIB_ONLY = prevLibOnly;

async function withEnvAndSpawnSpy(envOverrides, body) {
  const savedEnv = {};
  for (const key of Object.keys(envOverrides)) {
    savedEnv[key] = Object.prototype.hasOwnProperty.call(process.env, key) ? process.env[key] : undefined;
    if (envOverrides[key] === undefined) delete process.env[key];
    else process.env[key] = envOverrides[key];
  }
  const origSpawn = childProcess.spawn;
  const spawnCalls = [];
  childProcess.spawn = function spiedSpawn(command, args, options) {
    spawnCalls.push({ command, args: Array.isArray(args) ? [...args] : [] });
    return origSpawn.call(this, command, args, options);
  };
  try {
    return await body(spawnCalls);
  } finally {
    childProcess.spawn = origSpawn;
    for (const [key, val] of Object.entries(savedEnv)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
  }
}

function isPidGone(pid) {
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return Boolean(err && err.code === 'ESRCH');
  }
}

async function assertPidGoneWithin(pid, timeoutMs = 2500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (isPidGone(pid)) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.fail(`Expected mock Chrome process pid=${pid} to exit within ${timeoutMs}ms`);
}

function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const hdr = Buffer.alloc(4);
  hdr[0] = 0x81;
  hdr[1] = 126;
  hdr.writeUInt16BE(payload.length, 2);
  return Buffer.concat([hdr, payload]);
}

function decodeWsFrames(buffer) {
  const messages = [];
  let offset = 0;
  while (offset + 2 <= buffer.length) {
    const first = buffer[offset];
    const second = buffer[offset + 1];
    const opcode = first & 0x0f;
    const masked = Boolean(second & 0x80);
    let len = second & 0x7f;
    let cursor = offset + 2;
    if (len === 126) {
      if (cursor + 2 > buffer.length) break;
      len = buffer.readUInt16BE(cursor);
      cursor += 2;
    } else if (len === 127) {
      break;
    }
    const maskLen = masked ? 4 : 0;
    if (cursor + maskLen + len > buffer.length) break;
    let payload = buffer.subarray(cursor + maskLen, cursor + maskLen + len);
    if (masked) {
      const mask = buffer.subarray(cursor, cursor + 4);
      const unmasked = Buffer.alloc(len);
      for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i % 4];
      payload = unmasked;
    }
    offset = cursor + maskLen + len;
    messages.push({ opcode, text: payload.toString('utf8') });
  }
  return { messages, remaining: buffer.subarray(offset) };
}

function startMockCdpServer({ emptyListCount = 0, neverReturnPage = false, dropOnFirstCommand = false } = {}) {
  let listCalls = 0;
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    if (req.url === '/json/list') {
      listCalls += 1;
      const port = server.address().port;
      const body = (neverReturnPage || listCalls <= emptyListCount)
        ? []
        : [{ id: 'mock-page-1', type: 'page', webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/mock-page-1` }];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on('upgrade', (req, socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    const key = req.headers['sec-websocket-key'];
    const accept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const { messages, remaining } = decodeWsFrames(buf);
      buf = remaining;
      for (const frame of messages) {
        if (frame.opcode === 0x8) {
          socket.end();
          return;
        }
        if (frame.opcode === 0x1) {
          if (dropOnFirstCommand) {
            socket.destroy();
            return;
          }
          const msg = JSON.parse(frame.text);
          socket.write(encodeWsTextFrame(JSON.stringify({ id: msg.id, result: {} })));
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        getListCalls: () => listCalls,
        close: () => new Promise((done) => {
          for (const s of sockets) s.destroy();
          if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
          server.close(() => done());
        })
      });
    });
  });
}

function writeMockChromeScript(dir, mode, extra = {}) {
  const scriptPath = path.join(dir, `mock-chrome-${mode}.js`);
  const body = `
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const mode = ${JSON.stringify(mode)};
const extra = ${JSON.stringify(extra)};
const userDataArg = process.argv.find((a) => a.startsWith('--user-data-dir='));
const userDataDir = userDataArg ? userDataArg.slice('--user-data-dir='.length) : '';
if (extra.pidFile) {
  fs.writeFileSync(extra.pidFile, JSON.stringify({ pid: process.pid, userDataDir }), 'utf8');
}
process.on('SIGTERM', () => {
  process.exit(0);
});

if (mode === 'delayed_stderr_split') {
  process.stderr.write('[100:100:ERROR:dbus/bus.cc:408] Failed to connect to the bus\\n');
  setTimeout(() => {
    process.stderr.write('DevTools listening on ws://127.0.0.1:');
    setTimeout(() => {
      process.stderr.write(extra.port + '/devtools/browser/mock-browser\\n');
    }, 60);
  }, extra.delayMs || 180);
  setInterval(() => {}, 1000);
} else if (mode === 'delayed_active_port_only') {
  // Simulate noisy/interleaved stderr without a valid DevTools listening line.
  process.stderr.write('[101:101:ERROR:dbus/bus.cc:408] Failed to connect to the bus\\n');
  process.stderr.write('DevTools listening on [interleaved dbus warning] corrupted\\n');
  setTimeout(() => {
    const tmpFile = path.join(userDataDir, 'DevToolsActivePort.tmp');
    const dstFile = path.join(userDataDir, 'DevToolsActivePort');
    fs.writeFileSync(tmpFile, String(extra.port) + '\\n/devtools/browser/mock-active-port\\n', 'utf8');
    fs.renameSync(tmpFile, dstFile);
  }, extra.delayMs || 180);
  setInterval(() => {}, 1000);
} else if (mode === 'premature_exit_endpoint') {
  process.stderr.write('Fatal startup error at ' + userDataDir + ' and ' + extra.fakeUnixPath + ' and ' + extra.fakeWinPath + '\\n');
  setTimeout(() => process.exit(42), 40);
} else if (mode === 'premature_exit_after_endpoint') {
  process.stderr.write('DevTools listening on ws://127.0.0.1:' + extra.port + '/devtools/browser/mock-crash\\n');
  setTimeout(() => {
    process.stderr.write('Renderer crashed during page target creation\\n');
    process.exit(17);
  }, 60);
} else if (mode === 'premature_exit_signal') {
  process.stderr.write('Simulating fatal signal termination\\n');
  setTimeout(() => process.kill(process.pid, 'SIGKILL'), 40);
} else if (mode === 'premature_exit_cdp_connect') {
  process.stderr.write('DevTools listening on ws://127.0.0.1:' + extra.port + '/devtools/browser/mock-cdp-crash\\n');
  setTimeout(() => {
    process.stderr.write('Browser crashed during CDP handshake\\n');
    process.exit(19);
  }, 50);
} else if (mode === 'hang_no_endpoint') {
  process.stderr.write('[102:102:ERROR:dbus/bus.cc:408] Failed to connect to the bus at ' + userDataDir + '\\n');
  // Emit stdout chunks too so unread-stdout pipe bugs would surface if present.
  process.stdout.write('stdout-noise-line\\n'.repeat(120));
  setInterval(() => {}, 1000);
} else if (mode === 'hang_no_page_target') {
  process.stderr.write('DevTools listening on ws://127.0.0.1:' + extra.port + '/devtools/browser/mock-no-page\\n');
  setInterval(() => {}, 1000);
}
`;
  fs.writeFileSync(scriptPath, body, 'utf8');
  return scriptPath;
}

test('buildChromeArgs preserves native sandbox & security flags across Linux and non-Linux', () => {
  const linuxArgs = buildChromeArgs('/tmp/mock-profile', 'linux');
  assert.ok(linuxArgs.includes('--headless=new'));
  assert.ok(linuxArgs.includes('--remote-debugging-port=0'));
  assert.ok(linuxArgs.includes('--disable-dev-shm-usage'));
  assert.ok(linuxArgs.includes('--password-store=basic'));
  assert.ok(linuxArgs.includes('--use-mock-keychain'));
  assert.ok(linuxArgs.includes('--user-data-dir=/tmp/mock-profile'));

  const macArgs = buildChromeArgs('/tmp/mock-profile', 'darwin');
  assert.ok(macArgs.includes('--headless=new'));
  assert.ok(macArgs.includes('--use-mock-keychain'));
  assert.equal(macArgs.includes('--disable-dev-shm-usage'), false);
  assert.equal(macArgs.includes('--password-store=basic'), false);

  const forbidden = [
    '--no-' + 'sandbox',
    '--disable-setuid-' + 'sandbox',
    '--disable-web-' + 'security'
  ];
  for (const flag of forbidden) {
    assert.equal(linuxArgs.includes(flag), false, `Linux args must never include ${flag}`);
    assert.equal(macArgs.includes(flag), false, `macOS args must never include ${flag}`);
  }
});

test('parseChromeStartupTimeoutMs, extractDevToolsWsUrlFromStderr, and sanitizeDiagnosticText enforce contracts', () => {
  assert.equal(parseChromeStartupTimeoutMs(undefined), DEFAULT_CHROME_STARTUP_TIMEOUT_MS);
  assert.equal(parseChromeStartupTimeoutMs(''), DEFAULT_CHROME_STARTUP_TIMEOUT_MS);
  assert.equal(parseChromeStartupTimeoutMs('not-a-number'), DEFAULT_CHROME_STARTUP_TIMEOUT_MS);
  assert.equal(parseChromeStartupTimeoutMs('10'), DEFAULT_CHROME_STARTUP_TIMEOUT_MS);
  assert.equal(parseChromeStartupTimeoutMs('999999'), DEFAULT_CHROME_STARTUP_TIMEOUT_MS);
  assert.equal(parseChromeStartupTimeoutMs('30000'), 30000);

  // Incomplete line without trailing newline must NOT match prematurely.
  assert.equal(extractDevToolsWsUrlFromStderr('DevTools listening on ws://127.0.0.1:45'), null);
  assert.equal(
    extractDevToolsWsUrlFromStderr('DevTools listening on ws://127.0.0.1:45123/devtools/browser/abc\n'),
    'ws://127.0.0.1:45123/devtools/browser/abc'
  );

  const fakeUnix = ['', 'Users', 'sample-user', 'private', 'file.txt'].join('/');
  const fakeWin = ['C:', 'Users', 'sample-user', 'private', 'file.txt'].join('\\');
  const redacted = sanitizeDiagnosticText(
    `profile=/tmp/p1 unix=${fakeUnix} win=${fakeWin}`,
    { userDataDir: '/tmp/p1', maxChars: 500 }
  );
  assert.ok(redacted.includes('<user-data-dir>'));
  assert.equal(redacted.includes('sample-user'), false);
  assert.ok(redacted.includes('<home>/private/file.txt'));
  assert.ok(redacted.includes('<home>\\private\\file.txt'));
});

test('readDevToolsActivePort ignores incomplete or malformed files and parses valid 2-line files', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-active-port-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const portFile = path.join(tmpDir, 'DevToolsActivePort');

  assert.equal(readDevToolsActivePort(tmpDir), null);
  fs.writeFileSync(portFile, '9222', 'utf8');
  assert.equal(readDevToolsActivePort(tmpDir), null);
  fs.writeFileSync(portFile, 'notaport\n/devtools/browser/abc\n', 'utf8');
  assert.equal(readDevToolsActivePort(tmpDir), null);
  fs.writeFileSync(portFile, '45678\n/devtools/browser/guid-123\n', 'utf8');
  assert.equal(readDevToolsActivePort(tmpDir), 'ws://127.0.0.1:45678/devtools/browser/guid-123');
  // Chromium writes DevToolsActivePort without a trailing newline after line 2.
  fs.writeFileSync(portFile, '45678\n/devtools/browser/guid-no-trailing-nl', 'utf8');
  assert.equal(readDevToolsActivePort(tmpDir), 'ws://127.0.0.1:45678/devtools/browser/guid-no-trailing-nl');
});

test('launchChrome succeeds on delayed chunk-split stderr + delayed /json/list page target and cleans up on stop()', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-test-'));
  const pidFile = path.join(workDir, 'proc.json');
  const cdp = await startMockCdpServer({ emptyListCount: 2 });
  t.after(async () => {
    await cdp.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const script = writeMockChromeScript(workDir, 'delayed_stderr_split', { port: cdp.port, delayMs: 200, pidFile });
  const chrome = await launchChrome({
    chromeBin: process.execPath,
    argsPrefix: [script],
    startupTimeoutMs: 5000,
    pollIntervalMs: 40,
    stopGraceMs: 1000
  });
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  assert.equal(chrome.debugPort, String(cdp.port));
  assert.equal(chrome.timings.endpointSource, 'stderr');
  assert.ok(chrome.timings.endpointMs >= 150, `Expected delayed endpointMs, got ${chrome.timings.endpointMs}`);
  assert.ok(chrome.timings.targetsMs >= chrome.timings.endpointMs);
  assert.ok(chrome.timings.cdpConnectedMs >= chrome.timings.targetsMs);
  assert.ok(cdp.getListCalls() >= 3, `Expected /json/list polling across empty responses, got ${cdp.getListCalls()}`);

  await chrome.stop();
  await chrome.stop(); // idempotent
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false, 'Expected userDataDir removed on stop()');
});

test('launchChrome falls back to DevToolsActivePort when stderr lacks intact DevTools banner', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-activeport-'));
  const pidFile = path.join(workDir, 'proc.json');
  const cdp = await startMockCdpServer({ emptyListCount: 1 });
  t.after(async () => {
    await cdp.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const script = writeMockChromeScript(workDir, 'delayed_active_port_only', { port: cdp.port, delayMs: 180, pidFile });
  const chrome = await launchChrome({
    chromeBin: process.execPath,
    argsPrefix: [script],
    startupTimeoutMs: 5000,
    pollIntervalMs: 40,
    stopGraceMs: 1000
  });
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  assert.equal(chrome.timings.endpointSource, 'devtools-active-port');
  assert.equal(chrome.debugPort, String(cdp.port));

  await chrome.stop();
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('launchChrome fails fast on premature exit with sanitized diagnostics and cleans up userDataDir', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-premature-'));
  const pidFile = path.join(workDir, 'proc.json');
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));

  const fakeUnixPath = ['', 'Users', 'sample-user', 'secret-doc.txt'].join('/');
  const fakeWinPath = ['C:', 'Users', 'sample-user', 'secret-doc.txt'].join('\\');
  const script = writeMockChromeScript(workDir, 'premature_exit_endpoint', { pidFile, fakeUnixPath, fakeWinPath });

  const t0 = Date.now();
  let caught;
  await assert.rejects(
    () => launchChrome({
      chromeBin: process.execPath,
      argsPrefix: [script],
      startupTimeoutMs: 10000,
      pollIntervalMs: 40,
      stopGraceMs: 1000
    }),
    (err) => {
      caught = err;
      assert.match(err.message, /Chrome exited prematurely/);
      assert.match(err.message, /code=42/);
      assert.match(err.message, /phase=wait_endpoint/);
      assert.match(err.message, /<user-data-dir>/);
      assert.equal(err.message.includes('sample-user'), false, 'Home username must be redacted');
      assert.equal(err.chromeDiagnostics.kind, 'premature_exit');
      return true;
    }
  );
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 3000, `Premature exit should fail fast, took ${elapsed}ms`);
  assert.ok(caught);
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false, 'userDataDir must be deleted on premature exit');
});

test('launchChrome fails fast if Chrome exits during /json/list page-target wait', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-crash-target-'));
  const pidFile = path.join(workDir, 'proc.json');
  const cdp = await startMockCdpServer({ neverReturnPage: true });
  t.after(async () => {
    await cdp.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const script = writeMockChromeScript(workDir, 'premature_exit_after_endpoint', { port: cdp.port, pidFile });
  const t0 = Date.now();
  await assert.rejects(
    () => launchChrome({
      chromeBin: process.execPath,
      argsPrefix: [script],
      startupTimeoutMs: 10000,
      pollIntervalMs: 40,
      stopGraceMs: 1000
    }),
    (err) => {
      assert.match(err.message, /Chrome exited prematurely/);
      assert.match(err.message, /code=17/);
      assert.match(err.message, /phase=wait_page_target/);
      assert.match(err.message, /Renderer crashed during page target creation/);
      return true;
    }
  );
  assert.ok(Date.now() - t0 < 3000);
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('launchChrome enforces bounded timeout when endpoint never arrives, keeps sanitized stderr, and cleans up', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-timeout-ep-'));
  const pidFile = path.join(workDir, 'proc.json');
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));

  const script = writeMockChromeScript(workDir, 'hang_no_endpoint', { pidFile });
  await assert.rejects(
    () => launchChrome({
      chromeBin: process.execPath,
      argsPrefix: [script],
      startupTimeoutMs: 450,
      pollIntervalMs: 40,
      stopGraceMs: 800
    }),
    (err) => {
      assert.match(err.message, /Chrome CDP startup timeout/);
      assert.match(err.message, /phase=wait_endpoint/);
      assert.match(err.message, /dbus\/bus\.cc:408/);
      assert.match(err.message, /<user-data-dir>/);
      assert.equal(err.chromeDiagnostics.kind, 'timeout');
      assert.equal(err.chromeDiagnostics.phase, 'wait_endpoint');
      return true;
    }
  );
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('launchChrome enforces bounded timeout when /json/list never yields a page target and cleans up', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-timeout-tgt-'));
  const pidFile = path.join(workDir, 'proc.json');
  const cdp = await startMockCdpServer({ neverReturnPage: true });
  t.after(async () => {
    await cdp.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const script = writeMockChromeScript(workDir, 'hang_no_page_target', { port: cdp.port, pidFile });
  await assert.rejects(
    () => launchChrome({
      chromeBin: process.execPath,
      argsPrefix: [script],
      startupTimeoutMs: 500,
      pollIntervalMs: 40,
      stopGraceMs: 800
    }),
    (err) => {
      assert.match(err.message, /Chrome CDP startup timeout/);
      assert.match(err.message, /phase=wait_page_target/);
      assert.match(err.message, /no_page_target/);
      assert.equal(err.chromeDiagnostics.kind, 'timeout');
      assert.equal(err.chromeDiagnostics.phase, 'wait_page_target');
      return true;
    }
  );
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('launchChrome captures signal name on fatal signal termination (POSIX)', { skip: process.platform === 'win32' }, async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-signal-'));
  const pidFile = path.join(workDir, 'proc.json');
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));

  const script = writeMockChromeScript(workDir, 'premature_exit_signal', { pidFile });
  await assert.rejects(
    () => launchChrome({
      chromeBin: process.execPath,
      argsPrefix: [script],
      startupTimeoutMs: 10000,
      pollIntervalMs: 40,
      stopGraceMs: 1000
    }),
    (err) => {
      assert.match(err.message, /Chrome exited prematurely/);
      assert.match(err.message, /signal=SIGKILL/);
      assert.equal(err.chromeDiagnostics.kind, 'premature_exit');
      assert.equal(err.chromeDiagnostics.timings.exitSignal, 'SIGKILL');
      return true;
    }
  );
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('launchChrome classifies browser crash during CDP handshake as premature_exit', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-launch-cdp-crash-'));
  const pidFile = path.join(workDir, 'proc.json');
  const cdp = await startMockCdpServer({ dropOnFirstCommand: true });
  t.after(async () => {
    await cdp.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const script = writeMockChromeScript(workDir, 'premature_exit_cdp_connect', { port: cdp.port, pidFile });
  await assert.rejects(
    () => launchChrome({
      chromeBin: process.execPath,
      argsPrefix: [script],
      startupTimeoutMs: 10000,
      pollIntervalMs: 25,
      stopGraceMs: 1000
    }),
    (err) => {
      assert.match(err.message, /Chrome exited prematurely/);
      assert.match(err.message, /code=19/);
      assert.equal(err.chromeDiagnostics.kind, 'premature_exit');
      return true;
    }
  );
  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('formal launchChrome() rejects invalid explicit CHROME_BIN before spawn with zero spawns and zero desktop fallback', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-invalid-bin-'));
  const logFile = path.join(workDir, 'resources.jsonl');
  const nonExecFile = path.join(workDir, 'not-executable.txt');
  fs.writeFileSync(nonExecFile, 'plain-text\n', { mode: 0o644 });
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));

  const missingLeaf = `chrome-headless-shell-${process.pid}-${Date.now()}`;
  const fakeMissingInHome = process.platform === 'win32'
    ? ['C:', 'Users', 'sample-user', 'missing-shell', missingLeaf].join('\\')
    : ['', 'Users', 'sample-user', 'missing-shell', missingLeaf].join('/');
  const invalidCases = [
    { label: 'nonexistent', value: fakeMissingInHome, envExtra: { CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined }, expectedReason: 'ENOENT' },
    { label: 'nonexistent_even_in_hosted_ci', value: path.join(workDir, 'missing-in-ci'), envExtra: { CI: 'true', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' }, expectedReason: 'ENOENT' },
    { label: 'empty_string', value: '', envExtra: { CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined }, expectedReason: 'empty_path' },
    { label: 'whitespace_only', value: '   ', envExtra: { CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined }, expectedReason: 'empty_path' },
    { label: 'directory_path', value: workDir, envExtra: { CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined }, expectedReason: 'not_a_file' }
  ];
  if (process.platform !== 'win32') {
    invalidCases.push({
      label: 'non_executable_file',
      value: nonExecFile,
      envExtra: { CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined },
      expectedReason: 'EACCES'
    });
  }

  for (const tc of invalidCases) {
    const beforeDirs = new Set(fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-')));
    await withEnvAndSpawnSpy(
      { CHROME_BIN: tc.value, TEACHINGHUB_E2E_RESOURCE_LOG: logFile, ...tc.envExtra },
      async (spawnCalls) => {
        // Call the real zero-argument production entry point launchChrome() without private test parameters.
        await assert.rejects(
          () => launchChrome(),
          (err) => {
            assert.match(err.message, /Chrome binary validation failed before spawn/);
            assert.match(err.message, /phase=resolve_binary/);
            assert.match(err.message, /source=CHROME_BIN/);
            assert.equal(err.chromeDiagnostics.kind, 'invalid_binary', `case=${tc.label}`);
            assert.equal(err.chromeDiagnostics.phase, 'resolve_binary', `case=${tc.label}`);
            assert.equal(err.chromeDiagnostics.reason, tc.expectedReason, `case=${tc.label}`);
            assert.equal(err.message.includes('sample-user'), false, 'Home path in invalid CHROME_BIN must be redacted');
            return true;
          }
        );
        assert.equal(spawnCalls.length, 0, `Invalid CHROME_BIN (${tc.label}) must trigger strictly 0 spawn calls`);
        assert.equal(findChromeBinary(), null, `findChromeBinary() must never fall back on invalid CHROME_BIN (${tc.label})`);
      }
    );
    assert.equal(fs.existsSync(logFile), false, `No resource log entries may be created on pre-spawn rejection (${tc.label})`);
    const afterDirs = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-') && !beforeDirs.has(n));
    assert.deepEqual(afterDirs, [], `Invalid CHROME_BIN (${tc.label}) leaked temp dirs: ${afterDirs.join(', ')}`);
  }
});

test('formal launchChrome() refuses auto-launching desktop Chrome on local, CI-only, and self-hosted macOS when CHROME_BIN is unset', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-unhosted-mac-'));
  const logFile = path.join(workDir, 'resources.jsonl');
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));

  const rejectedMacEnvs = [
    { label: 'local_unhosted', env: { CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined } },
    { label: 'ci_only', env: { CI: 'true', GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined } },
    { label: 'github_actions_missing_runner_env', env: { CI: 'true', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: undefined } },
    { label: 'self_hosted_mac_runner', env: { CI: 'true', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted' } },
    { label: 'runner_env_without_github_actions', env: { CI: 'true', GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: 'github-hosted' } }
  ];

  // Cross-platform policy check (runs on Linux/macOS/Windows CI):
  for (const tc of rejectedMacEnvs) {
    assert.equal(isHostedCiEnv(tc.env), false, `isHostedCiEnv must be false for ${tc.label}`);
    assert.throws(
      () => resolveChromeBinary({
        env: tc.env,
        platform: 'darwin',
        validateBin: () => ({ ok: true })
      }),
      (err) => {
        assert.match(err.message, /NOT_RUN:/);
        assert.match(err.message, /phase=resolve_binary/);
        assert.equal(err.chromeDiagnostics.kind, 'not_run_no_isolated_browser', `case=${tc.label}`);
        return true;
      }
    );
    assert.equal(findChromeBinary(tc.env, 'darwin'), null, `findChromeBinary must be null for ${tc.label}`);
  }

  // Live formal zero-arg launchChrome() check on macOS: strictly 0 spawns, 0 resource logs, 0 temp dirs.
  if (process.platform === 'darwin') {
    for (const tc of rejectedMacEnvs) {
      const beforeDirs = new Set(fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-')));
      await withEnvAndSpawnSpy(
        { CHROME_BIN: undefined, TEACHINGHUB_E2E_RESOURCE_LOG: logFile, ...tc.env },
        async (spawnCalls) => {
          await assert.rejects(
            () => launchChrome(),
            (err) => {
              assert.match(err.message, /NOT_RUN:/);
              assert.equal(err.chromeDiagnostics.kind, 'not_run_no_isolated_browser', `case=${tc.label}`);
              assert.equal(err.chromeDiagnostics.phase, 'resolve_binary', `case=${tc.label}`);
              return true;
            }
          );
          assert.equal(spawnCalls.length, 0, `${tc.label} on macOS must trigger strictly 0 spawn calls`);
        }
      );
      assert.equal(fs.existsSync(logFile), false, `${tc.label} must not log any spawned resource or tmpdir`);
      const afterDirs = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-') && !beforeDirs.has(n));
      assert.deepEqual(afterDirs, [], `${tc.label} leaked temp dirs: ${afterDirs.join(', ')}`);
    }
  }
});

test('formal launchChrome() selects ONLY valid explicit CHROME_BIN isolated shell via zero-arg entry point (POSIX)', { skip: process.platform === 'win32' }, async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-valid-shell-'));
  const pidFile = path.join(workDir, 'proc.json');
  const cdp = await startMockCdpServer({ emptyListCount: 1 });
  t.after(async () => {
    await cdp.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const jsScript = writeMockChromeScript(workDir, 'delayed_stderr_split', { port: cdp.port, delayMs: 80, pidFile });
  const shellBin = path.join(workDir, 'isolated-mock-chrome-shell');
  fs.writeFileSync(
    shellBin,
    `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(jsScript)} "$@"\n`,
    { mode: 0o755 }
  );

  await withEnvAndSpawnSpy(
    { CHROME_BIN: shellBin, TEACHINGHUB_CHROME_STARTUP_TIMEOUT_MS: '5000', CI: undefined, GITHUB_ACTIONS: undefined, RUNNER_ENVIRONMENT: undefined },
    async (spawnCalls) => {
      // Zero-arg formal launchChrome() call — no private test options!
      const chrome = await launchChrome();
      try {
        assert.equal(spawnCalls.length, 1, 'Expected exactly 1 spawn call');
        assert.equal(spawnCalls[0].command, shellBin, 'launchChrome() must spawn ONLY the specified CHROME_BIN');
        assert.equal(chrome.debugPort, String(cdp.port));
      } finally {
        await chrome.stop();
      }
    }
  );

  const procInfo = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
  await assertPidGoneWithin(procInfo.pid);
  assert.equal(fs.existsSync(procInfo.userDataDir), false);
});

test('formal launchChrome() spawns ONLY explicit CHROME_BIN cross-platform (process.execPath fails fast)', async () => {
  await withEnvAndSpawnSpy(
    { CHROME_BIN: process.execPath, TEACHINGHUB_CHROME_STARTUP_TIMEOUT_MS: '5000' },
    async (spawnCalls) => {
      await assert.rejects(
        () => launchChrome(),
        /Chrome exited prematurely/
      );
      assert.equal(spawnCalls.length, 1);
      assert.equal(spawnCalls[0].command, process.execPath);
    }
  );
});

test('GitHub-hosted CI (GITHUB_ACTIONS=true + RUNNER_ENVIRONMENT=github-hosted) preserves OS browser auto-discovery without spawning personal Chrome', async () => {
  const hostedCiEnvs = [
    { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' },
    { CI: 'true', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' }
  ];
  const matrix = [
    { platform: 'darwin', expectedFirst: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', expectedSecond: '/Applications/Chromium.app/Contents/MacOS/Chromium' },
    { platform: 'linux', expectedFirst: '/usr/bin/google-chrome', expectedSecond: '/usr/bin/chromium' },
    { platform: 'win32', expectedFirst: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', expectedSecond: 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe' }
  ];

  for (const env of hostedCiEnvs) {
    assert.equal(isHostedCiEnv(env), true);
    for (const row of matrix) {
      const allCandidates = getPlatformChromeCandidates(row.platform);
      assert.ok(allCandidates.includes(row.expectedFirst));
      assert.ok(allCandidates.includes(row.expectedSecond));

      const first = resolveChromeBinary({
        env,
        platform: row.platform,
        validateBin: (p) => (p === row.expectedFirst ? { ok: true, path: p } : { ok: false, reason: 'ENOENT' })
      });
      assert.equal(first, row.expectedFirst);

      const second = resolveChromeBinary({
        env,
        platform: row.platform,
        validateBin: (p) => (p === row.expectedSecond ? { ok: true, path: p } : { ok: false, reason: 'ENOENT' })
      });
      assert.equal(second, row.expectedSecond);
    }
  }
  const existingSystemCandidate = getPlatformChromeCandidates(process.platform).find(
    (p) => validateExecutableFile(p, process.platform).ok
  );
  if (existingSystemCandidate) {
    // Also exercise the formal zero-arg launchChrome() entry point under GitHub-hosted CI env
    // while intercepting childProcess.spawn so personal/system Chrome is NEVER actually spawned.
    const savedEnv = {
      CHROME_BIN: process.env.CHROME_BIN,
      CI: process.env.CI,
      GITHUB_ACTIONS: process.env.GITHUB_ACTIONS,
      RUNNER_ENVIRONMENT: process.env.RUNNER_ENVIRONMENT
    };
    delete process.env.CHROME_BIN;
    process.env.CI = 'true';
    process.env.GITHUB_ACTIONS = 'true';
    process.env.RUNNER_ENVIRONMENT = 'github-hosted';
    const origSpawn = childProcess.spawn;
    const intercepted = [];
    childProcess.spawn = function interceptedSpawn(command) {
      intercepted.push(command);
      const err = new Error('hosted-ci-spawn-intercepted');
      err.code = 'EINTERCEPT';
      throw err;
    };
    const beforeDirs = new Set(fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-')));
    try {
      await assert.rejects(
        () => launchChrome(),
        (err) => {
          assert.match(err.message, /Chrome launch failed to spawn/);
          assert.match(err.message, /code=EINTERCEPT/);
          return true;
        }
      );
      assert.deepEqual(intercepted, [existingSystemCandidate]);
    } finally {
      childProcess.spawn = origSpawn;
      for (const [k, v] of Object.entries(savedEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
    const afterDirs = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-') && !beforeDirs.has(n));
    assert.deepEqual(afterDirs, []);
  }
});

test('launchChrome reports kernel spawn_error and cleans up userDataDir if an executable file fails at exec (POSIX)', { skip: process.platform === 'win32' }, async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'th-bad-interp-'));
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));
  const brokenExec = path.join(workDir, 'broken-interp-shell');
  fs.writeFileSync(brokenExec, '#!/nonexistent-teachinghub-interpreter-path\n', { mode: 0o755 });

  const beforeDirs = new Set(fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-')));
  await withEnvAndSpawnSpy(
    { CHROME_BIN: brokenExec, TEACHINGHUB_CHROME_STARTUP_TIMEOUT_MS: '3000' },
    async (spawnCalls) => {
      await assert.rejects(
        () => launchChrome(),
        (err) => {
          assert.match(err.message, /Chrome launch failed to spawn/);
          assert.match(err.message, /phase=spawn/);
          assert.equal(err.chromeDiagnostics.kind, 'spawn_error');
          return true;
        }
      );
      assert.equal(spawnCalls.length, 1);
      assert.equal(spawnCalls[0].command, brokenExec);
    }
  );
  const afterDirs = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('teachinghub-chrome-') && !beforeDirs.has(n));
  assert.deepEqual(afterDirs, [], `Spawn error leaked temp dirs: ${afterDirs.join(', ')}`);
});

test('CDPClient rejects pending commands promptly when WebSocket drops mid-flight', async (t) => {
  const cdp = await startMockCdpServer({ dropOnFirstCommand: true });
  t.after(() => cdp.close());
  const client = new CDPClient(`ws://127.0.0.1:${cdp.port}/devtools/page/mock-page-1`);
  await client.connect(2000);
  const t0 = Date.now();
  await assert.rejects(
    () => client.send('Page.enable', {}, 5000),
    /CDP WebSocket closed|CDP WebSocket error/
  );
  assert.ok(Date.now() - t0 < 2000, 'Pending CDP command should reject immediately on socket close');
  await client.close();
});
