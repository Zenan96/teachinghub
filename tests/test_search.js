'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Search = require('../teachinghub/web/search.js');

const COURSES = [
  { id: 'CALC1', name: 'Calculus I', short: 'Calc I' },
  { id: 'PHYS1', name: 'Physics I', short: 'Phys I' },
  { id: 'HIST2', name: 'World History', short: 'Hist II' }
];

const TOPIC_NAMES = {
  CALC1: { '1.1': 'Limits', '2.1': 'Derivatives' },
  PHYS1: { '1.1': 'Kinematics', '3.1': 'Energy Conservation' }
};

const DOCS = [
  {
    id: 'd1',
    course: 'CALC1',
    rel: 'courses/Calc1/U1_Limits_Worksheet_Student.pdf',
    name: 'U1_Limits_Worksheet_Student.pdf',
    title: 'Limits Worksheet',
    ext: 'pdf',
    kind: 'ws',
    audience: 'student',
    status: 'current',
    mtime: 2000,
    units: [1],
    topics: ['1.1'],
    content_terms: 'Evaluate limits and continuity at a point'
  },
  {
    id: 'd2',
    course: 'CALC1',
    rel: 'courses/Calc1/U1_Limits_Worksheet_Teacher_Key.pdf',
    name: 'U1_Limits_Worksheet_Teacher_Key.pdf',
    title: 'Limits Worksheet Answer Key',
    ext: 'pdf',
    kind: 'ws',
    audience: 'teacher',
    status: 'current',
    mtime: 2100,
    units: [1],
    topics: ['1.1'],
    content_terms: 'Teacher solutions for limits worksheet'
  },
  {
    id: 'd3',
    course: 'CALC1',
    rel: 'courses/Calc1/U2_Derivatives_Unlabeled.pdf',
    name: 'U2_Derivatives_Unlabeled.pdf',
    title: 'Derivatives Practice',
    ext: 'pdf',
    kind: 'ws',
    audience: 'unknown',
    status: 'current',
    mtime: 2200,
    units: [2],
    topics: ['2.1'],
    content_terms: 'Chain rule and product rule differentiation practice'
  },
  {
    id: 'd4',
    course: 'PHYS1',
    rel: 'courses/Phys1/U1_U3_Midterm_Review_Student.pdf',
    name: 'U1_U3_Midterm_Review_Student.pdf',
    title: 'Units 1 and 3 Midterm Review',
    ext: 'pdf',
    kind: 'notes',
    audience: 'student',
    status: 'current',
    mtime: 2300,
    units: [1, 3],
    topics: ['1.1', '3.1'],
    content_terms: 'Kinematics and conservation of energy review'
  },
  {
    id: 'd5',
    course: 'HIST2',
    rel: 'courses/Hist2/Quiz_02_Student.pdf',
    name: 'Quiz_02_Student.pdf',
    title: 'Quiz 2 Industrial Era',
    ext: 'pdf',
    kind: 'quiz',
    audience: 'student',
    status: 'current',
    mtime: 2400,
    units: [2],
    topics: [],
    content_terms: 'Essay questions on trade networks and industry'
  }
];

const PREPARED = Search.prepare(DOCS, TOPIC_NAMES);

test('bilingual concept search matches English documents from Chinese query', () => {
  const res = Search.search(PREPARED, '导数 链式法则', {}, { courses: COURSES });
  assert.equal(res.totalHits, 1);
  assert.equal(res.groups[0].documents[0].id, 'd3');
});

test('dynamic course filter parses arbitrary configured course names without hardcoding', () => {
  const res = Search.search(PREPARED, 'HIST2 小测 2', {}, { courses: COURSES });
  assert.equal(res.totalHits, 1);
  assert.equal(res.groups[0].documents[0].id, 'd5');
});

test('conservative audience filter strictly excludes unknown audience when student is requested', () => {
  const res = Search.search(PREPARED, 'derivatives', { audience: 'student' }, { courses: COURSES });
  assert.equal(res.totalHits, 0);

  const resUnknown = Search.search(PREPARED, 'derivatives', { audience: 'unknown' }, { courses: COURSES });
  assert.equal(resUnknown.totalHits, 1);
  assert.equal(resUnknown.groups[0].documents[0].audience, 'unknown');
});

test('unit range extraction and compound unit typo recovery work cleanly', () => {
  const parsed = Search.extractUnits('第 1、3 单元');
  assert.deepEqual(parsed.units, [1, 3]);

  // Exact match for U1 + U3
  const exact = Search.search(PREPARED, 'PHYS1 U1 & U3', {}, { courses: COURSES });
  assert.equal(exact.totalHits, 1);
  assert.equal(exact.groups[0].documents[0].id, 'd4');

  // Single-edit recovery when mistyping U1 & U4 (no exact U1+U4 exists, U1+U3 is distance 1)
  const approx = Search.search(PREPARED, 'PHYS1 U1 & U4', {}, { courses: COURSES });
  assert.equal(approx.totalHits, 1);
  assert.equal(approx.groups[0].documents[0].id, 'd4');
  assert.ok(approx.groups[0].reasons.some((r) => r.startsWith('approx_unit:')));
});

test('fuzzy typo tolerance matches single-character misspelled content terms', () => {
  const res = Search.search(PREPARED, 'kinematcs', {}, { courses: COURSES });
  assert.equal(res.totalHits, 1);
  assert.equal(res.groups[0].documents[0].id, 'd4');
});

test('grouped search combines student and teacher versions of the same worksheet', () => {
  const res = Search.search(PREPARED, 'CALC1 limits worksheet', {}, { courses: COURSES });
  assert.equal(res.totalHits, 2);
  assert.equal(res.totalGroups, 1);
  assert.equal(res.groups[0].documents.length, 2);
});

test('index.html inline scripts parse cleanly with valid JavaScript syntax', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const html = fs.readFileSync(path.join(__dirname, '..', 'teachinghub', 'web', 'index.html'), 'utf8');
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  assert.ok(matches.length >= 2);
  for (const m of matches) {
    assert.doesNotThrow(() => new vm.Script(m[1]));
  }
  assert.equal(fs.existsSync(path.join(__dirname, '..', 'teachinghub', 'web', 'classic.html')), false, 'transitional classic.html must be retired in Step 5');
});

test('index.html scopes lesson lookup, materials, feedback, and print keys by (course_id, lesson_id)', () => {
  const { win, html } = loadPortedHomeInVm();

  // Ensure calendar cards emit both data-course-id and data-lesson-id and pass both to openFeedback.
  assert.ok(html.includes('data-course-id="'));
  assert.ok(html.includes('data-lesson-id="'));
  assert.ok(html.includes('openFeedback(${js(cid)},${js(lid)})'));

  const scope = win.TeachingHubLessonScope;
  assert.ok(scope, 'TeachingHubLessonScope must be exposed');

  const schedules = [
    { course_id: 'CALC1', lesson_id: 'L01', title: 'Calc Limits L01' },
    { course_id: 'PHYS1', lesson_id: 'L01', title: 'Phys Kinematics L01' }
  ];
  const materials = [
    { id: 'm1', course: 'CALC1', lesson_id: 'L01', name: 'Calc_L01.pdf' },
    { id: 'm2', course: 'PHYS1', lesson_id: 'L01', name: 'Phys_L01.pdf' }
  ];
  const feedback = [
    { id: 'f1', scope: 'lesson', course_id: 'CALC1', lesson_id: 'L01', note: 'Calc note' },
    { id: 'f2', scope: 'lesson', course_id: 'PHYS1', lesson_id: 'L01', note: 'Phys note' },
    { id: 'f3', scope: 'course', course_id: 'CALC1', lesson_id: null, note: 'General calc note' }
  ];

  assert.equal(scope.findLessonSlot(schedules, 'CALC1', 'L01').title, 'Calc Limits L01');
  assert.equal(scope.findLessonSlot(schedules, 'PHYS1', 'L01').title, 'Phys Kinematics L01');

  assert.deepEqual(
    scope.filterLessonMaterials(materials, 'CALC1', 'L01').map((m) => m.id),
    ['m1']
  );
  assert.deepEqual(
    scope.filterLessonMaterials(materials, 'PHYS1', 'L01').map((m) => m.id),
    ['m2']
  );

  assert.deepEqual(
    scope.filterLessonFeedback(feedback, 'CALC1', 'L01').map((f) => f.id),
    ['f1']
  );
  assert.deepEqual(
    scope.filterLessonFeedback(feedback, 'PHYS1', 'L01').map((f) => f.id),
    ['f2']
  );

  const shaA = 'a'.repeat(64);
  const shaB = 'b'.repeat(64);
  assert.equal(
    scope.lessonPrintKey({ course_id: 'CALC1', lesson_id: 'L01', lesson_id_source: 'explicit', lesson_content_sha256: shaA }),
    'lesson:CALC1:L01'
  );
  assert.equal(
    scope.lessonPrintKey({ course_id: 'PHYS1', lesson_id: 'L01', lesson_id_source: 'explicit', lesson_content_sha256: shaA }),
    'lesson:PHYS1:L01'
  );
  assert.equal(
    scope.lessonPrintKey({ course_id: 'CALC1', lesson_id: 'CALC1@2026-09-08@P1', lesson_id_source: 'slot_derived', lesson_content_sha256: shaA }),
    `lesson:CALC1:CALC1@2026-09-08@P1#${shaA}`
  );
  assert.notEqual(
    scope.lessonPrintKey({ course_id: 'CALC1', lesson_id: 'CALC1@2026-09-08@P1', lesson_id_source: 'slot_derived', lesson_content_sha256: shaA }),
    scope.lessonPrintKey({ course_id: 'CALC1', lesson_id: 'CALC1@2026-09-08@P1', lesson_id_source: 'slot_derived', lesson_content_sha256: shaB })
  );
});

test('projection_shell.html scripts parse cleanly and postMessage whitelist accepts only scalar stage state', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const html = fs.readFileSync(
    path.join(__dirname, '..', 'teachinghub', 'web', 'projection_shell.html'),
    'utf8'
  );
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  assert.ok(matches.length >= 2);
  for (const m of matches) {
    assert.doesNotThrow(() => new vm.Script(m[1]));
  }

  const noopEl = () => ({
    textContent: '',
    innerHTML: '',
    disabled: false,
    title: '',
    className: '',
    dataset: {},
    querySelectorAll: () => [],
    appendChild() {}
  });
  const win = {
    addEventListener() {},
    matchMedia: () => ({ matches: false }),
    open() {}
  };
  const sandbox = {
    window: win,
    URL,
    document: {
      documentElement: { setAttribute() {} },
      getElementById: () => noopEl(),
      createElement: () => ({ setAttribute() {} })
    },
    localStorage: { getItem: () => 'auto' },
    fetch: () => new Promise(() => {})
  };
  vm.runInNewContext(matches[matches.length - 1][1], sandbox);

  const parse = win.TeachingHubProjectionShell.parseWhitelistedStageMessage;
  assert.deepEqual(
    JSON.parse(JSON.stringify(parse({ type: 'stage:state', slideIndex: 1, totalSlides: 5, paused: false, extraSecret: '/etc/passwd' }))),
    { type: 'stage:state', slideIndex: 1, totalSlides: 5, paused: false }
  );
  assert.equal(parse({ type: 'stage:exec', slideIndex: 0, totalSlides: 1, paused: false }), null);
  assert.equal(parse({ type: 'stage:state', slideIndex: -1, totalSlides: 1, paused: false }), null);
  assert.equal(parse({ type: 'stage:state', slideIndex: '0', totalSlides: 1, paused: false }), null);
  assert.equal(parse({ type: 'stage:state', slideIndex: 0, totalSlides: 1, paused: 'false' }), null);
});

test('projection_shell session controller establishes one unique session, serializes rapid A->B, and ignores stale responses', async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const html = fs.readFileSync(
    path.join(__dirname, '..', 'teachinghub', 'web', 'projection_shell.html'),
    'utf8'
  );
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];

  const noopEl = () => ({
    textContent: '',
    innerHTML: '',
    disabled: false,
    title: '',
    className: '',
    dataset: {},
    querySelectorAll: () => [],
    appendChild() {}
  });
  const win = { addEventListener() {}, matchMedia: () => ({ matches: false }), open() {} };
  const sandbox = {
    window: win,
    URL,
    document: {
      documentElement: { setAttribute() {} },
      getElementById: () => noopEl(),
      createElement: () => ({ setAttribute() {} })
    },
    localStorage: { getItem: () => 'auto' },
    fetch: () => new Promise(() => {})
  };
  vm.runInNewContext(matches[matches.length - 1][1], sandbox);

  const calls = [];
  let minted = 0;
  const fakeServer = async (payload) => {
    calls.push({ ...payload });
    await new Promise((r) => setTimeout(r, payload.deck_id === 'DECK_A' ? 25 : 5));
    const sid = payload.session_id || `0000000000000000000000000000000${++minted}`;
    // Deliberately return a spoofed session_id on DECK_A to prove stale response cannot mutate sessionId.
    const returnedSid = payload.deck_id === 'DECK_A' ? 'ffffffffffffffffffffffffffffffff' : sid;
    return {
      ok: true,
      session_id: returnedSid,
      deck_id: payload.deck_id,
      stage_url: payload.deck_id ? `http://127.0.0.1:9999/s/tok_${payload.deck_id}/deck.html` : null,
      stale: false
    };
  };

  const ctrl1 = win.TeachingHubProjectionShell.createSessionController(fakeServer);
  const ctrl2 = win.TeachingHubProjectionShell.createSessionController(fakeServer);

  // Fire rapid A -> B on window 1 BEFORE session handshake completes!
  const pA = ctrl1.selectDeck('DECK_A');
  const pB = ctrl1.selectDeck('DECK_B');
  const pW2 = ctrl2.selectDeck('DECK_A');

  const [resA, resB, resW2] = await Promise.all([pA, pB, pW2]);

  // Window 1 established exactly ONE session (sid1), never overwritten by DECK_A response.
  const sid1 = ctrl1.getSessionId();
  const sid2 = ctrl2.getSessionId();
  assert.notEqual(sid1, sid2);
  assert.equal(sid1, '00000000000000000000000000000001');
  assert.equal(resA.isLatest, false);
  assert.equal(resB.isLatest, true);
  assert.equal(resB.sessionId, sid1);
  assert.equal(resW2.isLatest, true);
  assert.equal(resW2.sessionId, sid2);

  // Verify window 1's DECK_A and DECK_B calls both carried sid1 in strict seq order (1 then 2).
  const w1DeckCalls = calls.filter((c) => c.session_id === sid1 && c.deck_id !== null);
  assert.deepEqual(
    w1DeckCalls.map((c) => [c.deck_id, c.seq]),
    [['DECK_A', 1], ['DECK_B', 2]]
  );
});

function loadIndexAppInVm() {
  return loadPortedHomeInVm().win;
}

function loadProjectionShellInVm() {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const html = fs.readFileSync(
    path.join(__dirname, '..', 'teachinghub', 'web', 'projection_shell.html'),
    'utf8'
  );
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  const noopEl = () => ({
    textContent: '',
    innerHTML: '',
    disabled: false,
    title: '',
    className: '',
    style: {},
    dataset: {},
    querySelectorAll: () => [],
    appendChild() {}
  });
  const win = { addEventListener() {}, matchMedia: () => ({ matches: false }), open() {} };
  const sandbox = {
    window: win,
    URL,
    document: {
      documentElement: { setAttribute() {} },
      getElementById: () => noopEl(),
      createElement: () => ({ setAttribute() {} })
    },
    localStorage: { getItem: () => 'auto' },
    fetch: () => new Promise(() => {}),
    Date
  };
  vm.runInNewContext(matches[matches.length - 1][1], sandbox);
  return win;
}

test('index.html lesson modal discards stale reversed responses and targets only active lesson', async () => {
  const win = loadIndexAppInVm();
  const modalApi = win.TeachingHubLessonModal;
  assert.ok(modalApi, 'TeachingHubLessonModal must be exposed');

  function makeDeferred() {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
    return { promise, resolve, reject };
  }

  function makeBox() {
    const buttons = {};
    const box = {
      dataset: {},
      _html: '',
      set innerHTML(val) {
        this._html = val;
        buttons['#btn-grant-handout'] = val.includes('id="btn-grant-handout"')
          ? { disabled: false, onclick: null }
          : null;
        buttons['#btn-revoke-handout'] = val.includes('id="btn-revoke-handout"')
          ? { disabled: false, onclick: null }
          : null;
        const selMatch = val.match(/<option value="([^"]+)"/);
        buttons['#grant-file-sel'] = selMatch ? { value: selMatch[1] } : null;
      },
      get innerHTML() { return this._html; },
      querySelector(sel) { return buttons[sel] || null; }
    };
    return box;
  }

  const catalogFor = (entries, stale = false) => ({ ok: true, schedule_stale: stale, lessons: entries });
  const lessonA = {
    course_id: 'C1',
    lesson_id: 'L1',
    handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: 'Missing A' },
    student_candidates: [{ rel: 'courses/C1/A_Student.pdf', name: 'A_Student.pdf' }]
  };
  const lessonB = {
    course_id: 'C2',
    lesson_id: 'L2',
    handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: 'Missing B' },
    student_candidates: [{ rel: 'courses/C2/B_Student.pdf', name: 'B_Student.pdf' }]
  };

  // Scenario 1: Reversed A -> B responses; late A MUST be discarded and grant targets ONLY B.
  {
    const ctrl = modalApi.createLessonModalController();
    const box = makeBox();
    const dA = makeDeferred();
    const dB = makeDeferred();
    const posted = [];
    const reloads = [];

    const tokA = ctrl.open('C1', 'L1');
    const pA = modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tokA, box,
      loadCatalog: () => dA.promise,
      postGrant: async (p) => { posted.push(p); },
      postRevoke: async () => {},
      onReload: (cid, lid) => reloads.push([cid, lid]),
      onToast: () => {},
      translate: (k) => k
    });
    const tokB = ctrl.open('C2', 'L2');
    const pB = modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tokB, box,
      loadCatalog: () => dB.promise,
      postGrant: async (p) => { posted.push(p); },
      postRevoke: async () => {},
      onReload: (cid, lid) => reloads.push([cid, lid]),
      onToast: () => {},
      translate: (k) => k
    });

    dB.resolve(catalogFor([lessonA, lessonB]));
    assert.equal(await pB, true);
    const htmlB = box.innerHTML;
    assert.ok(htmlB.includes('data-course-id="C2"'));
    assert.ok(htmlB.includes('B_Student.pdf'));

    dA.resolve(catalogFor([lessonA, lessonB]));
    assert.equal(await pA, false);
    assert.equal(box.innerHTML, htmlB);

    await box.querySelector('#btn-grant-handout').onclick();
    assert.deepEqual(
      JSON.parse(JSON.stringify(posted)),
      [{ course_id: 'C2', lesson_id: 'L2', rel_path: 'courses/C2/B_Student.pdf' }]
    );
    assert.deepEqual(JSON.parse(JSON.stringify(reloads)), [['C2', 'L2']]);
  }

  // Scenario 2: Close modal before response arrives -> response discarded cleanly.
  {
    const ctrl = modalApi.createLessonModalController();
    const box = makeBox();
    const d = makeDeferred();
    const tok = ctrl.open('C1', 'L1');
    const p = modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok, box,
      loadCatalog: () => d.promise,
      postGrant: async () => {},
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: (k) => k
    });
    ctrl.close();
    d.resolve(catalogFor([lessonA]));
    assert.equal(await p, false);
    assert.equal(box.innerHTML, '');
  }

  // Scenario 3: Close and reopen SAME lesson A -> first seq response MUST be discarded.
  {
    const ctrl = modalApi.createLessonModalController();
    const box = makeBox();
    const d1 = makeDeferred();
    const d2 = makeDeferred();
    const tok1 = ctrl.open('C1', 'L1');
    const p1 = modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok1, box,
      loadCatalog: () => d1.promise,
      postGrant: async () => {},
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: (k) => k
    });
    ctrl.close();
    const tok2 = ctrl.open('C1', 'L1');
    const p2 = modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok2, box,
      loadCatalog: () => d2.promise,
      postGrant: async () => {},
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: (k) => k
    });
    d2.resolve(catalogFor([lessonA]));
    assert.equal(await p2, true);
    const htmlLatest = box.innerHTML;
    assert.ok(htmlLatest.includes(`data-modal-seq="${tok2.seq}"`));
    d1.resolve(catalogFor([{ ...lessonA, handout_grant: { allowed: true, reason_code: 'OK', file_rel: 'old.pdf' } }]));
    assert.equal(await p1, false);
    assert.equal(box.innerHTML, htmlLatest);
  }

  // Scenario 4: Stale schedule where lesson moved/removed -> no grant button, shows rebuild hint.
  {
    const ctrl = modalApi.createLessonModalController();
    const box = makeBox();
    const tok = ctrl.open('C1', 'MOVED_L1');
    const ok = await modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok, box,
      loadCatalog: async () => catalogFor([lessonB], true),
      postGrant: async () => {},
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: (k) => k
    });
    assert.equal(ok, true);
    assert.ok(box.innerHTML.includes('SCHEDULE_CHANGED_REBUILD_REQUIRED'));
    assert.ok(box.innerHTML.includes('grant_rebuild_hint'));
    assert.equal(box.querySelector('#btn-grant-handout'), null);
  }
});

test('projection_shell initial selection prefers today/next and never auto-projects historical lessons', () => {
  const win = loadProjectionShellInVm();
  const selectInitial = win.TeachingHubProjectionShell.selectInitialProjectionLesson;
  assert.equal(typeof selectInitial, 'function');

  const today = '2026-12-19';
  const histWithDeck = { course_id: 'H', lesson_id: 'H1', date: '2026-09-07', decks: [{ deck_id: 'dh1' }] };
  const histWithDeck2 = { course_id: 'H', lesson_id: 'H2', date: '2026-09-09', decks: [{ deck_id: 'dh2' }] };
  const todayWithDeck = { course_id: 'N', lesson_id: 'N1', date: '2026-12-19', decks: [{ deck_id: 'dn1' }] };
  const todayNoDeck = { course_id: 'N', lesson_id: 'N1', date: '2026-12-19', decks: [] };
  const futureWithDeck = { course_id: 'F', lesson_id: 'F1', date: '2026-12-22', decks: [{ deck_id: 'df1' }] };

  // 1. Historical H1 with deck + today N1 with deck -> selects N1.
  assert.equal(
    selectInitial({ pointer_lesson: { course_id: 'N', lesson_id: 'N1' }, lessons: [histWithDeck, todayWithDeck] }, today).lesson_id,
    'N1'
  );
  // 2. Historical H1 with deck + today N1 without deck -> null (never falls back to H1).
  assert.equal(
    selectInitial({ pointer_lesson: { course_id: 'N', lesson_id: 'N1' }, lessons: [histWithDeck, todayNoDeck] }, today),
    null
  );
  // 3. All historical lessons -> null even if pointer_lesson points to history.
  assert.equal(
    selectInitial({ pointer_lesson: { course_id: 'H', lesson_id: 'H1' }, lessons: [histWithDeck, histWithDeck2] }, today),
    null
  );
  // 4. Historical H1 with deck + next future lesson F1 with deck -> selects F1.
  assert.equal(
    selectInitial({ pointer_lesson: { course_id: 'F', lesson_id: 'F1' }, lessons: [histWithDeck, futureWithDeck] }, today).lesson_id,
    'F1'
  );
});

test('index.html local civil date fixes positive/negative timezone week rollover while preserving UTC ISO arithmetic', () => {
  const win = loadIndexAppInVm();
  const { formatLocalIsoDate, startOfWeekIso, addDaysIso } = win.TeachingHubDateUtils;

  // Deterministic unit checks using local-getter Date-like stubs (platform-independent).
  const makeLocal = (y, m, d) => {
    const dt = new Date(Date.UTC(y, m - 1, d, 12, 0, 0));
    dt.getFullYear = () => y;
    dt.getMonth = () => m - 1;
    dt.getDate = () => d;
    return dt;
  };
  assert.equal(formatLocalIsoDate(makeLocal(2026, 12, 21)), '2026-12-21');
  assert.equal(formatLocalIsoDate(makeLocal(2026, 1, 5)), '2026-01-05');

  // UTC ISO arithmetic stays exact across week boundaries, leap years, and DST transitions.
  assert.equal(startOfWeekIso('2026-12-21'), '2026-12-21');
  assert.equal(startOfWeekIso('2026-12-20'), '2026-12-14');
  assert.equal(addDaysIso('2024-02-28', 1), '2024-02-29');
  assert.equal(addDaysIso('2026-03-08', 1), '2026-03-09');
  assert.equal(addDaysIso('2026-11-01', -1), '2026-10-31');

  // Real timezone subprocess checks on POSIX (IANA TZ supported).
  if (process.platform !== 'win32') {
    const { execFileSync } = require('node:child_process');
    const probe = [
      'const fs = require("node:fs");',
      'const vm = require("node:vm");',
      'const html = fs.readFileSync(process.argv[1], "utf8");',
      'const ms = [...html.matchAll(/<script(?![^>]*\\bsrc=)[^>]*>([\\s\\S]*?)<\\/script>/gi)];',
      'const noop = () => ({ textContent:"", innerHTML:"", placeholder:"", title:"", value:"", className:"", disabled:false, dataset:{}, style:{setProperty(){}}, classList:{toggle(){},add(){},remove(){}}, setAttribute(){}, removeAttribute(){}, getBoundingClientRect:()=>({height:0,left:0,top:0,bottom:0}), querySelector:()=>noop(), querySelectorAll:()=>[], addEventListener(){}, focus(){}, select(){} });',
      'const win = { TeachingHubAdapter: { toLegacyIndex:x=>x, courseCssVars:()=>({}) }, TeachingHubSearch: { prepare: () => [] }, matchMedia: () => ({ matches: false, addEventListener(){} }), addEventListener(){}, scrollY:0, innerWidth:1280, innerHeight:800, scrollTo(){}, open(){} };',
      'vm.runInNewContext(ms[ms.length - 1][1], { window: win, location: { search:"", pathname:"/", href:"http://127.0.0.1:8787/" }, document: { title:"", hidden:false, activeElement:null, documentElement:{lang:"zh-CN",style:{setProperty(){}},classList:{add(){},remove(){}},setAttribute(){},removeAttribute(){},offsetWidth:0}, getElementById:()=>noop(), querySelector:()=>noop(), querySelectorAll:()=>[], addEventListener(){} }, localStorage:{getItem:()=>"en",setItem(){}}, fetch:()=>new Promise(()=>{}), URLSearchParams, Date, setTimeout, clearTimeout, requestAnimationFrame:()=>0, scrollTo(){} });',
      'const u = win.TeachingHubDateUtils;',
      'const d = new Date(process.argv[2]);',
      'const today = u.formatLocalIsoDate(d);',
      'console.log(JSON.stringify({ today, weekStart: u.startOfWeekIso(today) }));'
    ].join('\n');
    const path = require('node:path');
    const idxPath = path.join(__dirname, '..', 'teachinghub', 'web', 'index.html');

    // Beijing Monday 07:30 (UTC 2026-12-20T23:30:00Z) -> today 2026-12-21, weekStart 2026-12-21.
    const sh = JSON.parse(
      execFileSync(process.execPath, ['-e', probe, idxPath, '2026-12-20T23:30:00Z'], {
        env: { ...process.env, TZ: 'Asia/Shanghai' },
        encoding: 'utf8'
      })
    );
    assert.deepEqual(sh, { today: '2026-12-21', weekStart: '2026-12-21' });

    // New York Sunday 22:30 (UTC 2026-12-21T03:30:00Z) -> today 2026-12-20, weekStart 2026-12-14.
    const ny = JSON.parse(
      execFileSync(process.execPath, ['-e', probe, idxPath, '2026-12-21T03:30:00Z'], {
        env: { ...process.env, TZ: 'America/New_York' },
        encoding: 'utf8'
      })
    );
    assert.deepEqual(ny, { today: '2026-12-20', weekStart: '2026-12-14' });
  }
});

test('index.html lesson modal blocks grant on same-ID swapped slot until rebuild while keeping unaffected slots operable', async () => {
  const win = loadIndexAppInVm();
  const modalApi = win.TeachingHubLessonModal;
  assert.equal(typeof modalApi.isLessonEntryDriftedFromSlot, 'function');

  function formatTemplate(key, vars) {
    if (!vars) return key;
    return `${key}:${vars.date || ''}${vars.period || ''} · ${vars.title || ''}`;
  }

  function makeHarness(initialSlot, linkedMaterials) {
    const header = {
      '#modal-lesson-meta': { textContent: `${initialSlot.course_id} · ${initialSlot.date} · ${initialSlot.period}` },
      '#modal-lesson-title': { textContent: initialSlot.title },
      '#modal-lesson-id-meta': {
        textContent: `course_id=${initialSlot.course_id} · lesson_id=${initialSlot.lesson_id} (${initialSlot.lesson_id_source})`
      },
      '#modal-linked-materials': { textContent: linkedMaterials.join(', ') }
    };
    const buttons = {};
    const box = {
      dataset: {},
      _html: '',
      set innerHTML(val) {
        this._html = val;
        buttons['#btn-grant-handout'] = val.includes('id="btn-grant-handout"')
          ? { disabled: false, onclick: null }
          : null;
        buttons['#btn-revoke-handout'] = val.includes('id="btn-revoke-handout"')
          ? { disabled: false, onclick: null }
          : null;
        const selMatch = val.match(/<option value="([^"]+)"/);
        buttons['#grant-file-sel'] = selMatch ? { value: selMatch[1] } : null;
      },
      get innerHTML() { return this._html; },
      querySelector(sel) { return buttons[sel] || null; }
    };
    return { header, box };
  }

  const staleSlot = {
    course_id: 'CALC1',
    lesson_id: 'CALC1@2026-09-09@P1',
    lesson_id_source: 'slot_derived',
    lesson_content_sha256: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
    date: '2026-09-09',
    period: 'P1',
    title: 'Limits Practice Slot',
    kind: 'lesson'
  };
  const liveSwappedEntry = {
    course_id: 'CALC1',
    course_name: 'Calculus I',
    lesson_id: 'CALC1@2026-09-09@P1',
    lesson_id_source: 'slot_derived',
    lesson_content_sha256: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
    date: '2026-09-09',
    period: 'P1',
    title: 'Derivatives Slot',
    kind: 'lesson',
    handout_grant: { allowed: false, reason_code: 'STALE_SLOT_CONTENT_DRIFT', reason: 'Swapped on disk' },
    student_candidates: [{ rel: 'courses/Calc1/worksheets/L09_Derivatives_Student.pdf', name: 'L09_Derivatives_Student.pdf' }]
  };
  const unaffectedSlot = {
    course_id: 'CALC1',
    lesson_id: 'CALC1-L01',
    lesson_id_source: 'explicit',
    lesson_content_sha256: 'cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333',
    date: '2026-09-07',
    period: 'P1',
    title: 'Limits Intro',
    kind: 'lesson'
  };
  const unaffectedEntry = {
    ...unaffectedSlot,
    course_name: 'Calculus I',
    handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: 'Not granted yet' },
    student_candidates: [{ rel: 'courses/Calc1/worksheets/L01_Limits_Student.pdf', name: 'L01_Limits_Student.pdf' }]
  };

  // A: Same-ID swapped slot with stale index and STALE_SLOT_CONTENT_DRIFT ->
  //    keeps indexed title (matching linked old handout), reports live schedule change ONLY in grant box,
  //    and blocks grant action until rebuild.
  {
    const ctrl = modalApi.createLessonModalController();
    const { header, box } = makeHarness(staleSlot, ['L09_Limits_Practice_Student.pdf']);
    const tok = ctrl.open(staleSlot.course_id, staleSlot.lesson_id);
    const posted = [];
    const ok = await modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok, box, slot: staleSlot,
      loadCatalog: async () => ({
        ok: true,
        schedule_stale: true,
        schedule_error: null,
        lessons: [unaffectedEntry, liveSwappedEntry]
      }),
      postGrant: async (p) => { posted.push(p); },
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: formatTemplate
    });
    assert.equal(ok, true);
    assert.equal(header['#modal-lesson-title'].textContent, 'Limits Practice Slot');
    assert.equal(header['#modal-linked-materials'].textContent, 'L09_Limits_Practice_Student.pdf');
    assert.equal(box.querySelector('#btn-grant-handout'), null);
    assert.ok(box.innerHTML.includes('STALE_SLOT_CONTENT_DRIFT'));
    assert.ok(box.innerHTML.includes('grant_stale_hint'));
    assert.ok(box.innerHTML.includes('id="grant-live-slot-diff"'));
    assert.ok(box.innerHTML.includes('Derivatives Slot'));
    assert.equal(posted.length, 0);
  }

  // B: Same-ID swapped slot with no prior grant (GRANT_MISSING) before rebuild ->
  //    still keeps indexed title, reports live title in grant box, and blocks grant.
  {
    const ctrl = modalApi.createLessonModalController();
    const { header, box } = makeHarness(staleSlot, ['L09_Limits_Practice_Student.pdf']);
    const tok = ctrl.open(staleSlot.course_id, staleSlot.lesson_id);
    const ok = await modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok, box, slot: staleSlot,
      loadCatalog: async () => ({
        ok: true,
        schedule_stale: true,
        schedule_error: null,
        lessons: [{
          ...liveSwappedEntry,
          handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: 'No grant' }
        }]
      }),
      postGrant: async () => { assert.fail('must not post grant on drifted slot'); },
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: formatTemplate
    });
    assert.equal(ok, true);
    assert.equal(header['#modal-lesson-title'].textContent, 'Limits Practice Slot');
    assert.equal(header['#modal-linked-materials'].textContent, 'L09_Limits_Practice_Student.pdf');
    assert.equal(box.querySelector('#btn-grant-handout'), null);
    assert.ok(box.innerHTML.includes('SCHEDULE_CHANGED_REBUILD_REQUIRED'));
    assert.ok(box.innerHTML.includes('id="grant-live-slot-diff"'));
    assert.ok(box.innerHTML.includes('Derivatives Slot'));
  }

  // C: Unaffected slot while another slot makes schedule_stale=true -> remains operable with no drift notice.
  {
    const ctrl = modalApi.createLessonModalController();
    const { header, box } = makeHarness(unaffectedSlot, ['L01_Limits_Student.pdf']);
    const tok = ctrl.open(unaffectedSlot.course_id, unaffectedSlot.lesson_id);
    const ok = await modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok, box, slot: unaffectedSlot,
      loadCatalog: async () => ({
        ok: true,
        schedule_stale: true,
        schedule_error: null,
        lessons: [unaffectedEntry, liveSwappedEntry]
      }),
      postGrant: async () => {},
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: formatTemplate
    });
    assert.equal(ok, true);
    assert.equal(header['#modal-lesson-title'].textContent, 'Limits Intro');
    assert.ok(box.querySelector('#btn-grant-handout'));
    assert.ok(!box.innerHTML.includes('id="grant-live-slot-diff"'));
  }

  // D: After rebuild, snapshot slot and linked material match live entry ->
  //    new title + new linked material + grant button restored cleanly with no drift notice.
  {
    const rebuiltSlot = {
      ...staleSlot,
      title: liveSwappedEntry.title,
      lesson_content_sha256: liveSwappedEntry.lesson_content_sha256
    };
    const ctrl = modalApi.createLessonModalController();
    const { header, box } = makeHarness(rebuiltSlot, ['L09_Derivatives_Student.pdf']);
    const tok = ctrl.open(rebuiltSlot.course_id, rebuiltSlot.lesson_id);
    const posted = [];
    const ok = await modalApi.loadLessonGrantIntoBox({
      modalCtrl: ctrl, token: tok, box, slot: rebuiltSlot,
      loadCatalog: async () => ({
        ok: true,
        schedule_stale: false,
        schedule_error: null,
        lessons: [{
          ...liveSwappedEntry,
          handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: 'No grant' }
        }]
      }),
      postGrant: async (p) => { posted.push(p); },
      postRevoke: async () => {},
      onReload: () => {},
      onToast: () => {},
      translate: formatTemplate
    });
    assert.equal(ok, true);
    assert.equal(header['#modal-lesson-title'].textContent, 'Derivatives Slot');
    assert.equal(header['#modal-linked-materials'].textContent, 'L09_Derivatives_Student.pdf');
    assert.ok(!box.innerHTML.includes('id="grant-live-slot-diff"'));
    assert.ok(box.querySelector('#btn-grant-handout'));
    await box.querySelector('#btn-grant-handout').onclick();
    assert.deepEqual(
      JSON.parse(JSON.stringify(posted)),
      [{
        course_id: 'CALC1',
        lesson_id: 'CALC1@2026-09-09@P1',
        rel_path: 'courses/Calc1/worksheets/L09_Derivatives_Student.pdf'
      }]
    );
  }
});

test('partitionLessonRecords isolates slot_derived history (including legacy suffix-less keys) while keeping explicit slots current', () => {
  const win = loadIndexAppInVm();
  const { partitionLessonRecords, isPriorSlotFeedback } = win.TeachingHubLessonScope;
  const shaA = 'a'.repeat(64);
  const shaB = 'b'.repeat(64);
  const slotId = 'CALC1@2026-09-08@P1';

  const derivedSlotB = {
    course_id: 'CALC1',
    lesson_id: slotId,
    lesson_id_source: 'slot_derived',
    lesson_content_sha256: shaB
  };
  const derivedSlotA = { ...derivedSlotB, lesson_content_sha256: shaA };
  const explicitSlot = {
    course_id: 'CALC1',
    lesson_id: 'CALC1-L01',
    lesson_id_source: 'explicit',
    lesson_content_sha256: shaB
  };

  const feedback = [
    { id: 'fb-a', scope: 'lesson', course_id: 'CALC1', lesson_id: slotId, lesson_content_sha256: shaA, note: 'Old A' },
    { id: 'fb-legacy', scope: 'lesson', course_id: 'CALC1', lesson_id: slotId, note: 'Legacy no sha' },
    { id: 'fb-b', scope: 'lesson', course_id: 'CALC1', lesson_id: slotId, lesson_content_sha256: shaB, note: 'Current B' },
    { id: 'fb-exp', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1-L01', note: 'Explicit note' },
    { id: 'fb-exp-sha', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1-L01', lesson_content_sha256: shaA, note: 'Explicit older sha' },
    { id: 'fb-course', scope: 'course', course_id: 'CALC1', lesson_id: null, note: 'Course level' }
  ];
  const printItems = {
    [`lesson:CALC1:${slotId}`]: { ready: true, printed: true, updated_at: '2026-09-07T00:00:00Z' },
    [`lesson:CALC1:${slotId}#${shaA}`]: { ready: true, printed: true, lesson_content_sha256: shaA, updated_at: '2026-09-08T00:00:00Z' },
    [`lesson:CALC1:${slotId}#${shaB}`]: { ready: false, printed: false, lesson_content_sha256: shaB },
    [`lesson:CALC1:${slotId}-OTHER#${shaA}`]: { ready: true, printed: true },
    'lesson:CALC1:CALC1-L01': { ready: true, printed: true }
  };

  // Rescheduled slot B: sees only shaB as current; shaA and legacy no-suffix/no-sha move to history.
  const partB = partitionLessonRecords(derivedSlotB, feedback, printItems);
  assert.equal(partB.printKey, `lesson:CALC1:${slotId}#${shaB}`);
  assert.equal(partB.printState.ready, false);
  assert.deepEqual(Array.from(partB.currentFeedback.map((e) => e.id)), ['fb-b']);
  assert.deepEqual(Array.from(partB.historyFeedback.map((e) => e.id)), ['fb-a', 'fb-legacy']);
  assert.deepEqual(
    Array.from(partB.historyPrint.map((p) => p.key)),
    [`lesson:CALC1:${slotId}`, `lesson:CALC1:${slotId}#${shaA}`]
  );

  // Unchanged slot A: continues seeing shaA as current while shaB/legacy sit in history.
  const partA = partitionLessonRecords(derivedSlotA, feedback, printItems);
  assert.equal(partA.printState.printed, true);
  assert.deepEqual(Array.from(partA.currentFeedback.map((e) => e.id)), ['fb-a']);

  // Explicit slot: all matching lesson feedback & base print key remain current with empty history.
  const partExp = partitionLessonRecords(explicitSlot, feedback, printItems);
  assert.equal(partExp.printKey, 'lesson:CALC1:CALC1-L01');
  assert.equal(partExp.printState.printed, true);
  assert.deepEqual(Array.from(partExp.currentFeedback.map((e) => e.id)), ['fb-exp', 'fb-exp-sha']);
  assert.deepEqual(Array.from(partExp.historyFeedback), []);
  assert.deepEqual(Array.from(partExp.historyPrint), []);

  // Classic isPriorSlotFeedback flags old-sha, legacy no-sha, deleted-slot, and explicit-with-sha entries as read-only.
  const schedules = [derivedSlotB, explicitSlot];
  assert.equal(isPriorSlotFeedback(feedback[0], schedules), true, 'old sha on slot_derived is prior read-only');
  assert.equal(isPriorSlotFeedback(feedback[1], schedules), true, 'legacy no-sha on slot_derived is prior read-only');
  assert.equal(isPriorSlotFeedback(feedback[2], schedules), false, 'current sha on slot_derived is editable');
  assert.equal(isPriorSlotFeedback(feedback[3], schedules), false, 'normal explicit entry is editable');
  assert.equal(isPriorSlotFeedback(feedback[4], schedules), true, 'explicit slot rejects stale sha entry');
  assert.equal(isPriorSlotFeedback(feedback[5], schedules), false, 'course-level feedback is always editable');
  assert.equal(
    isPriorSlotFeedback({ id: 'fb-del', scope: 'lesson', course_id: 'CALC1', lesson_id: 'GONE' }, schedules),
    true,
    'deleted lesson feedback is prior read-only'
  );
});

test('ported index.html inline scripts parse cleanly with valid JavaScript syntax', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const html = fs.readFileSync(path.join(__dirname, '..', 'teachinghub', 'web', 'index.html'), 'utf8');
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  assert.ok(matches.length >= 2, 'Expected theme bootstrap and main inline scripts in index.html');
  for (const m of matches) {
    assert.doesNotThrow(() => new vm.Script(m[1]));
  }
});

test('adapter.js maps OSS index immutably while preserving lesson IDs, fingerprints, full units, and course CSS vars', () => {
  const Adapter = require('../teachinghub/web/adapter.js');
  const sha = 'c'.repeat(64);
  const raw = {
    schema_version: 'teachinghub-index-1',
    built_at: '2026-09-07T08:00:00Z',
    workspace_name: 'Demo',
    locale: 'zh-CN',
    courses: [
      { id: 'CALC1', name: 'Calculus I', short: 'Calc I', color: '#2C5D82', topics: { '1.1': 'Limits' } },
      { id: 'PHYS1', name: 'Physics I', short: 'Phys I', color: '#2E6F56', topics: { '2.1': 'Energy' } }
    ],
    taxonomy: { kinds: ['slides', 'ws', 'hw'], audiences: ['student', 'teacher', 'unknown'] },
    schedules: [
      {
        course_id: 'CALC1',
        lesson_id: 'CALC1@2026-09-07@P1',
        lesson_id_source: 'slot_derived',
        lesson_content_sha256: sha,
        date: '2026-09-07',
        period: 'P1',
        start_time: '08:30',
        end_time: '09:20',
        title: 'Limits Intro',
        kind: 'lesson',
        topics: ['1.1', '2.3'],
        notes: 'Use graph'
      }
    ],
    holidays: [{ date: '2026-10-01', name: 'Autumn Break', kind: 'holiday' }],
    materials: [
      {
        id: 'mat-1',
        course: 'CALC1',
        rel: 'courses/Calc1/U1_Limits.pdf',
        name: 'U1_Limits.pdf',
        ext: 'pdf',
        kind: 'slides',
        audience: 'teacher',
        status: 'current',
        units: [1, 2],
        topics: ['1.1'],
        lesson_id: 'CALC1@2026-09-07@P1'
      }
    ],
    fingerprint: { hash: 'f'.repeat(64), file_count: 1 }
  };
  const before = JSON.parse(JSON.stringify(raw));
  const legacy = Adapter.toLegacyIndex(raw);

  assert.deepEqual(raw, before, 'adapter must never mutate input object');
  assert.equal(legacy.schedule.length, 1);
  assert.equal(legacy.schedules.length, 1);
  assert.equal(legacy.schedule[0].lesson_id, 'CALC1@2026-09-07@P1');
  assert.equal(legacy.schedule[0].lesson_id_source, 'slot_derived');
  assert.equal(legacy.schedule[0].lesson_content_sha256, sha);
  assert.deepEqual(legacy.schedule[0].units, [1, 2]);
  assert.equal(legacy.schedule[0].unit, 1);
  assert.equal(legacy.schedule[0].course, 'CALC1');
  assert.equal(legacy.schedule[0].focus, 'Limits Intro');
  assert.equal(legacy.schedule[0].time, '08:30–09:20');
  assert.deepEqual(legacy.schedule[0].materials, ['mat-1']);
  assert.deepEqual(legacy.materials[0].units, [1, 2]);
  assert.equal(legacy.materials[0].unit, 1);
  assert.equal(legacy.calendar_adjustments.school_closures.length, 1);
  assert.equal(legacy.calendar_adjustments.school_closures[0].label, 'Autumn Break');

  const vars = Adapter.courseCssVars(raw);
  assert.equal(vars['--CALC1'], '#2C5D82');
  assert.equal(vars['--CALC1-soft'], 'rgba(44,93,130,0.09)');
  assert.equal(vars['--CALC1-bd'], 'rgba(44,93,130,0.22)');
  assert.equal(vars['--PHYS1'], '#2E6F56');
});

function loadPortedHomeInVm(searchStr = '') {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const Adapter = require('../teachinghub/web/adapter.js');
  const html = fs.readFileSync(path.join(__dirname, '..', 'teachinghub', 'web', 'index.html'), 'utf8');
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  const appScript = matches[matches.length - 1][1];
  const noopEl = () => ({
    textContent: '',
    innerHTML: '',
    placeholder: '',
    title: '',
    value: '',
    className: '',
    disabled: false,
    dataset: {},
    style: { setProperty() {} },
    classList: { toggle() {}, add() {}, remove() {} },
    setAttribute() {},
    removeAttribute() {},
    getBoundingClientRect: () => ({ height: 0, left: 0, top: 0, bottom: 0 }),
    querySelector: () => noopEl(),
    querySelectorAll: () => [],
    addEventListener() {},
    focus() {},
    select() {}
  });
  const win = {
    TeachingHubAdapter: Adapter,
    TeachingHubSearch: Search,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener() {},
    scrollY: 0,
    innerWidth: 1280,
    innerHeight: 800,
    scrollTo() {},
    open() {}
  };
  const loc = { search: searchStr, href: 'http://127.0.0.1:8787/' + searchStr };
  const sandbox = {
    window: win,
    location: loc,
    document: {
      title: '',
      hidden: false,
      activeElement: null,
      documentElement: {
        lang: 'zh-CN',
        style: { setProperty() {} },
        classList: { add() {}, remove() {} },
        setAttribute() {},
        removeAttribute() {},
        offsetWidth: 0
      },
      getElementById: () => noopEl(),
      querySelector: () => noopEl(),
      querySelectorAll: () => [],
      addEventListener() {}
    },
    localStorage: { getItem: () => '', setItem() {} },
    fetch: () => new Promise(() => {}),
    URLSearchParams,
    Date,
    setTimeout,
    clearTimeout,
    requestAnimationFrame: () => 0,
    scrollTo: () => {}
  };
  vm.runInNewContext(appScript, sandbox);
  return { win, loc, html };
}

test('projection_shell honors explicit ?course_id & ?lesson_id target and stays in selection state when unavailable', () => {
  const win = loadProjectionShellInVm();
  const { parseRequestedProjectionTarget, selectInitialProjectionLesson } = win.TeachingHubProjectionShell;
  assert.equal(typeof parseRequestedProjectionTarget, 'function');

  assert.deepEqual(
    JSON.parse(JSON.stringify(parseRequestedProjectionTarget('?course_id=PHYS1&lesson_id=PHYS1-L01'))),
    { course_id: 'PHYS1', lesson_id: 'PHYS1-L01' }
  );
  assert.equal(parseRequestedProjectionTarget(''), null);
  assert.equal(parseRequestedProjectionTarget('?'), null);

  const today = '2026-12-19';
  const calcL01 = { course_id: 'CALC1', lesson_id: 'CALC1-L01', date: '2026-12-21', decks: [{ deck_id: 'd_calc' }] };
  const calcL02NoDeck = { course_id: 'CALC1', lesson_id: 'CALC1-L02', date: '2026-12-23', decks: [] };
  const physL01 = { course_id: 'PHYS1', lesson_id: 'PHYS1-L01', date: '2026-12-22', decks: [{ deck_id: 'd_phys' }] };
  const physHist = { course_id: 'PHYS1', lesson_id: 'PHYS1-H1', date: '2026-09-08', decks: [{ deck_id: 'd_hist' }] };
  const catalog = {
    pointer_lesson: { course_id: 'CALC1', lesson_id: 'CALC1-L01' },
    lessons: [calcL01, calcL02NoDeck, physL01, physHist]
  };

  // Explicit second course target selects PHYS1-L01 instead of default pointer CALC1-L01.
  const picked = selectInitialProjectionLesson(catalog, today, { course_id: 'PHYS1', lesson_id: 'PHYS1-L01' });
  assert.equal(picked && picked.lesson_id, 'PHYS1-L01');

  // Explicit historical click target is still honored because teacher explicitly chose it.
  const pickedHist = selectInitialProjectionLesson(catalog, today, { course_id: 'PHYS1', lesson_id: 'PHYS1-H1' });
  assert.equal(pickedHist && pickedHist.lesson_id, 'PHYS1-H1');

  // Unavailable target (non-existent lesson, lesson without deck, or partial params) MUST return null
  // and MUST NOT fall back to CALC1-L01.
  assert.equal(
    selectInitialProjectionLesson(catalog, today, { course_id: 'PHYS1', lesson_id: 'MISSING' }),
    null
  );
  assert.equal(
    selectInitialProjectionLesson(catalog, today, { course_id: 'CALC1', lesson_id: 'CALC1-L02' }),
    null
  );
  assert.equal(
    selectInitialProjectionLesson(catalog, today, { course_id: 'PHYS1', lesson_id: '' }),
    null
  );

  // Without explicit query target, default pointer behavior stays unchanged.
  assert.equal(selectInitialProjectionLesson(catalog, today, null).lesson_id, 'CALC1-L01');
});

test('index.html parses ?view, ?q, and deep-link pathnames (/recent, /materials) cleanly', () => {
  const { win } = loadPortedHomeInVm();
  const home = win.TeachingHubHome;
  assert.ok(home && typeof home.parseHomeInitialParams === 'function');

  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=recent', '/'))),
    { view: 'recent', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=operations', '/'))),
    { view: 'ops', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=search&q=Limits', '/'))),
    { view: 'cal', query: 'Limits' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?q=Limits', '/'))),
    { view: 'cal', query: 'Limits' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=book', '/'))),
    { view: 'book', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('', '/'))),
    { view: 'cal', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('', '/recent'))),
    { view: 'recent', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('', '/materials'))),
    { view: 'library', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=unknown', '/'))),
    { view: 'cal', query: '' }
  );
});

test('ported index.html builds slot projection URLs, respects hide_ordinary_weekends, keeps Today on local date, and computes real 14-day prep bar state', () => {
  const { win, html } = loadPortedHomeInVm();
  const home = win.TeachingHubHome;
  assert.ok(home, 'TeachingHubHome helpers must be exposed');

  // 1. Slot projection URL preserves course_id & lesson_id.
  assert.equal(
    home.projectionUrlForSlot({ course_id: 'PHYS1', lesson_id: 'PHYS1-L01' }),
    '/projection?course_id=PHYS1&lesson_id=PHYS1-L01'
  );
  assert.equal(home.projectionUrlForSlot(null), '/projection');

  // 2. "Today" actions must stay on local todayISO(), never jumping via nearestDay(todayISO()).
  assert.equal(html.includes('cur=nearestDay(todayISO())'), false);

  // 3. hide_ordinary_weekends controls whether ordinary Saturday/Sunday appear in calendarWeekMap().
  const baseRaw = {
    schema_version: 'teachinghub-index-1',
    built_at: '2026-12-19T08:00:00Z',
    workspace_name: 'Synthetic',
    locale: 'zh-CN',
    courses: [
      { id: 'CALC1', name: 'Calculus I', short: 'Calc I', color: '#2C5D82', topics: { '1.1': 'Limits' } },
      { id: 'PHYS1', name: 'Physics I', short: 'Phys I', color: '#2E6F56', topics: { '1.1': 'Kinematics' } }
    ],
    calendar: { hide_ordinary_weekends: true },
    schedules: [
      {
        course_id: 'CALC1',
        lesson_id: 'CALC1-L01',
        lesson_id_source: 'explicit',
        lesson_content_sha256: 'a'.repeat(64),
        date: '2026-12-21',
        period: 'P1',
        title: 'Limits Intro',
        kind: 'lesson',
        topics: ['1.1']
      },
      {
        course_id: 'CALC1',
        lesson_id: 'CALC1@2026-12-24@P1',
        lesson_id_source: 'slot_derived',
        lesson_content_sha256: 'b'.repeat(64),
        date: '2026-12-24',
        period: 'P1',
        title: 'Unit 1 Limits Quiz',
        kind: 'quiz',
        topics: ['1.1']
      }
    ],
    holidays: [],
    materials: [
      {
        id: 'm_quiz_stu',
        course: 'CALC1',
        rel: 'courses/CALC1/quizzes/U1_Limits_Quiz_Student.pdf',
        name: 'U1_Limits_Quiz_Student.pdf',
        ext: 'pdf',
        kind: 'quiz',
        audience: 'student',
        status: 'current',
        units: [1],
        topics: ['1.1'],
        lesson_id: 'CALC1@2026-12-24@P1'
      }
    ]
  };

  home.applyRawIndex(baseRaw);
  assert.equal(home.calendarHideOrdinaryWeekends(), true);
  const hiddenWeek = [...home.calendarWeekMap().values()][0];
  assert.deepEqual(
    [...hiddenWeek.keys()],
    ['2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24', '2026-12-25']
  );

  home.applyRawIndex({ ...baseRaw, calendar: { hide_ordinary_weekends: false } });
  assert.equal(home.calendarHideOrdinaryWeekends(), false);
  const shownWeek = [...home.calendarWeekMap().values()][0];
  assert.deepEqual(
    [...shownWeek.keys()],
    ['2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24', '2026-12-25', '2026-12-26', '2026-12-27']
  );

  // 4. 14-day prep bar uses eae592c fingerprint key and never renders unknown/loading/error as zero.
  const shaOld = '1'.repeat(64);
  const shaCur = 'b'.repeat(64);
  const derivedQuizSlot = {
    id: 2,
    course: 'CALC1',
    course_id: 'CALC1',
    lesson_id: 'CALC1@2026-12-24@P1',
    lesson_id_source: 'slot_derived',
    lesson_content_sha256: shaCur,
    date: '2026-12-24',
    focus: 'Unit 1 Limits Quiz',
    kind: 'quiz',
    materials: ['m_quiz_stu']
  };
  const mbMap = { m_quiz_stu: baseRaw.materials[0] };
  assert.equal(home.lessonPrintKey(derivedQuizSlot), `lesson:CALC1:CALC1@2026-12-24@P1#${shaCur}`);

  // Legacy suffix-less or old-sha printed record MUST NOT mark the rescheduled slot as printed.
  const stalePrintState = {
    'lesson:CALC1:CALC1@2026-12-24@P1': { printed: true, ready: true },
    [`lesson:CALC1:CALC1@2026-12-24@P1#${shaOld}`]: { printed: true, ready: true }
  };
  const pendingStale = home.collectUpcomingPrepItems(
    [derivedQuizSlot],
    mbMap,
    stalePrintState,
    '2026-12-19',
    new Set(['CALC1'])
  );
  assert.equal(pendingStale.length, 1);
  assert.equal(pendingStale[0].lessonId, 'CALC1@2026-12-24@P1');
  assert.equal(pendingStale[0].pdfCount, 1);

  // Exact matching sha printed record clears the pending item.
  const exactPrintState = {
    [`lesson:CALC1:CALC1@2026-12-24@P1#${shaCur}`]: { printed: true, ready: true }
  };
  const pendingExact = home.collectUpcomingPrepItems(
    [derivedQuizSlot],
    mbMap,
    exactPrintState,
    '2026-12-19',
    new Set(['CALC1'])
  );
  assert.equal(pendingExact.length, 0);

  // Loading & error states must NEVER claim "暂无待打印特殊材料".
  const loadingHtml = home.renderStickyPrepBar({ opsStatus: 'loading', ops: null });
  assert.ok(loadingHtml.includes('data-prep-state="loading"'));
  assert.equal(loadingHtml.includes('暂无待打印特殊材料'), false);

  const errHtml = home.renderStickyPrepBar({ opsStatus: 'error', ops: null });
  assert.ok(errHtml.includes('data-prep-state="unavailable"'));
  assert.equal(errHtml.includes('暂无待打印特殊材料'), false);

  const activeHtml = home.renderStickyPrepBar({
    opsStatus: 'ready',
    ops: { print_state: stalePrintState },
    schedule: [derivedQuizSlot],
    mbMap,
    todayIso: '2026-12-19',
    courses: new Set(['CALC1'])
  });
  assert.ok(activeHtml.includes('data-prep-count="1"'));
  assert.ok(activeHtml.includes('Unit 1 Limits Quiz'));
  assert.equal(activeHtml.includes('暂无待打印特殊材料'), false);

  const emptyHtml = home.renderStickyPrepBar({
    opsStatus: 'ready',
    ops: { print_state: exactPrintState },
    schedule: [derivedQuizSlot],
    mbMap,
    todayIso: '2026-12-19',
    courses: new Set(['CALC1'])
  });
  assert.ok(emptyHtml.includes('data-prep-state="empty"'));
  assert.ok(emptyHtml.includes('暂无待打印特殊材料'));
});

test('ported index.html Step 2: search filters, conservative audience, recent range/categories, and booklets isolation', () => {
  const { win, html } = loadPortedHomeInVm();
  const home = win.TeachingHubHome;
  assert.ok(home);

  // Local file actions MUST be disabled by default until server explicitly advertises opt-in capability.
  assert.equal(home.canUseLocalFileActions(), false);

  // 1. Initial URL params on "/".
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=recent'))),
    { view: 'recent', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=book&q=Limits'))),
    { view: 'book', query: 'Limits' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=library'))),
    { view: 'library', query: '' }
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(home.parseHomeInitialParams(''))),
    { view: 'cal', query: '' }
  );

  // 2. Conservative audience check: student strictly excludes unknown/missing audience.
  assert.equal(home.audOK({ audience: 'student' }, 'student'), true);
  assert.equal(home.audOK({ audience: 'unknown' }, 'student'), false);
  assert.equal(home.audOK({}, 'student'), false);
  assert.equal(home.audOK({ audience: 'unknown' }, 'unknown'), true);
  assert.equal(home.audOK({}, 'unknown'), true);
  assert.equal(home.audOK({ audience: 'unknown' }, ''), true);

  // 3. Home search honors bilingual query, conservative audience, and empty course selection.
  const searchResAll = home.runHomeSearch('极限', {
    docs: DOCS,
    topicNames: TOPIC_NAMES,
    courses: COURSES,
    filters: { courses: new Set(['CALC1', 'PHYS1', 'HIST2']), kinds: new Set(), aud: '', arch: false, src: false }
  });
  assert.equal(searchResAll.totalHits, 2);
  assert.equal(searchResAll.emptyCourseSelection, false);

  const searchResStudent = home.runHomeSearch('derivatives', {
    docs: DOCS,
    topicNames: TOPIC_NAMES,
    courses: COURSES,
    filters: { courses: new Set(['CALC1']), kinds: new Set(), aud: 'student', arch: false, src: false }
  });
  assert.equal(searchResStudent.totalHits, 0, 'unknown audience doc must not match student filter');

  const searchResEmptyCourses = home.runHomeSearch('limits', {
    docs: DOCS,
    topicNames: TOPIC_NAMES,
    courses: COURSES,
    filters: { courses: new Set(), kinds: new Set(), aud: '', arch: false, src: false }
  });
  assert.equal(searchResEmptyCourses.emptyCourseSelection, true);
  assert.equal(searchResEmptyCourses.totalHits, 0);

  // 4. Recent date range validation & inclusive filtering + 0374fc1 cross-unit non-collapse.
  const r30 = home.resolveRecentRange({ mode: 'days', days: 30 }, '2026-12-20');
  assert.equal(r30.error, '');
  assert.equal(r30.start, '2026-11-21');
  assert.equal(r30.end, '2026-12-20');
  assert.equal(r30.fetchDays, 30);

  const rBadOrder = home.resolveRecentRange({ mode: 'range', start: '2026-12-20', end: '2026-12-01' }, '2026-12-20');
  assert.ok(rBadOrder.error.length > 0);

  const rBadDays = home.resolveRecentRange({ mode: 'days', days: 0 }, '2026-12-20');
  assert.ok(rBadDays.error.length > 0);

  const rRange = home.resolveRecentRange({ mode: 'range', start: '2026-11-01', end: '2026-11-30' }, '2026-12-20');
  assert.equal(rRange.error, '');
  assert.ok(rRange.fetchDays >= 50);

  const recentMaterials = [
    {
      id: 'v1',
      course: 'CALC1',
      kind: 'notes',
      audience: 'student',
      status: 'current',
      version: '1',
      name: 'U1_Limits_Notes_Student_v1.pdf',
      rel: 'courses/CALC1/notes/U1_Limits_Notes_Student_v1.pdf',
      mtime_iso: '2026-11-10T10:00:00Z',
      units: [1]
    },
    {
      id: 'v2',
      course: 'CALC1',
      kind: 'notes',
      audience: 'student',
      status: 'current',
      version: '2',
      name: 'U1_Limits_Notes_Student_v2.pdf',
      rel: 'courses/CALC1/notes/U1_Limits_Notes_Student_v2.pdf',
      mtime_iso: '2026-11-15T10:00:00Z',
      units: [1]
    },
    {
      id: 'v3',
      course: 'CALC1',
      kind: 'notes',
      audience: 'student',
      status: 'current',
      version: '3',
      name: 'U1_Limits_Notes_Student_v3.pdf',
      rel: 'courses/CALC1/notes/U1_Limits_Notes_Student_v3.pdf',
      mtime_iso: '2026-11-20T10:00:00Z',
      units: [1]
    },
    {
      id: 'r1',
      course: 'CALC1',
      kind: 'ws',
      audience: 'student',
      status: 'current',
      name: 'Review_Student.pdf',
      rel: 'courses/CALC1/u1/Review_Student.pdf',
      mtime_iso: '2026-11-25T10:00:00Z',
      units: [1]
    },
    {
      id: 'r2',
      course: 'CALC1',
      kind: 'ws',
      audience: 'student',
      status: 'current',
      name: 'Review_Student.pdf',
      rel: 'courses/CALC1/u2/Review_Student.pdf',
      mtime_iso: '2026-11-25T10:00:00Z',
      units: [2]
    },
    {
      id: 'r3',
      course: 'CALC1',
      kind: 'ws',
      audience: 'unknown',
      status: 'current',
      name: 'U1_Unlabeled.pdf',
      rel: 'courses/CALC1/u1/U1_Unlabeled.pdf',
      mtime_iso: '2026-11-25T10:00:00Z',
      units: [1]
    },
    {
      id: 'r4',
      course: 'CALC1',
      kind: 'quiz',
      audience: 'student',
      status: 'current',
      name: 'Dec_Quiz_Student.pdf',
      rel: 'courses/CALC1/Dec_Quiz_Student.pdf',
      mtime_iso: '2026-12-18T10:00:00Z',
      units: [3]
    }
  ];
  const calcStuFilter = { courses: new Set(['CALC1']), kinds: new Set(), aud: 'student', arch: false, src: false };

  // Filter-before-collapse: query ONLY v2's day -> shows ONLY v2, count=1, no v1/v3 history!
  const onlyV2 = home.buildRecentGroups(
    recentMaterials,
    home.resolveRecentRange({ mode: 'range', start: '2026-11-15', end: '2026-11-15' }, '2026-12-20'),
    calcStuFilter,
    ''
  );
  assert.equal(onlyV2.length, 1);
  assert.equal(onlyV2[0].id, 'v2');
  assert.equal(onlyV2[0].history_count, 0);
  assert.deepEqual(Array.from(onlyV2[0].history), []);

  // Query first two days (v1 + v2) -> shows v2 as representative with v1 in history, count=2, v3 excluded!
  const firstTwoDays = home.buildRecentGroups(
    recentMaterials,
    home.resolveRecentRange({ mode: 'range', start: '2026-11-10', end: '2026-11-15' }, '2026-12-20'),
    calcStuFilter,
    ''
  );
  assert.equal(firstTwoDays.length, 1);
  assert.equal(firstTwoDays[0].id, 'v2');
  assert.equal(firstTwoDays[0].history_count, 1);
  assert.deepEqual(Array.from(firstTwoDays[0].history, (h) => h.id), ['v1']);

  // Query all three days (v1 + v2 + v3) -> collapses all 3 into 1 group (v3 + [v2, v1], count=3).
  const allThreeDays = home.buildRecentGroups(
    recentMaterials,
    home.resolveRecentRange({ mode: 'range', start: '2026-11-10', end: '2026-11-20' }, '2026-12-20'),
    calcStuFilter,
    ''
  );
  assert.equal(allThreeDays.length, 1);
  assert.equal(allThreeDays[0].id, 'v3');
  assert.equal(allThreeDays[0].history_count, 2);
  assert.deepEqual(Array.from(allThreeDays[0].history, (h) => h.id), ['v2', 'v1']);

  // Query ONLY v3's day -> shows ONLY v3, count=1, out-of-range v1/v2 MUST NOT leak into history!
  const onlyV3 = home.buildRecentGroups(
    recentMaterials,
    home.resolveRecentRange({ mode: 'range', start: '2026-11-20', end: '2026-11-20' }, '2026-12-20'),
    calcStuFilter,
    ''
  );
  assert.equal(onlyV3.length, 1);
  assert.equal(onlyV3[0].id, 'v3');
  assert.equal(onlyV3[0].history_count, 0);

  // Different units with identical filename stay independent groups; unknown & Dec item excluded.
  const filteredNovStu = home.buildRecentGroups(
    recentMaterials,
    rRange,
    calcStuFilter,
    'review'
  );
  assert.deepEqual(
    Array.from(filteredNovStu, (x) => x.id).sort(),
    ['r1', 'r2'],
    'Inclusive range + student filter + review category must keep distinct U1/U2 same-name files independent and exclude unknown & Dec item'
  );

  // 5. Booklets: dynamic courses & non-ws/hw kinds, strict student column isolation, version folding.
  const bookletMats = [
    {
      id: 'b1',
      course: 'CALC1',
      kind: 'ws',
      audience: 'student',
      status: 'current',
      version: '1',
      size: 1024,
      mtime: 1000,
      name: 'Unit1_Booklet_Student_v1.pdf',
      rel: 'courses/CALC1/Unit1_Booklet_Student_v1.pdf',
      booklet: { label: 'Unit 1 Booklet', group_key: 'CALC1:booklet:ws:unit 1 booklet' }
    },
    {
      id: 'b2',
      course: 'CALC1',
      kind: 'ws',
      audience: 'student',
      status: 'current',
      version: '2',
      size: 2048,
      mtime: 2000,
      name: 'Unit1_Booklet_Student_v2.pdf',
      rel: 'courses/CALC1/Unit1_Booklet_Student_v2.pdf',
      booklet: { label: 'Unit 1 Booklet', group_key: 'CALC1:booklet:ws:unit 1 booklet' }
    },
    {
      id: 'b3',
      course: 'CALC1',
      kind: 'ws',
      audience: 'unknown',
      status: 'current',
      version: '1',
      size: 1500,
      mtime: 2100,
      name: 'Unit1_Booklet_Unlabeled.pdf',
      rel: 'courses/CALC1/Unit1_Booklet_Unlabeled.pdf',
      booklet: { label: 'Unit 1 Booklet', group_key: 'CALC1:booklet:ws:unit 1 booklet' }
    },
    {
      id: 'b4',
      course: 'PHYS1',
      kind: 'notes',
      audience: 'student',
      status: 'current',
      version: '2',
      size: 512,
      mtime: 2200,
      name: 'Kinematics_Booklet_Student_v2.md',
      rel: 'courses/PHYS1/Kinematics_Booklet_Student_v2.md',
      booklet: { label: 'Kinematics Booklet', group_key: 'PHYS1:booklet:notes:kinematics booklet' }
    }
  ];
  const sections = home.buildBookletSections(
    bookletMats,
    COURSES,
    { courses: new Set(['CALC1', 'PHYS1']), kinds: new Set(), aud: '', arch: false, src: false },
    ['slides', 'ws', 'hw', 'notes']
  );
  assert.equal(sections.length, 2);
  const calcSec = sections.find((s) => s.courseId === 'CALC1');
  const physSec = sections.find((s) => s.courseId === 'PHYS1');
  assert.equal(calcSec.rows.length, 1);
  assert.equal(calcSec.rows[0].student.doc.id, 'b2', 'Latest student version v2 must win');
  assert.equal(calcSec.rows[0].student.olderCount, 1);
  assert.equal(calcSec.rows[0].teacher, null);
  assert.equal(calcSec.rows[0].unknown.doc.id, 'b3', 'Unknown booklet must stay separated from student');
  assert.deepEqual(Array.from(calcSec.older, (o) => o.doc.id), ['b1']);
  assert.equal(physSec.rows.length, 1);
  assert.equal(physSec.rows[0].kind, 'notes', 'Non-ws/hw booklet kinds must render dynamically');
});

test('ported index.html Step 3: Ops/QA, eae592c lesson scoping & modal concurrency, and default-off local file actions', async () => {
  const { win } = loadPortedHomeInVm();
  const home = win.TeachingHubHome;
  const scopeApi = win.TeachingHubLessonScope;
  const modalApi = win.TeachingHubLessonModal;
  assert.ok(home && scopeApi && modalApi);

  // 1. ?view=ops / operations / qa routes directly to native ops view on "/".
  assert.deepEqual(JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=ops'))), { view: 'ops', query: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=operations'))), { view: 'ops', query: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(home.parseHomeInitialParams('?view=qa'))), { view: 'ops', query: '' });

  // 2. Capabilities default OFF; flip ON only when explicitly enabled by server payload.
  const shaOld = '1'.repeat(64);
  const shaCur = '2'.repeat(64);
  const baseRaw = {
    workspace_name: 'Step 3 VM Workspace',
    locale: 'zh-CN',
    courses: [
      { id: 'CALC1', name: 'Calculus I', short: 'Calc I', color: '#2C5D82', topics: { '1.1': 'Limits' } },
      { id: 'PHYS1', name: 'Physics I', short: 'Phys I', color: '#2E6F56', topics: { '1.1': 'Kinematics' } }
    ],
    calendar: { hide_ordinary_weekends: true },
    schedules: [
      {
        course_id: 'CALC1',
        lesson_id: 'CALC1-L01',
        lesson_id_source: 'explicit',
        lesson_content_sha256: 'a'.repeat(64),
        date: '2026-12-21',
        period: 'P1',
        title: 'Limits Intro',
        kind: 'lesson',
        topics: ['1.1']
      },
      {
        course_id: 'CALC1',
        lesson_id: 'CALC1@2026-12-24@P1',
        lesson_id_source: 'slot_derived',
        lesson_content_sha256: shaCur,
        date: '2026-12-24',
        period: 'P1',
        title: 'Unit 1 Limits Quiz',
        kind: 'quiz',
        topics: ['1.1']
      }
    ],
    holidays: [],
    materials: [
      {
        id: 'm_quiz_stu',
        course: 'CALC1',
        rel: 'courses/CALC1/quizzes/U1_Limits_Quiz_Student.pdf',
        name: 'U1_Limits_Quiz_Student.pdf',
        ext: 'pdf',
        kind: 'quiz',
        audience: 'student',
        status: 'current',
        units: [1],
        topics: ['1.1'],
        lesson_id: 'CALC1@2026-12-24@P1'
      }
    ]
  };
  home.applyRawIndex(baseRaw);
  assert.equal(home.canUseLocalFileActions(), false);
  home.applyRawIndex({ ...baseRaw, capabilities: { allow_local_file_actions: true } });
  assert.equal(home.canUseLocalFileActions(), true);
  home.applyRawIndex({ ...baseRaw, capabilities: { allow_local_file_actions: false } });
  assert.equal(home.canUseLocalFileActions(), false);

  // 3. eae592c partitionLessonRecords isolates legacy suffix-less & old-sha slot_derived records.
  const derivedSlot = baseRaw.schedules[1];
  const explicitSlot = baseRaw.schedules[0];
  const printItems = {
    'lesson:CALC1:CALC1-L01': { printed: true, ready: true },
    'lesson:CALC1:CALC1@2026-12-24@P1': { printed: true, ready: true },
    [`lesson:CALC1:CALC1@2026-12-24@P1#${shaOld}`]: { printed: true, ready: true }
  };
  const fbEntries = [
    { id: 'fb-exp', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1-L01', status: 'open', note: 'Explicit note' },
    { id: 'fb-old', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1@2026-12-24@P1', status: 'open', note: 'Old sha note', lesson_content_sha256: shaOld },
    { id: 'fb-nosh', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1@2026-12-24@P1', status: 'open', note: 'Legacy no sha' },
    { id: 'fb-cur', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1@2026-12-24@P1', status: 'open', note: 'Current sha note', lesson_content_sha256: shaCur }
  ];
  const partDerived = scopeApi.partitionLessonRecords(derivedSlot, fbEntries, printItems);
  assert.equal(partDerived.printKey, `lesson:CALC1:CALC1@2026-12-24@P1#${shaCur}`);
  assert.deepEqual(JSON.parse(JSON.stringify(partDerived.printState)), {});
  assert.equal(partDerived.historyPrint.length, 2);
  assert.deepEqual(Array.from(partDerived.currentFeedback, (e) => e.id), ['fb-cur']);
  assert.deepEqual(Array.from(partDerived.historyFeedback, (e) => e.id), ['fb-old', 'fb-nosh']);

  const partExplicit = scopeApi.partitionLessonRecords(explicitSlot, fbEntries, printItems);
  assert.equal(partExplicit.printKey, 'lesson:CALC1:CALC1-L01');
  assert.equal(partExplicit.printState.printed, true);
  assert.equal(partExplicit.historyPrint.length, 0);
  assert.deepEqual(Array.from(partExplicit.currentFeedback, (e) => e.id), ['fb-exp']);

  // 4. collectOpsPrepItems reports unprinted slot_derived quiz with historyPrintCount=2 and printed explicit item cleanly.
  const mbMap = { m_quiz_stu: baseRaw.materials[0] };
  const opsRows = home.collectOpsPrepItems(
    [{ ...derivedSlot, id: 2, course: 'CALC1', focus: derivedSlot.title, materials: ['m_quiz_stu'] }],
    mbMap,
    printItems,
    '2026-12-19',
    new Set(['CALC1']),
    0,
    14
  );
  assert.equal(opsRows.length, 1);
  assert.equal(opsRows[0].printed, false);
  assert.equal(opsRows[0].historyPrintCount, 2);

  // 5. Lesson modal controller discards stale async catalog response & blocks drifted slot_derived grant.
  const ctrl = modalApi.createLessonModalController();
  const tokA = ctrl.open('CALC1', 'CALC1-L01');
  const box = { dataset: {}, innerHTML: '', querySelector: () => null };
  let resolveA;
  const pA = modalApi.loadLessonGrantIntoBox({
    modalCtrl: ctrl,
    token: tokA,
    box,
    slot: explicitSlot,
    loadCatalog: () => new Promise((r) => { resolveA = r; }),
    postGrant: async () => {},
    postRevoke: async () => {},
    onReload: () => {},
    onToast: () => {},
    translate: (k) => k
  });
  const tokB = ctrl.open('CALC1', 'CALC1@2026-12-24@P1');
  const pB = modalApi.loadLessonGrantIntoBox({
    modalCtrl: ctrl,
    token: tokB,
    box,
    slot: derivedSlot,
    loadCatalog: async () => ({
      schedule_stale: true,
      lessons: [
        {
          course_id: 'CALC1',
          lesson_id: 'CALC1@2026-12-24@P1',
          lesson_id_source: 'slot_derived',
          lesson_content_sha256: shaOld,
          date: '2026-12-24',
          period: 'P1',
          title: 'Rescheduled Quiz',
          kind: 'quiz',
          handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: '' },
          student_candidates: [{ rel: 'courses/CALC1/a.pdf', name: 'a.pdf' }]
        }
      ]
    }),
    postGrant: async () => {},
    postRevoke: async () => {},
    onReload: () => {},
    onToast: () => {},
    translate: (k) => k
  });
  await pB;
  resolveA({ lessons: [{ course_id: 'CALC1', lesson_id: 'CALC1-L01', handout_grant: { allowed: true, file_rel: 'WRONG.pdf' } }] });
  const staleApplied = await pA;
  assert.equal(staleApplied, false, 'Stale lesson A response must be discarded');
  assert.equal(box.innerHTML.includes('WRONG.pdf'), false);
  assert.ok(box.innerHTML.includes('SCHEDULE_CHANGED_REBUILD_REQUIRED'));
  assert.equal(box.innerHTML.includes('btn-grant-handout'), false, 'Drifted slot must block grant button');

  // 6. QA summary renders blocked workspace hooks warning cleanly.
  const qaHtml = home.renderQaSummary({
    status: 'warn',
    timestamp_utc: '2026-12-20T00:00:00Z',
    checks: [{ id: 'config.schema', status: 'pass', detail: 'ok' }],
    warnings: [{ id: 'qa.untrusted_workspace_hook_blocked', status: 'warn', detail: 'blocked' }],
    errors: [],
    blocked_workspace_hooks: [{ declared: 'scripts/evil.sh', executed: false }]
  }, false);
  assert.ok(qaHtml.includes('scripts/evil.sh'));
  assert.ok(qaHtml.includes('config.schema'));

  // 7. P1-1 drift detection distinguishes same-fingerprint rebuild from title/sha change and locks modal cleanly.
  assert.equal(modalApi.isLessonEntryDriftedFromSlot(derivedSlot, { ...derivedSlot }), false);
  assert.equal(
    modalApi.isLessonEntryDriftedFromSlot(derivedSlot, { ...derivedSlot, title: 'Continuity Quiz', lesson_content_sha256: shaOld }),
    true
  );
  assert.equal(home.isFeedbackModalDrifted(), false);
  home.lockDriftedFeedbackModal({ ...derivedSlot, title: 'Continuity Quiz' }, 'changed');
  assert.equal(home.isFeedbackModalDrifted(), true);

  // 8. R3 isPriorSlotFeedback flags old-sha, sha-less, and deleted-slot entries as strictly read-only while keeping current lesson & course editable.
  assert.equal(home.isPriorSlotFeedback(fbEntries[0]), false, 'explicit lesson feedback without sha is editable');
  assert.equal(home.isPriorSlotFeedback(fbEntries[1]), true, 'old sha slot_derived feedback is read-only');
  assert.equal(home.isPriorSlotFeedback(fbEntries[2]), true, 'legacy no-sha slot_derived feedback is read-only');
  assert.equal(home.isPriorSlotFeedback(fbEntries[3]), false, 'current sha slot_derived feedback is editable');
  assert.equal(
    home.isPriorSlotFeedback({ id: 'fb-course', scope: 'course', course_id: 'CALC1', lesson_id: null, status: 'open' }),
    false,
    'course feedback is editable'
  );
  assert.equal(
    home.isPriorSlotFeedback({ id: 'fb-gone', scope: 'lesson', course_id: 'CALC1', lesson_id: 'CALC1@2099-01-01@P9', status: 'open' }),
    true,
    'deleted lesson feedback is read-only'
  );
});

test('Step 4 projection_shell.html: cover helpers, course track counts, status states, calendar locate, and zero webkit bridge', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const html = fs.readFileSync(
    path.join(__dirname, '..', 'teachinghub', 'web', 'projection_shell.html'),
    'utf8'
  );
  assert.equal(html.includes('window.webkit'), false, 'Web projection shell must never reference WKWebView window.webkit');
  assert.ok(html.includes('id="thHomeBtn"'), 'Stage HUD must include #thHomeBtn');
  assert.ok(html.includes('id="course-track"'), 'Cover must include #course-track');
  assert.ok(html.includes('id="cover-roadmap"'), 'Cover must include #cover-roadmap');

  const win = loadProjectionShellInVm();
  const api = win.TeachingHubProjectionShell;
  assert.ok(api);

  const sampleCatalog = {
    capabilities: { allow_local_file_actions: false },
    courses: [
      { id: 'CALC1', name: 'Calculus I', short: 'Calc I', color: '#2C5D82' },
      { id: 'PHYS1', name: 'Physics I', short: 'Phys I', color: '#2E6F56' }
    ],
    lessons: [
      { course_id: 'CALC1', course_name: 'Calculus I', course_short: 'Calc I', lesson_id: 'CALC1-L01', date: '2026-09-07', period: 'P1', decks: [{ deck_id: 'd1' }] },
      { course_id: 'CALC1', course_name: 'Calculus I', course_short: 'Calc I', lesson_id: 'CALC1-L02', date: '2026-09-09', period: 'P1', decks: [] },
      { course_id: 'PHYS1', course_name: 'Physics I', course_short: 'Phys I', lesson_id: 'PHYS1-L01', date: '2026-09-08', period: 'P2', decks: [{ deck_id: 'd2' }] }
    ]
  };
  const tabs = api.computeCourseTabs(sampleCatalog);
  assert.equal(tabs.allReady, 2);
  assert.equal(tabs.courses.length, 2);
  assert.equal(tabs.courses[0].readyCount, 1);
  assert.equal(tabs.courses[1].readyCount, 1);

  assert.equal(api.resolveCoverStatus(null, {}), 'idle');
  assert.equal(api.resolveCoverStatus(sampleCatalog.lessons[1], {}), 'unavailable');
  assert.equal(api.resolveCoverStatus(sampleCatalog.lessons[0], {}), 'ready');
  assert.equal(api.resolveCoverStatus(sampleCatalog.lessons[0], { loading: true }), 'loading');
  assert.equal(api.resolveCoverStatus(sampleCatalog.lessons[0], { paused: true }), 'paused');
  assert.equal(api.resolveCoverStatus(sampleCatalog.lessons[0], { error: true }), 'error');

  // Step 4 R2 P1-1: Start/Enter readiness gate must reject stale previous lesson/deck, loading, missing frame, or error.
  assert.equal(
    api.isStageReadyForLesson({
      selectedKey: 'PHYS1::PHYS1-L01',
      selectedDeckId: 'd2',
      mountedKey: 'CALC1::CALC1-L01',
      mountedDeckId: 'd1',
      loading: false,
      error: false,
      hasFrame: true
    }),
    false
  );
  assert.equal(
    api.isStageReadyForLesson({
      selectedKey: 'PHYS1::PHYS1-L01',
      selectedDeckId: 'd2',
      mountedKey: 'PHYS1::PHYS1-L01',
      mountedDeckId: 'd2',
      loading: true,
      error: false,
      hasFrame: true
    }),
    false
  );
  assert.equal(
    api.isStageReadyForLesson({
      selectedKey: 'PHYS1::PHYS1-L01',
      selectedDeckId: 'd2',
      mountedKey: 'PHYS1::PHYS1-L01',
      mountedDeckId: 'd2',
      loading: false,
      error: true,
      hasFrame: true
    }),
    false
  );
  assert.equal(
    api.isStageReadyForLesson({
      selectedKey: 'PHYS1::PHYS1-L01',
      selectedDeckId: 'd2',
      mountedKey: 'PHYS1::PHYS1-L01',
      mountedDeckId: 'd2',
      loading: false,
      error: false,
      hasFrame: false
    }),
    false
  );
  assert.equal(
    api.isStageReadyForLesson({
      selectedKey: 'PHYS1::PHYS1-L01',
      selectedDeckId: 'd2',
      mountedKey: 'PHYS1::PHYS1-L01',
      mountedDeckId: 'd2',
      loading: false,
      error: false,
      hasFrame: true
    }),
    true
  );

  // Step 4 R3 P1: delivery verification must reject undelivered/503/mismatched-body stage responses.
  assert.equal(
    api.verifyStageDeliveryResult(
      { ok: true, active: true, delivered: false, delivery_status: null, entry_bytes: null, reason_code: 'ENTRY_NOT_DELIVERED' },
      { responseStatus: 0, encodedBodySize: 0 }
    ).ok,
    false
  );
  assert.equal(
    api.verifyStageDeliveryResult(
      { ok: true, active: true, delivered: false, delivery_status: 503, entry_bytes: null, reason_code: 'ENTRY_DELIVERY_FAILED' },
      { responseStatus: 0, encodedBodySize: 0 }
    ).status,
    503
  );
  assert.equal(
    api.verifyStageDeliveryResult(
      { ok: true, active: true, delivered: true, delivery_status: 200, entry_bytes: 8115, reason_code: 'DELIVERED' },
      { responseStatus: 0, encodedBodySize: 32 }
    ).reasonCode,
    'DELIVERED_BODY_MISMATCH'
  );
  assert.equal(
    api.verifyStageDeliveryResult(
      { ok: true, active: true, delivered: true, delivery_status: 200, entry_bytes: 8115, reason_code: 'DELIVERED' },
      null
    ).reasonCode,
    'TIMING_ENTRY_MISSING'
  );
  assert.equal(
    api.verifyStageDeliveryResult(
      { ok: true, active: false, delivered: false, delivery_status: null, entry_bytes: null, reason_code: 'LEASE_INACTIVE' },
      { responseStatus: 0, encodedBodySize: 8115 }
    ).ok,
    false
  );
  assert.deepEqual(
    {
      ...api.verifyStageDeliveryResult(
        { ok: true, active: true, delivered: true, delivery_status: 200, entry_bytes: 8115, reason_code: 'DELIVERED' },
        { responseStatus: 0, encodedBodySize: 8115 }
      )
    },
    { ok: true, reasonCode: 'DELIVERED', status: 200 }
  );

  // Step 4 R4 P1: canonicalizeStageUrl normalizes spaces and CJK identically to browser navigation/PerformanceResourceTiming.
  assert.equal(
    api.canonicalizeStageUrl('http://127.0.0.1:9001/s/abcd/Continuity lesson.html'),
    'http://127.0.0.1:9001/s/abcd/Continuity%20lesson.html'
  );
  assert.equal(
    api.canonicalizeStageUrl('http://127.0.0.1:9001/s/abcd/微积分 连续性.html'),
    'http://127.0.0.1:9001/s/abcd/%E5%BE%AE%E7%A7%AF%E5%88%86%20%E8%BF%9E%E7%BB%AD%E6%80%A7.html'
  );
  assert.equal(
    api.canonicalizeStageUrl('http://127.0.0.1:9001/s/abcd/Continuity%20lesson.html'),
    'http://127.0.0.1:9001/s/abcd/Continuity%20lesson.html'
  );

  assert.equal(
    api.formatLessonEyebrow(sampleCatalog.lessons[0]),
    'CALCULUS I  ·  CALC1-L01  ·  2026-09-07  ·  P1'
  );
  assert.equal(api.buildCalendarLocateUrl(sampleCatalog.lessons[0]), '/?view=day&date=2026-09-07');
  assert.equal(api.buildCalendarLocateUrl(null), '/');
  assert.equal(api.isLocalRevealEnabled(sampleCatalog), false);
  assert.equal(api.isLocalRevealEnabled({ capabilities: { allow_local_file_actions: true } }), true);

  // Step 4 R5 P1-2: trusted-shell blackout shortcut resolution & honest Cover footer shortcuts.
  assert.equal(api.resolveStageKeyAction({ stagePresent: false, stageBlackout: false, isFullscreen: false, key: 'b' }), 'none');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: false, key: 'b' }), 'blackout_on');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: false, key: 'B' }), 'blackout_on');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: true, isFullscreen: false, key: 'b' }), 'blackout_off');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: true, isFullscreen: false, key: 'Escape' }), 'blackout_off');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: true, isFullscreen: true, key: 'Escape' }), 'blackout_off');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: false, key: 'Escape' }), 'exit_home');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: true, key: 'Escape' }), 'none');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: true, key: 'h' }), 'exit_home');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: true, key: 'M' }), 'exit_home');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: false, key: ' ' }), 'none');
  assert.equal(api.resolveStageKeyAction({ stagePresent: true, stageBlackout: false, isFullscreen: false, key: 't' }), 'none');

  const projHtmlRaw = fs.readFileSync(
    path.join(__dirname, '..', 'teachinghub', 'web', 'projection_shell.html'),
    'utf8'
  );
  const footerMatch = projHtmlRaw.match(/<footer class="cover-footer"[\s\S]*?<\/footer>/);
  assert.ok(footerMatch, 'projection_shell.html must include #cover-footer');
  const footerCaps = [...footerMatch[0].matchAll(/<span class="kb-cap">([^<]+)<\/span>/g)].map((m) => m[1]);
  assert.deepEqual(footerCaps, ['F', '↵', '↑ ↓', 'H', 'B', 'Esc']);
});

test('loadLessonGrantIntoBox consumes course-level student_candidates_by_course without per-lesson duplication', async () => {
  const { win } = loadPortedHomeInVm();
  const modalApi = win.TeachingHubLessonModal;
  const ctrl = modalApi.createLessonModalController();
  const tok = ctrl.open('CALC1', 'CALC1-L01');
  const box = { dataset: {}, innerHTML: '', querySelector: () => null };
  const ok = await modalApi.loadLessonGrantIntoBox({
    modalCtrl: ctrl,
    token: tok,
    box,
    slot: { course_id: 'CALC1', lesson_id: 'CALC1-L01', lesson_id_source: 'explicit', title: 'Limits', date: '2026-09-07' },
    loadCatalog: async () => ({
      schedule_stale: false,
      student_candidates_by_course: {
        CALC1: [
          { rel: 'courses/Calc1/worksheets/L01_Student.pdf', name: 'L01_Student.pdf', audience: 'student', unverified_candidate: true }
        ]
      },
      lessons: [
        {
          course_id: 'CALC1',
          lesson_id: 'CALC1-L01',
          lesson_id_source: 'explicit',
          date: '2026-09-07',
          title: 'Limits',
          handout_grant: { allowed: false, reason_code: 'GRANT_MISSING', reason: '' }
        }
      ]
    }),
    postGrant: async () => {},
    postRevoke: async () => {},
    onReload: () => {},
    onToast: () => {},
    translate: (k) => k
  });
  assert.equal(ok, true);
  assert.ok(box.innerHTML.includes('L01_Student.pdf'));
  assert.ok(box.innerHTML.includes('btn-grant-handout'));
});

test('shared recent_collapse_cases.json fixture matches index.html recentCollapseKey and buildRecentGroups', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const fixturePath = path.join(__dirname, 'fixtures', 'recent_collapse_cases.json');
  const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
  assert.ok(Array.isArray(fixture.cases) && fixture.cases.length >= 5);

  const { win } = loadPortedHomeInVm();
  const home = win.TeachingHubHome;
  assert.equal(typeof home.recentCollapseKey, 'function');
  assert.equal(typeof home.buildRecentGroups, 'function');

  for (const tc of fixture.cases) {
    for (const doc of tc.docs) {
      assert.equal(
        home.recentCollapseKey(doc),
        tc.expected_keys[doc.id],
        `JS collapse key mismatch for ${tc.id}/${doc.id}`
      );
    }
    const groups = home.buildRecentGroups(
      tc.docs,
      home.resolveRecentRange({ mode: 'range', start: '2026-12-01', end: '2026-12-31' }, '2026-12-20'),
      { courses: new Set(['CALC1']), kinds: new Set(), aud: '', arch: false, src: false },
      ''
    );
    assert.equal(groups.length, tc.expected_group_count, tc.id);
    const actualGroups = Array.from(groups, (g) => ({
      latest_rel: g.rel,
      history_rels: Array.from(g.history || [], (h) => h.rel)
    }));
    assert.deepEqual(actualGroups, tc.expected_groups, tc.id);
  }
});

test('projection_shell distinguishes restart-required stage from no-deck and honors explicit pointer_lesson=null', () => {
  const win = loadProjectionShellInVm();
  const api = win.TeachingHubProjectionShell;
  assert.equal(typeof api.isStageRestartRequired, 'function');

  // P2-1: unstarted stage -> restart_required (never unavailable/no-deck).
  assert.equal(api.isStageRestartRequired({ stage_available: false, restart_reasons: ['projection_stage_not_started'] }), true);
  assert.equal(api.isStageRestartRequired({ stage_available: true, restart_reasons: [] }), false);
  assert.equal(api.resolveCoverStatus(null, { restartRequired: true }), 'restart_required');
  assert.equal(api.resolveCoverStatus({ course_id: 'C1', lesson_id: 'L1', decks: [] }, { restartRequired: true }), 'restart_required');

  // P2-2: when server explicitly sets pointer_lesson: null (e.g. overlap or all today's classes finished),
  // stay on catalog cover instead of blindly auto-opening the first lesson on/after today.
  const today = '2026-12-19';
  const morningWithDeck = { course_id: 'C1', lesson_id: 'P2', date: today, decks: [{ deck_id: 'd_am' }] };
  const afternoonWithDeck = { course_id: 'C1', lesson_id: 'P10', date: today, decks: [{ deck_id: 'd_pm' }] };
  const overlapCatalog = {
    pointer_lesson: null,
    lessons: [morningWithDeck, afternoonWithDeck]
  };
  assert.equal(api.selectInitialProjectionLesson(overlapCatalog, today, null), null);
  // Explicit teacher URL target still wins even when default pointer_lesson is null.
  const explicit = api.selectInitialProjectionLesson(overlapCatalog, today, { course_id: 'C1', lesson_id: 'P10' });
  assert.equal(explicit && explicit.lesson_id, 'P10');
});
