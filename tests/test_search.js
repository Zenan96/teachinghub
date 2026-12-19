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
});

test('index.html scopes lesson lookup, materials, feedback, and print keys by (course_id, lesson_id)', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const html = fs.readFileSync(path.join(__dirname, '..', 'teachinghub', 'web', 'index.html'), 'utf8');
  const matches = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  const appScript = matches[matches.length - 1][1];

  // Ensure calendar cards emit both data-course-id and data-lesson-id and pass both to openLessonModal.
  assert.ok(html.includes('data-course-id="'));
  assert.ok(html.includes('openLessonModal(card.dataset.courseId, card.dataset.lessonId)'));

  const noopEl = () => ({
    textContent: '',
    innerHTML: '',
    placeholder: '',
    value: '',
    disabled: false,
    dataset: {},
    classList: { toggle() {}, add() {}, remove() {} },
    querySelector: () => noopEl(),
    querySelectorAll: () => [],
    addEventListener() {}
  });
  const win = {
    TeachingHubSearch: Search,
    matchMedia: () => ({ matches: false })
  };
  const sandbox = {
    window: win,
    document: {
      title: '',
      documentElement: { lang: 'zh-CN', setAttribute() {}, getAttribute: () => 'auto' },
      getElementById: () => noopEl(),
      querySelectorAll: () => [],
      addEventListener() {}
    },
    localStorage: { getItem: () => 'en', setItem() {} },
    fetch: () => new Promise(() => {}),
    URLSearchParams,
    FormData: class {},
    setTimeout,
    clearTimeout
  };
  vm.runInNewContext(appScript, sandbox);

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

  assert.equal(scope.lessonPrintKey('CALC1', 'L01'), 'lesson:CALC1:L01');
  assert.equal(scope.lessonPrintKey('PHYS1', 'L01'), 'lesson:PHYS1:L01');
  assert.notEqual(scope.lessonPrintKey('CALC1', 'L01'), scope.lessonPrintKey('PHYS1', 'L01'));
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
