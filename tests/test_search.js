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
