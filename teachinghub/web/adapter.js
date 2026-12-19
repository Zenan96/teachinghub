/* Read-only adapter mapping TeachingHub OSS `/api/index` payloads into the
 * legacy TeachingHub calendar/console view model.
 *
 * IMPORTANT:
 * - Pure functions: never mutates the input object.
 * - Preserves all original OSS fields (`lesson_id`, `lesson_id_source`,
 *   `lesson_content_sha256`, `course_id`, `units`, etc.).
 * - The generated numeric `schedule[i].id` is strictly a render-local index
 *   inside the current snapshot and MUST NEVER be used for write operations.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.TeachingHubAdapter = api;
  }
})(typeof window !== 'undefined' ? window : globalThis, function () {
  'use strict';

  const DEFAULT_COLOR = '#2C5D82';
  const DEFAULT_KIND_ORDER = ['slides', 'ws', 'hw', 'quiz', 'exam', 'solution', 'notes', 'pacing', 'project', 'bank', 'other'];
  const DEFAULT_KIND_CN = {
    slides: '课件',
    ws: 'WS',
    hw: 'HW',
    quiz: 'Quiz',
    exam: 'Exam',
    solution: '解析',
    notes: '笔记',
    pacing: 'Pacing',
    project: '项目',
    bank: '题库',
    other: '其他'
  };
  const WEEKDAYS_EN = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

  function normalizeHexColor(value) {
    const raw = String(value || '').trim();
    if (/^#[0-9a-fA-F]{6}$/.test(raw)) return raw;
    if (/^#[0-9a-fA-F]{3}$/.test(raw)) {
      return '#' + raw[1] + raw[1] + raw[2] + raw[2] + raw[3] + raw[3];
    }
    return DEFAULT_COLOR;
  }

  function hexToRgba(hex, alpha) {
    const norm = normalizeHexColor(hex);
    const r = parseInt(norm.slice(1, 3), 16);
    const g = parseInt(norm.slice(3, 5), 16);
    const b = parseInt(norm.slice(5, 7), 16);
    return `rgba(${r},${g},${b},${alpha})`;
  }

  function sanitizeCssIdent(id) {
    return String(id || '').replace(/[^A-Za-z0-9_-]/g, '-');
  }

  function courseList(ossIndex) {
    if (!ossIndex || typeof ossIndex !== 'object') return [];
    const raw = Array.isArray(ossIndex.courses) ? ossIndex.courses : [];
    return raw
      .filter((c) => c && typeof c === 'object' && typeof c.id === 'string' && c.id.trim())
      .map((c) => ({
        ...c,
        id: c.id.trim(),
        name: String(c.name || c.short || c.id).trim(),
        short: String(c.short || c.id).trim(),
        color: normalizeHexColor(c.color),
        topics: c.topics && typeof c.topics === 'object' ? { ...c.topics } : {}
      }));
  }

  function courseCssVars(ossIndex) {
    const courses = courseList(ossIndex);
    const vars = {};
    for (const c of courses) {
      const key = sanitizeCssIdent(c.id);
      vars[`--${key}`] = c.color;
      vars[`--${key}-soft`] = hexToRgba(c.color, 0.09);
      vars[`--${key}-bd`] = hexToRgba(c.color, 0.22);
    }
    return vars;
  }

  function weekdayNameForIso(isoDate) {
    if (typeof isoDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(isoDate)) return '';
    const d = new Date(isoDate + 'T12:00:00Z');
    if (Number.isNaN(d.getTime())) return '';
    return WEEKDAYS_EN[d.getUTCDay()];
  }

  function displayWeekMonday(isoDate) {
    if (typeof isoDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(isoDate)) return '';
    const d = new Date(isoDate + 'T12:00:00Z');
    if (Number.isNaN(d.getTime())) return '';
    const offset = (d.getUTCDay() + 6) % 7;
    d.setUTCDate(d.getUTCDate() - offset);
    return d.toISOString().slice(0, 10);
  }

  function formatTimeRange(startTime, endTime) {
    const s = String(startTime || '').trim();
    const e = String(endTime || '').trim();
    if (s && e) return `${s}–${e}`;
    return s || e || '';
  }

  function extractUnits(item) {
    if (Array.isArray(item.units) && item.units.length) {
      return item.units.slice();
    }
    const found = new Set();
    for (const t of Array.isArray(item.topics) ? item.topics : []) {
      const m = String(t || '').match(/^(\d{1,2})\./);
      if (m) found.add(Number(m[1]));
    }
    return [...found].sort((a, b) => a - b);
  }

  function toLegacyIndex(ossIndex) {
    if (!ossIndex || typeof ossIndex !== 'object') {
      return {
        generated: '',
        index_sha256: '',
        workspace_name: 'TeachingHub',
        locale: 'zh-CN',
        courses: [],
        course_names: {},
        kind_cn: { ...DEFAULT_KIND_CN },
        kind_order: DEFAULT_KIND_ORDER.slice(),
        topic_names: {},
        authority: {},
        review_materials: [],
        publications: [],
        materials: [],
        schedule: [],
        schedules: [],
        holidays: [],
        calendar: { hide_ordinary_weekends: true },
        calendar_adjustments: { school_closures: [], timetable_days: {}, sports_meeting: {} },
        projection_candidates: [],
        warnings: [],
        fingerprint: null
      };
    }

    const courses = courseList(ossIndex);
    const courseNames = {};
    const topicNames = {};
    for (const c of courses) {
      courseNames[c.id] = c.name;
      topicNames[c.id] = { ...(c.topics || {}) };
    }
    if (ossIndex.topic_names && typeof ossIndex.topic_names === 'object') {
      for (const [cid, tmap] of Object.entries(ossIndex.topic_names)) {
        if (tmap && typeof tmap === 'object') {
          topicNames[cid] = { ...tmap };
        }
      }
    }

    const rawMaterials = Array.isArray(ossIndex.materials) ? ossIndex.materials : [];
    const materials = rawMaterials.map((m, idx) => {
      const units = Array.isArray(m.units) ? m.units.slice() : [];
      const matId = m.id !== undefined && m.id !== null ? m.id : `m-${idx}`;
      return {
        ...m,
        id: matId,
        units,
        unit: m.unit !== undefined ? m.unit : (units.length ? units[0] : null),
        topics: Array.isArray(m.topics) ? m.topics.slice() : [],
        status: m.status || 'current',
        kind: m.kind || 'other',
        audience: m.audience || 'unknown'
      };
    });

    // Map (course_id, lesson_id) -> linked material IDs (preserving OSS MB lookup semantics).
    const matIdsByCourseLesson = new Map();
    for (const m of materials) {
      if (m.course && m.lesson_id) {
        const key = `${m.course}\0${m.lesson_id}`;
        let arr = matIdsByCourseLesson.get(key);
        if (!arr) {
          arr = [];
          matIdsByCourseLesson.set(key, arr);
        }
        arr.push(m.id);
      }
    }

    const rawSchedules = Array.isArray(ossIndex.schedules)
      ? ossIndex.schedules
      : (Array.isArray(ossIndex.schedule) ? ossIndex.schedule : []);

    const sortedDates = [...new Set(rawSchedules.map((s) => s && s.date).filter(Boolean))].sort();
    const weekNums = new Map();
    if (sortedDates.length) {
      const startMon = displayWeekMonday(sortedDates[0]);
      const endMon = displayWeekMonday(sortedDates[sortedDates.length - 1]);
      if (startMon && endMon) {
        let curMon = startMon;
        let wn = 1;
        while (curMon <= endMon && wn < 200) {
          weekNums.set(curMon, wn++);
          const d = new Date(curMon + 'T12:00:00Z');
          d.setUTCDate(d.getUTCDate() + 7);
          curMon = d.toISOString().slice(0, 10);
        }
      }
    }

    // Build projection lookup keyed by (course_id, lesson_id) if candidates exist.
    const projByCourseLesson = new Map();
    const rawCands = Array.isArray(ossIndex.projection_candidates) ? ossIndex.projection_candidates : [];
    for (const pc of rawCands) {
      if (pc && pc.course_id && pc.lesson_id && !projByCourseLesson.has(`${pc.course_id}\0${pc.lesson_id}`)) {
        projByCourseLesson.set(`${pc.course_id}\0${pc.lesson_id}`, pc);
      }
    }

    const schedule = rawSchedules.map((slot, idx) => {
      const courseId = slot.course_id || slot.course || '';
      const lessonId = slot.lesson_id || '';
      const title = slot.title !== undefined ? String(slot.title) : String(slot.focus || '');
      const notes = slot.notes !== undefined ? String(slot.notes || '') : String(slot.note || '');
      const units = extractUnits(slot);
      const linkKey = `${courseId}\0${lessonId}`;
      const linkedIds = matIdsByCourseLesson.get(linkKey) || [];
      const proj = projByCourseLesson.get(linkKey);
      const wkMon = displayWeekMonday(slot.date || '');
      const kind = String(slot.kind || 'lesson').toLowerCase();
      return {
        // Preserve ALL original OSS fields verbatim (including lesson_id, lesson_id_source,
        // lesson_content_sha256, course_id, units).
        ...slot,
        units,
        topics: Array.isArray(slot.topics) ? slot.topics.slice() : [],
        // Render-local numeric snapshot index ONLY; NEVER use as a write primary key.
        id: idx + 1,
        course: courseId,
        focus: title,
        titles: title ? [title] : [],
        time: slot.time || formatTimeRange(slot.start_time, slot.end_time),
        note: notes,
        phase: slot.phase !== undefined ? slot.phase : (kind === 'holiday' ? 'holiday' : notes),
        unit: slot.unit !== undefined ? slot.unit : (units.length ? units[0] : null),
        day: slot.day || weekdayNameForIso(slot.date || ''),
        week: slot.week !== undefined ? slot.week : (weekNums.get(wkMon) || null),
        materials: Array.isArray(slot.materials) ? slot.materials.slice() : linkedIds.slice(),
        pinned: Array.isArray(slot.pinned) ? slot.pinned.slice() : [],
        calendar_pins: Array.isArray(slot.calendar_pins) ? slot.calendar_pins.slice() : [],
        title_hits: Array.isArray(slot.title_hits) ? slot.title_hits.slice() : [],
        swap: slot.swap || '',
        projection_rel: slot.projection_rel || (proj && proj.entry_html) || '',
        projection_label: slot.projection_label || (proj && (proj.title || proj.deck_id)) || ''
      };
    });

    const rawHolidays = Array.isArray(ossIndex.holidays) ? ossIndex.holidays : [];
    const schoolClosures = rawHolidays
      .filter((h) => h && typeof h === 'object' && h.date)
      .map((h) => ({
        start: String(h.start || h.date),
        end: String(h.end || h.date),
        label: String(h.name || h.label || 'Holiday'),
        kind: String(h.kind || 'holiday').toLowerCase()
      }));

    const existingAdj = ossIndex.calendar_adjustments && typeof ossIndex.calendar_adjustments === 'object'
      ? ossIndex.calendar_adjustments
      : {};
    const existingClosures = Array.isArray(existingAdj.school_closures)
      ? existingAdj.school_closures.map((e) => ({ ...e }))
      : [];

    const taxKinds = ossIndex.taxonomy && Array.isArray(ossIndex.taxonomy.kinds)
      ? ossIndex.taxonomy.kinds.slice()
      : [];
    const kindOrder = taxKinds.length ? taxKinds : DEFAULT_KIND_ORDER.slice();
    const kindCn = { ...DEFAULT_KIND_CN };
    if (ossIndex.kind_cn && typeof ossIndex.kind_cn === 'object') {
      Object.assign(kindCn, ossIndex.kind_cn);
    }

    return {
      ...ossIndex,
      generated: String(ossIndex.built_at || ossIndex.generated || ''),
      index_sha256: String(ossIndex.index_sha256 || (ossIndex.fingerprint && ossIndex.fingerprint.hash) || ''),
      courses,
      course_names: courseNames,
      topic_names: topicNames,
      kind_cn: kindCn,
      kind_order: kindOrder,
      authority: ossIndex.authority && typeof ossIndex.authority === 'object' ? { ...ossIndex.authority } : {},
      review_materials: Array.isArray(ossIndex.review_materials) ? ossIndex.review_materials.slice() : [],
      publications: Array.isArray(ossIndex.publications) ? ossIndex.publications.slice() : [],
      materials,
      schedule,
      schedules: schedule.map((s) => ({ ...s })),
      holidays: rawHolidays.map((h) => ({ ...h })),
      calendar_adjustments: {
        school_closures: existingClosures.length ? existingClosures : schoolClosures,
        timetable_days: existingAdj.timetable_days && typeof existingAdj.timetable_days === 'object'
          ? { ...existingAdj.timetable_days }
          : {},
        sports_meeting: existingAdj.sports_meeting && typeof existingAdj.sports_meeting === 'object'
          ? { ...existingAdj.sports_meeting }
          : {}
      },
      projection_candidates: rawCands.map((p) => ({ ...p })),
      warnings: Array.isArray(ossIndex.warnings) ? ossIndex.warnings.slice() : []
    };
  }

  return {
    toLegacyIndex,
    courseList,
    courseCssVars,
    sanitizeCssIdent
  };
});
