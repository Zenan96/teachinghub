/* Generic local bilingual full-text & fuzzy search engine for TeachingHub.
 * Zero course-specific hardcoding; works identically in browser and Node.js tests.
 */
(function (root) {
  'use strict';

  const DEFAULT_CONCEPTS = [
    ['微积分', 'calculus'],
    ['极限', 'limit', 'limits'],
    ['连续', '连续性', 'continuity', 'continuous', 'discontinuity'],
    ['导数', '求导', '微分', 'derivative', 'derivatives', 'differentiation', 'differentiate'],
    ['积分', 'integral', 'integrals', 'integration', 'integrate', 'antiderivative'],
    ['链式法则', '链式', 'chain rule'],
    ['乘积法则', 'product rule'],
    ['商法则', 'quotient rule'],
    ['中值定理', 'mean value theorem', 'mvt'],
    ['极值', 'extrema', 'maximum', 'minimum'],
    ['函数', 'function', 'functions'],
    ['多项式', 'polynomial', 'polynomials'],
    ['有理函数', 'rational function'],
    ['指数', 'exponential', 'exponent'],
    ['对数', 'logarithm', 'logarithmic'],
    ['三角函数', '三角', 'trigonometric', 'trigonometry'],
    ['向量', 'vector', 'vectors'],
    ['矩阵', 'matrix', 'matrices'],
    ['级数', 'series'],
    ['数列', 'sequence', 'sequences'],
    ['概率', 'probability'],
    ['统计', 'statistics', 'statistical'],
    ['回归', 'regression'],
    ['残差', 'residual', 'residuals'],
    ['实验', 'lab', 'laboratory', 'experiment'],
    ['能量', 'energy'],
    ['力学', 'mechanics'],
    ['化学', 'chemistry'],
    ['生物', 'biology'],
    ['历史', 'history'],
    ['论文', 'essay', 'paper'],
    ['复习', 'review', 'revision', 'practice'],
    ['期中', 'midterm', 'mid term'],
    ['期末', 'final', 'final exam'],
    ['模拟', '模拟考', 'mock', 'practice exam'],
    ['评分', '评分标准', 'rubric', 'scoring'],
    ['假期', 'holiday', 'break']
  ];

  const KIND_ALIASES = {
    slides: ['课件', '幻灯片', 'slides', 'slide', 'deck', 'ppt'],
    ws: ['学案', '练习单', 'worksheet', 'worksheets', 'ws', 'handout'],
    hw: ['作业', 'homework', 'hw', 'assignment'],
    quiz: ['小测', '测验', 'quiz', 'quizzes'],
    exam: ['考试', 'exam', 'exams', 'test'],
    notes: ['讲义', '笔记', 'notes', 'reading', 'guide'],
    other: ['其他', 'other']
  };

  const AUDIENCE_ALIASES = {
    teacher: ['教师版', '教师', '答案', 'teacher', 'instructor', 'solution', 'answer key'],
    student: ['学生版', '学生', 'student', 'students'],
    unknown: ['未知受众', '未标注', 'unknown']
  };

  const STOP_WORDS = new Set([
    '的', '和', '与', '相关', '内容', '资料',
    'the', 'of', 'and', 'for', 'to', 'in', 'on', 'a', 'an', '&', '+', '/'
  ]);

  function normalize(s) {
    return String(s || '')
      .normalize('NFKC')
      .toLowerCase()
      .replace(/[’‘]/g, "'")
      .replace(/[_–—-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function distanceOne(a, b) {
    if (Math.abs(a.length - b.length) > 1) return false;
    let i = 0, j = 0, diff = 0;
    while (i < a.length && j < b.length) {
      if (a[i] === b[j]) {
        i++;
        j++;
        continue;
      }
      if (++diff > 1) return false;
      if (a.length >= b.length) i++;
      if (b.length >= a.length) j++;
    }
    return diff + (i < a.length || j < b.length ? 1 : 0) <= 1;
  }

  function stem(w) {
    return w.replace(/(?:ing|ation|ions|ies|es|s)$/, '');
  }

  function extractUnits(text) {
    const raw = String(text || '').normalize('NFKC').toLowerCase().replace(/_+/g, ' ');
    const units = [];
    const stripped = raw.replace(
      /\b(?:units?\s*|u)(\d{1,2})\s*[-–—~]\s*(?:u\s*)?(\d{1,2})(?![\da-z.])/g,
      (all, a, b) => {
        const lo = Number(a), hi = Number(b);
        if (lo >= 1 && hi > lo && hi <= 20) {
          for (let u = lo; u <= hi; u++) units.push(u);
          return ' ';
        }
        return all;
      }
    );
    let rest = normalize(stripped).replace(/(\bu\d{1,2})(?=u\d)/g, '$1 ');
    while (/\bu\d{1,2}u\d/.test(rest)) {
      rest = rest.replace(/(\bu\d{1,2})(?=u\d)/g, '$1 ');
    }
    rest = rest.replace(
      /\b(?:units?\s*|u)(\d{1,2})(?![\da-z.])((?:\s*(?:,|、|\/|&|\+|and\b|和|与|至|to\b)\s*(?:(?:units?|u)\s*)?\d{1,2}(?![\da-z.]))*)/g,
      (all) => {
        units.push(...(all.match(/\d+/g) || []).map(Number).filter((n) => n >= 1 && n <= 20));
        return ' ';
      }
    );
    rest = rest.replace(/第?\s*(\d{1,2}(?:\s*[、,和与]\s*\d{1,2})*)\s*单元/g, (_all, ns) => {
      units.push(...(ns.match(/\d+/g) || []).map(Number).filter((n) => n >= 1 && n <= 20));
      return ' ';
    });
    return { units: [...new Set(units)].sort((a, b) => a - b), rest };
  }

  function buildCourseAliasMap(courses) {
    const entries = [];
    for (const c of courses || []) {
      if (!c || !c.id) continue;
      const alts = new Set([normalize(c.id)]);
      if (c.short) alts.add(normalize(c.short));
      if (c.name) alts.add(normalize(c.name));
      for (const extra of c.aliases || []) alts.add(normalize(extra));
      const sortedAlts = [...alts].filter(Boolean).sort((a, b) => b.length - a.length);
      entries.push([c.id, sortedAlts]);
    }
    return entries;
  }

  function parseQuery(query, options) {
    const opts = options || {};
    const concepts = [...DEFAULT_CONCEPTS, ...(opts.synonyms || [])];
    const chineseTerms = concepts
      .flat()
      .filter((x) => /[\u3400-\u9fff]/.test(x))
      .sort((a, b) => b.length - a.length);

    let q = normalize(query);
    const courses = [];
    const kinds = [];
    let audience = '';

    const quizMatch = q.match(/(?:\bquiz|小测|测验)\s*0*(\d{1,2})(?!\d)([a-d])?(?=$|[^a-z0-9])/);
    if (quizMatch) {
      q = q.replace(quizMatch[0], 'quiz ');
    }

    for (const [courseId, alts] of buildCourseAliasMap(opts.courses)) {
      for (const alt of alts) {
        if (!alt) continue;
        const re = new RegExp(
          /[\u3400-\u9fff]/.test(alt) ? escapeRegex(alt) : '\\b' + escapeRegex(alt) + '\\b',
          'g'
        );
        if (re.test(q)) {
          courses.push(courseId);
          q = q.replace(re, ' ');
        }
      }
    }

    for (const [kind, alts] of Object.entries(KIND_ALIASES)) {
      for (const alt of alts) {
        const re = new RegExp(
          /[\u3400-\u9fff]/.test(alt) ? escapeRegex(alt) : '\\b' + escapeRegex(alt) + '\\b',
          'g'
        );
        if (re.test(q)) {
          kinds.push(kind);
          q = q.replace(re, ' ');
        }
      }
    }

    for (const [audKey, alts] of Object.entries(AUDIENCE_ALIASES)) {
      for (const alt of alts) {
        const re = new RegExp(
          /[\u3400-\u9fff]/.test(alt) ? escapeRegex(alt) : '\\b' + escapeRegex(alt) + '\\b',
          'g'
        );
        if (re.test(q)) {
          if (!audience) audience = audKey;
          q = q.replace(re, ' ');
        }
      }
    }

    const rawPhrase = q.trim().replace(/\s+/g, ' ');
    const unitInfo = extractUnits(q);
    const units = unitInfo.units;
    q = unitInfo.rest;

    const phrases = [];
    const multiWordEnglish = [...new Set(concepts.flat().filter((x) => x.includes(' ')))]
      .map(normalize)
      .sort((a, b) => b.length - a.length);
    for (const phrase of multiWordEnglish) {
      if (phrase && q.includes(phrase)) {
        const marker = 'zzphrase' + phrases.length + 'zz';
        phrases.push(phrase);
        q = q.split(phrase).join(marker);
      }
    }

    const terms = [];
    for (const piece of q.trim().split(/\s+/).filter(Boolean)) {
      if (!/[\u3400-\u9fff]/.test(piece)) {
        const ph = piece.match(/^zzphrase(\d+)zz$/);
        terms.push(ph ? phrases[Number(ph[1])] : piece);
        continue;
      }
      let rest = piece;
      while (rest) {
        const hit = chineseTerms.find((x) => rest.startsWith(x));
        if (hit) {
          terms.push(hit);
          rest = rest.slice(hit.length);
        } else {
          const nextCjk = rest.search(/[\u3400-\u9fff]/);
          if (nextCjk > 0) {
            terms.push(rest.slice(0, nextCjk));
            rest = rest.slice(nextCjk);
          } else {
            let end = 1;
            while (end < rest.length && !chineseTerms.some((x) => rest.slice(end).startsWith(x))) {
              end++;
            }
            terms.push(rest.slice(0, end));
            rest = rest.slice(end);
          }
        }
      }
    }

    const cleanTerms = terms.filter((t) => t && !STOP_WORDS.has(t));
    return {
      courses: [...new Set(courses)],
      kinds: [...new Set(kinds)],
      audience,
      units,
      unit: units.length === 1 ? units[0] : null,
      quizNumber: quizMatch ? Number(quizMatch[1]) : null,
      quizSuffix: quizMatch && quizMatch[2] ? quizMatch[2] : '',
      rawPhrase,
      termPhrase: cleanTerms.join(' '),
      terms: cleanTerms
    };
  }

  function containsToken(haystack, token) {
    if (!token) return false;
    if (token.includes(' ')) {
      return token.split(' ').every((w) => containsToken(haystack, w));
    }
    if (/[\u3400-\u9fff]/.test(token)) {
      return haystack.includes(token);
    }
    return new RegExp('(^|[^a-z0-9.])' + escapeRegex(token) + '(?=$|[^a-z0-9])').test(haystack);
  }

  function containsPhrase(haystack, phrase) {
    const norm = normalize(phrase);
    if (!norm) return false;
    const tokens = norm.split(' ').filter(Boolean);
    if (tokens.length < 2) return false;
    const body = tokens.map(escapeRegex).join('\\s+');
    const headCjk = /[\u3400-\u9fff]/.test(tokens[0][0]);
    const tailCjk = /[\u3400-\u9fff]/.test(tokens[tokens.length - 1].slice(-1));
    return new RegExp((headCjk ? '' : '(^|[^a-z0-9.])') + body + (tailCjk ? '' : '(?=$|[^a-z0-9])')).test(
      haystack
    );
  }

  function buildIdentity(doc, topicNames) {
    const name = normalize(doc.name).replace(/\.[a-z0-9]+$/, '');
    const clean = name
      .replace(/\bv\d+(?:[. ]\d+)*/g, ' ')
      .replace(/\b(?:student|teacher|answer key|teacher key|key|draft|final|pdf|handout)\b/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();

    let key;
    let label;
    let quizNumber = null;
    let quizSuffix = '';

    const quizMatch = name.match(/\b(?:quiz|q)\s*0*(\d{1,2})([a-d]?)(?![a-z0-9])/);
    if (doc.booklet && doc.booklet.group_key) {
      key = 'booklet:' + doc.booklet.group_key;
      label = doc.booklet.label || clean || doc.name;
    } else if (quizMatch) {
      quizNumber = Number(quizMatch[1]);
      quizSuffix = quizMatch[2] || '';
      key = 'quiz:' + quizNumber + quizSuffix;
      label = 'Quiz ' + quizNumber + quizSuffix.toUpperCase();
    } else if (doc.lesson_id) {
      key = (doc.kind || 'other') + ':lesson:' + doc.lesson_id;
      label = doc.title || clean || doc.name;
    } else {
      const topics = doc.topics || [];
      key = (doc.kind || 'other') + ':' + (clean || name);
      if (topics.length && topics.length <= 3) {
        const tMap = (topicNames && topicNames[doc.course]) || {};
        label = topics.map((t) => (tMap[t] ? t + ' ' + tMap[t] : t)).join(' · ');
      } else {
        label = doc.title || clean || doc.name;
      }
    }

    return {
      key: (doc.course || 'GEN') + ':' + key,
      label: label || doc.name,
      quizNumber,
      quizSuffix
    };
  }

  function prepare(documents, topicNames) {
    return (documents || []).map((doc) => {
      const topics = doc.topics || [];
      const tMap = (topicNames && topicNames[doc.course]) || {};
      const topicText = topics.map((t) => t + ' ' + (tMap[t] || '')).join(' ');
      const meta = normalize(
        [doc.name, doc.title, doc.rel, topicText, doc.booklet && doc.booklet.label].filter(Boolean).join(' ')
      );
      const full = normalize(meta + ' ' + (doc.content_terms || ''));
      const extractedUnits = extractUnits([doc.name, doc.title, doc.rel].filter(Boolean).join(' ')).units;
      const units = [
        ...new Set([
          ...extractedUnits,
          ...(doc.units || []),
          ...topics.map((t) => Number(String(t).split('.')[0]))
        ])
      ]
        .filter((n) => Number.isInteger(n) && n >= 1 && n <= 20)
        .sort((a, b) => a - b);

      return {
        doc,
        meta,
        full,
        units,
        words: null,
        group: buildIdentity(doc, topicNames)
      };
    });
  }

  function getVariants(term, concepts) {
    const groups = concepts.filter((g) => g.some((x) => normalize(x) === term));
    return [...new Set([term, ...groups.flat().map(normalize)])];
  }

  function search(prepared, query, filters, options) {
    const opts = options || {};
    const f = filters || {};
    const concepts = [...DEFAULT_CONCEPTS, ...(opts.synonyms || [])];
    const parsed = parseQuery(query, opts);

    const allowedCourses = parsed.courses.length
      ? parsed.courses
      : Array.isArray(f.courses) && f.courses.length
        ? f.courses
        : null;
    const allowedKinds = parsed.kinds.length
      ? parsed.kinds
      : Array.isArray(f.kinds) && f.kinds.length
        ? f.kinds
        : [];
    const targetAudience = parsed.audience || f.audience || '';

    function isEligible(item) {
      const m = item.doc;
      if (allowedCourses && !allowedCourses.includes(m.course)) return false;
      if (allowedKinds.length && !allowedKinds.includes(m.kind)) return false;
      // Conservative audience filter: 'student' strictly excludes 'unknown' and 'teacher'.
      if (targetAudience && (m.audience || 'unknown') !== targetAudience) return false;
      if (!f.includeSource && (m.ext === 'tex' || m.status === 'source')) return false;
      if (!f.includeArchive && m.status === 'archive') return false;
      if (parsed.quizNumber !== null) {
        if (item.group.quizNumber !== parsed.quizNumber) return false;
        if (parsed.quizSuffix && item.group.quizSuffix !== parsed.quizSuffix) return false;
      }
      return true;
    }

    const exactUnits = (item) => parsed.units.every((u) => item.units.includes(u));
    const canRecoverUnits =
      parsed.units.length > 1 && !prepared.some((item) => isEligible(item) && exactUnits(item));

    function approximateUnits(item) {
      if (!canRecoverUnits || item.units.length !== parsed.units.length) return false;
      if (!parsed.units.some((u) => item.units.includes(u))) return false;
      const missing = parsed.units.filter((u) => !item.units.includes(u));
      const extra = item.units.filter((u) => !parsed.units.includes(u));
      return missing.length === 1 && extra.length === 1 && distanceOne('u' + missing[0], 'u' + extra[0]);
    }

    const hits = [];
    for (const item of prepared) {
      if (!isEligible(item)) continue;
      const isApproxUnit = !exactUnits(item);
      if (isApproxUnit && !approximateUnits(item)) continue;

      let score = 0;
      let matched = 0;
      const reasons = isApproxUnit ? ['approx_unit:' + item.units.map((u) => 'U' + u).join('+')] : [];
      let numericMiss = false;

      for (const term of parsed.terms) {
        let value = 0;
        let reason = '';
        if (/^\d{1,2}\.\d{1,2}[a-d]?$/.test(term)) {
          if ((item.doc.topics || []).some((t) => String(t).toLowerCase() === term)) {
            value = 30;
            reason = 'topic:' + term;
          } else if (containsToken(item.meta, term)) {
            value = 18;
            reason = 'topic:' + term;
          } else {
            numericMiss = true;
          }
        } else {
          const variants = getVariants(term, concepts);
          if (containsToken(item.meta, term)) {
            value = 24;
            reason = 'title';
          } else if (variants.some((v) => containsToken(item.meta, v))) {
            value = 20;
            reason = 'bilingual_title';
          } else if (variants.some((v) => containsToken(item.full, v))) {
            value = 10;
            reason = 'content';
          } else if (/^[a-z]{4,}$/.test(term)) {
            if (!item.words) item.words = item.full.match(/[a-z]{4,}/g) || [];
            if (item.words.some((w) => stem(w) === stem(term) || distanceOne(w, term))) {
              value = 4;
              reason = 'fuzzy';
            }
          }
        }
        if (value > 0) {
          score += value;
          matched++;
          reasons.push(reason);
        }
      }

      if (numericMiss || (parsed.terms.length > 0 && matched === 0)) continue;

      score += parsed.terms.length > 0 ? (matched / parsed.terms.length) * 40 : 10;
      if (parsed.termPhrase && parsed.termPhrase.includes(' ') && containsPhrase(item.meta, parsed.termPhrase)) {
        score += 18;
        reasons.push('phrase');
      }
      if (item.doc.status === 'archive') score -= 3;
      hits.push({ item, score, reasons: [...new Set(reasons)] });
    }

    hits.sort(
      (a, b) =>
        b.score - a.score ||
        (b.item.doc.mtime || 0) - (a.item.doc.mtime || 0) ||
        String(a.item.doc.rel || '').localeCompare(String(b.item.doc.rel || ''))
    );

    const groupMap = new Map();
    for (const hit of hits) {
      const g = hit.item.group;
      if (!groupMap.has(g.key)) {
        groupMap.set(g.key, {
          key: g.key,
          label: g.label,
          course: hit.item.doc.course,
          kind: hit.item.doc.kind,
          score: hit.score,
          reasons: [...hit.reasons],
          units: [...hit.item.units],
          documents: []
        });
      }
      const bucket = groupMap.get(g.key);
      bucket.score = Math.max(bucket.score, hit.score);
      for (const r of hit.reasons) {
        if (!bucket.reasons.includes(r)) bucket.reasons.push(r);
      }
      for (const u of hit.item.units) {
        if (!bucket.units.includes(u)) bucket.units.push(u);
      }
      bucket.units.sort((a, b) => a - b);
      bucket.documents.push(hit.item.doc);
    }

    const groups = [...groupMap.values()].sort((a, b) => b.score - a.score);
    return {
      query: String(query || ''),
      parsed,
      totalHits: hits.length,
      totalGroups: groups.length,
      groups
    };
  }

  const api = {
    normalize,
    distanceOne,
    extractUnits,
    parseQuery,
    prepare,
    search
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.TeachingHubSearch = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
