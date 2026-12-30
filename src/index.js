const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function sanitizeFlags(raw) {
  const allowed = new Set(['d', 'g', 'i', 'm', 's', 'u', 'v', 'y']);
  const seen = new Set();
  let out = '';
  for (const ch of String(raw || '')) {
    if (allowed.has(ch) && !seen.has(ch)) {
      seen.add(ch);
      out += ch;
    }
  }
  return out;
}

function analyzeRedosRisk(pattern) {
  const warnings = [];
  let score = 0;

  const nestedQuantifier = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/;
  if (nestedQuantifier.test(pattern)) {
    score += 50;
    warnings.push('Nested quantifier detected (e.g. (a+)+): high catastrophic backtracking (ReDoS) risk.');
  }

  const quantifiedAlternation = /\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)[+*{]/;
  if (quantifiedAlternation.test(pattern)) {
    score += 30;
    warnings.push('Quantified alternation group detected (e.g. (a|ab)+): check for overlapping branches.');
  }

  const multiWildcard = /\.\*[^\n]*\.\*|\.\+[^\n]*\.\+/;
  if (multiWildcard.test(pattern)) {
    score += 20;
    warnings.push('Multiple greedy wildcards (.*...* or .+...+) can cause quadratic scanning on non-matching lines.');
  }

  const backRefQuant = /\\[1-9][+*{]/;
  if (backRefQuant.test(pattern)) {
    score += 25;
    warnings.push('Quantified backreference detected: can trigger exponential matching time.');
  }

  if (pattern.length > 300) {
    score += 10;
    warnings.push('Pattern length exceeds 300 chars; consider splitting into smaller maintainable rules.');
  }

  let level = 'low';
  if (score >= 50) level = 'high';
  else if (score >= 20) level = 'medium';

  return { level, score: Math.min(score, 100), warnings };
}

function evaluateRegex(payload) {
  const pattern = typeof payload.pattern === 'string' ? payload.pattern : '';
  const text = typeof payload.text === 'string' ? payload.text : '';
  const flags = sanitizeFlags(payload.flags);
  const replaceWith = typeof payload.replaceWith === 'string' ? payload.replaceWith : '';

  if (pattern.length > 2000) {
    return { ok: false, error: 'Pattern exceeds 2,000 character limit.' };
  }
  if (text.length > 50000) {
    return { ok: false, error: 'Sample text exceeds 50,000 character limit.' };
  }
  if (!pattern) {
    return { ok: false, error: 'Please enter a regular expression pattern.' };
  }

  const risk = analyzeRedosRisk(pattern);
  let re;
  try {
    re = new RegExp(pattern, flags);
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : 'Invalid regular expression.', risk };
  }

  const t0 = performance.now();
  const matches = [];
  const maxMatches = 500;
  let truncated = false;

  if (re.global || re.sticky) {
    let m;
    while ((m = re.exec(text)) !== null) {
      matches.push({
        index: m.index,
        end: m.index + m[0].length,
        match: m[0],
        groups: m.slice(1).map((g) => (g === undefined ? null : g)),
        namedGroups: m.groups ? { ...m.groups } : null
      });
      if (m[0].length === 0) {
        re.lastIndex += 1;
      }
      if (matches.length >= maxMatches) {
        truncated = true;
        break;
      }
    }
  } else {
    const m = re.exec(text);
    if (m) {
      matches.push({
        index: m.index,
        end: m.index + m[0].length,
        match: m[0],
        groups: m.slice(1).map((g) => (g === undefined ? null : g)),
        namedGroups: m.groups ? { ...m.groups } : null
      });
    }
  }

  let replaced = null;
  if (replaceWith.length > 0) {
    try {
      const replaceRe = new RegExp(pattern, flags);
      const out = text.replace(replaceRe, replaceWith);
      replaced = out.length > 10000 ? out.slice(0, 10000) + '\n... [truncated]' : out;
    } catch (err) {
      replaced = 'Replacement error: ' + (err && err.message ? err.message : 'unknown');
    }
  }

  const durationMs = Math.round((performance.now() - t0) * 1000) / 1000;

  return {
    ok: true,
    pattern,
    flags,
    durationMs,
    matchCount: matches.length,
    truncated,
    matches,
    replaced,
    risk
  };
}

const HTML = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Regex Prism — RegExp &amp; ReDoS Playground</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-2: #1a2436;
      --border: #26334a;
      --text: #e6edf7;
      --muted: #93a4bd;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --danger: #f87171;
      --mark-bg: rgba(56, 189, 248, 0.25);
      --mark-border: #38bdf8;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef3f9;
      --border: #d5dfec;
      --text: #111827;
      --muted: #4b5563;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #059669;
      --warn: #d97706;
      --danger: #dc2626;
      --mark-bg: rgba(2, 132, 199, 0.18);
      --mark-border: #0284c7;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      width: 100%;
      max-width: 1120px;
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 2px 0 0;
      font-size: 0.875rem;
      color: var(--muted);
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 12px;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #06131f;
    }
    .presets {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 14px;
    }
    .chip {
      font-size: 0.78rem;
      padding: 5px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--muted);
      cursor: pointer;
    }
    .chip:hover { color: var(--text); border-color: var(--accent); }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      margin-bottom: 14px;
      width: 100%;
      max-width: 100%;
    }
    .card h2 {
      margin: 0 0 10px;
      font-size: 0.95rem;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .pattern-row {
      display: grid;
      grid-template-columns: 1fr;
      gap: 10px;
    }
    @media (min-width: 640px) {
      .pattern-row { grid-template-columns: 1fr 120px auto; }
    }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr;
      gap: 14px;
    }
    @media (min-width: 820px) {
      .grid-2 { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
    }
    label {
      display: block;
      font-size: 0.8rem;
      color: var(--muted);
      margin-bottom: 4px;
    }
    input[type="text"], textarea {
      width: 100%;
      max-width: 100%;
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font-family: var(--mono);
      font-size: 0.88rem;
    }
    textarea { min-height: 150px; resize: vertical; }
    .stats {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      background: var(--surface-2);
      border: 1px solid var(--border);
    }
    .badge.ok { color: var(--ok); border-color: var(--ok); }
    .badge.warn { color: var(--warn); border-color: var(--warn); }
    .badge.danger { color: var(--danger); border-color: var(--danger); }
    .highlight-box {
      font-family: var(--mono);
      font-size: 0.85rem;
      white-space: pre-wrap;
      word-break: break-word;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      min-height: 150px;
      max-width: 100%;
      overflow-x: auto;
    }
    mark {
      background: var(--mark-bg);
      color: var(--text);
      border-bottom: 2px solid var(--mark-border);
      border-radius: 3px;
      padding: 0 1px;
    }
    .table-wrap {
      width: 100%;
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-family: var(--mono);
      font-size: 0.8rem;
    }
    th, td {
      text-align: left;
      padding: 7px 8px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
    }
    th { color: var(--muted); font-family: var(--sans); font-size: 0.75rem; }
    .warn-list { margin: 8px 0 0; padding-left: 18px; color: var(--warn); font-size: 0.84rem; }
    .error-box { color: var(--danger); font-family: var(--mono); font-size: 0.85rem; margin-top: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>Regex Prism</h1>
        <p>JS RegExp evaluator, capture-group inspector &amp; ReDoS risk analyzer</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Toggle Theme</button>
    </header>

    <div class="presets" aria-label="Presets">
      <button class="chip" type="button" data-preset="nginx">Nginx Log</button>
      <button class="chip" type="button" data-preset="semver">SemVer</button>
      <button class="chip" type="button" data-preset="iso">ISO-8601 + Level</button>
      <button class="chip" type="button" data-preset="redos">ReDoS Hazard Demo</button>
    </div>

    <section class="card">
      <div class="pattern-row">
        <div>
          <label for="pattern">Regular Expression Pattern</label>
          <input id="pattern" type="text" spellcheck="false" autocomplete="off">
        </div>
        <div>
          <label for="flags">Flags</label>
          <input id="flags" type="text" value="gm" spellcheck="false" autocomplete="off">
        </div>
        <div style="display:flex;align-items:flex-end;">
          <button id="runBtn" class="btn btn-primary" type="button" style="width:100%;">Evaluate</button>
        </div>
      </div>
      <div style="margin-top:10px;">
        <label for="replaceWith">Optional Replacement Template (e.g. $&lt;ip&gt; -&gt; $&lt;status&gt;)</label>
        <input id="replaceWith" type="text" placeholder="Leave empty to skip replacement preview" spellcheck="false">
      </div>
      <div id="errorBox" class="error-box" hidden></div>
    </section>

    <div class="stats" id="statsBar">
      <span class="badge" id="matchBadge">Matches: 0</span>
      <span class="badge" id="timeBadge">Time: 0 ms</span>
      <span class="badge ok" id="riskBadge">ReDoS Risk: low</span>
    </div>
    <ul id="warnList" class="warn-list" hidden></ul>

    <div class="grid-2">
      <section class="card">
        <h2>Sample Input</h2>
        <textarea id="sampleText" spellcheck="false"></textarea>
      </section>
      <section class="card">
        <h2>Highlighted Matches</h2>
        <div id="highlightBox" class="highlight-box"></div>
      </section>
    </div>

    <section class="card" id="replaceCard" hidden>
      <h2>Replacement Preview</h2>
      <div id="replaceBox" class="highlight-box"></div>
    </section>

    <section class="card">
      <h2>Match &amp; Capture Group Inspector</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Span</th>
              <th>Full Match</th>
              <th>Groups / Named Groups</th>
            </tr>
          </thead>
          <tbody id="matchBody"></tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    const PRESETS = {
      nginx: {
        pattern: '(?<ip>\\d+\\.\\d+\\.\\d+\\.\\d+) - - \\[[^\\]]+\\] "(?<method>GET|POST|PUT|DELETE) (?<path>\\S+) HTTP\\/\\d\\.\\d" (?<status>\\d{3}) (?<bytes>\\d+)',
        flags: 'gm',
        replaceWith: '$<ip> | $<method> $<path> -> $<status>',
        text: '10.0.4.12 - - [24/Apr/2026:10:12:01 +0000] "GET /api/v1/health HTTP/1.1" 200 42\n198.51.100.7 - - [24/Apr/2026:10:12:04 +0000] "POST /api/v1/jobs HTTP/1.1" 201 318\n203.0.113.99 - - [24/Apr/2026:10:12:09 +0000] "DELETE /api/v1/cache HTTP/1.1" 403 91'
      },
      semver: {
        pattern: 'v?(?<major>0|[1-9]\\d*)\\.(?<minor>0|[1-9]\\d*)\\.(?<patch>0|[1-9]\\d*)(?:-(?<pre>[0-9A-Za-z.-]+))?',
        flags: 'gm',
        replaceWith: '',
        text: 'release v2.14.0-rc.1\ndependency 1.0.3\ninvalid 01.2.3\nworker 4.8.2-beta.2'
      },
      iso: {
        pattern: '(?<ts>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z)\\s+\\[(?<level>INFO|WARN|ERROR)\\]\\s+(?<msg>.+)',
        flags: 'gm',
        replaceWith: '[$<level>] $<msg>',
        text: '2026-04-24T09:00:01Z [INFO] Worker booted in 14ms\n2026-04-24T09:00:04Z [WARN] Cache miss for key=edge:42\n2026-04-24T09:00:09Z [ERROR] Upstream timeout after 3000ms'
      },
      redos: {
        pattern: '(a+)+$',
        flags: 'gm',
        replaceWith: '',
        text: 'aaaaaaaaaa\naaaaaaaaaab'
      }
    };

    const els = {
      pattern: document.getElementById('pattern'),
      flags: document.getElementById('flags'),
      replaceWith: document.getElementById('replaceWith'),
      sampleText: document.getElementById('sampleText'),
      runBtn: document.getElementById('runBtn'),
      themeBtn: document.getElementById('themeBtn'),
      errorBox: document.getElementById('errorBox'),
      matchBadge: document.getElementById('matchBadge'),
      timeBadge: document.getElementById('timeBadge'),
      riskBadge: document.getElementById('riskBadge'),
      warnList: document.getElementById('warnList'),
      highlightBox: document.getElementById('highlightBox'),
      replaceCard: document.getElementById('replaceCard'),
      replaceBox: document.getElementById('replaceBox'),
      matchBody: document.getElementById('matchBody')
    };

    function renderHighlighted(text, matches) {
      els.highlightBox.textContent = '';
      if (!matches.length) {
        els.highlightBox.textContent = text;
        return;
      }
      let cursor = 0;
      for (const m of matches) {
        if (m.index > cursor) {
          els.highlightBox.appendChild(document.createTextNode(text.slice(cursor, m.index)));
        }
        const mark = document.createElement('mark');
        mark.textContent = text.slice(m.index, m.end) || '∅';
        els.highlightBox.appendChild(mark);
        cursor = Math.max(cursor, m.end);
      }
      if (cursor < text.length) {
        els.highlightBox.appendChild(document.createTextNode(text.slice(cursor)));
      }
    }

    function renderTable(matches) {
      els.matchBody.textContent = '';
      if (!matches.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 4;
        td.textContent = 'No matches found.';
        tr.appendChild(td);
        els.matchBody.appendChild(tr);
        return;
      }
      matches.slice(0, 100).forEach((m, i) => {
        const tr = document.createElement('tr');
        const c1 = document.createElement('td');
        c1.textContent = String(i + 1);
        const c2 = document.createElement('td');
        c2.textContent = m.index + '..' + m.end;
        const c3 = document.createElement('td');
        c3.textContent = m.match;
        const c4 = document.createElement('td');
        const parts = [];
        if (m.namedGroups && Object.keys(m.namedGroups).length) {
          parts.push(JSON.stringify(m.namedGroups));
        } else if (m.groups && m.groups.length) {
          parts.push(JSON.stringify(m.groups));
        } else {
          parts.push('—');
        }
        c4.textContent = parts.join(' ');
        tr.append(c1, c2, c3, c4);
        els.matchBody.appendChild(tr);
      });
    }

    async function runEval() {
      els.errorBox.hidden = true;
      els.runBtn.disabled = true;
      try {
        const res = await fetch('/api/evaluate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pattern: els.pattern.value,
            flags: els.flags.value,
            text: els.sampleText.value,
            replaceWith: els.replaceWith.value
          })
        });
        const data = await res.json();
        if (!data.ok) {
          els.errorBox.textContent = data.error || 'Evaluation failed.';
          els.errorBox.hidden = false;
          renderHighlighted(els.sampleText.value, []);
          renderTable([]);
          return;
        }
        els.matchBadge.textContent = 'Matches: ' + data.matchCount + (data.truncated ? '+' : '');
        els.timeBadge.textContent = 'Time: ' + data.durationMs + ' ms';
        const lvl = data.risk.level;
        els.riskBadge.textContent = 'ReDoS Risk: ' + lvl + ' (' + data.risk.score + '/100)';
        els.riskBadge.className = 'badge ' + (lvl === 'high' ? 'danger' : lvl === 'medium' ? 'warn' : 'ok');

        els.warnList.textContent = '';
        if (data.risk.warnings.length) {
          data.risk.warnings.forEach((w) => {
            const li = document.createElement('li');
            li.textContent = w;
            els.warnList.appendChild(li);
          });
          els.warnList.hidden = false;
        } else {
          els.warnList.hidden = true;
        }

        renderHighlighted(els.sampleText.value, data.matches);
        renderTable(data.matches);

        if (data.replaced !== null) {
          els.replaceBox.textContent = data.replaced;
          els.replaceCard.hidden = false;
        } else {
          els.replaceCard.hidden = true;
        }
      } catch (err) {
        els.errorBox.textContent = 'Network error: ' + err.message;
        els.errorBox.hidden = false;
      } finally {
        els.runBtn.disabled = false;
      }
    }

    function loadPreset(key) {
      const p = PRESETS[key];
      if (!p) return;
      els.pattern.value = p.pattern;
      els.flags.value = p.flags;
      els.replaceWith.value = p.replaceWith;
      els.sampleText.value = p.text;
      runEval();
    }

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => loadPreset(btn.dataset.preset));
    });
    els.runBtn.addEventListener('click', runEval);
    els.themeBtn.addEventListener('click', () => {
      const root = document.documentElement;
      root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    });

    loadPreset('nginx');
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/api/evaluate') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON request body.' }, 400);
      }
      const result = evaluateRegex(body || {});
      return jsonResponse(result, result.ok ? 200 : 400);
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ ok: false, error: 'Not Found' }, 404);
  }
};