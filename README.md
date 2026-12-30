# Regex Prism

A self-contained Cloudflare Worker RegExp playground with capture-group inspection, replacement preview, and static ReDoS (catastrophic backtracking) risk analysis.

## Endpoints
- `GET /` — Responsive dark/light web UI with built-in log, SemVer, ISO-8601, and ReDoS presets.
- `GET /health` — Returns `{"ok":true}`.
- `POST /api/evaluate` — Evaluates `{ pattern, flags, text, replaceWith }` and returns matches, spans, numbered/named capture groups, execution time, replacement output, and ReDoS risk score.