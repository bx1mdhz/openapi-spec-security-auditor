# OpenAPI Spec Security Auditor

Offline auditor for the **OpenAPI 3.x JSON spec** of an API **you own**. Paste the spec JSON — or point the CLI at a local file — and get a 0–100 score, a letter grade, an operations table, and findings with severity, evidence and a concrete fix for each problem.

> ⚠️ **Legal / defensive use only.** Only audit APIs you own or have written permission to test. This tool is fully offline: it never calls the API, never fetches a URL from the spec, and does not exploit other APIs — it only analyses the text you give it.

**JSON only:** input is OpenAPI JSON (stdlib `json`, no extra dependencies). If your spec is YAML, convert it to JSON first with your usual OpenAPI tooling (e.g. `npx @redocly/cli bundle openapi.yaml -o openapi.json`, or your framework's `/openapi.json` endpoint saved to a file).

## What it checks

- **Authentication coverage** — missing/empty `components.securitySchemes`, operations without security (medium; high for `POST`/`PUT`/`PATCH`/`DELETE`, critical/high for `/admin`, `/internal`, … paths), `security: []` explicitly disabling auth, optional auth (`security: [{}]`), undefined schemes referenced by operations, schemes defined but never used, webhooks without security.
- **Weak schemes** — API key in the query string (high) or cookie, HTTP Basic auth, bearer without `bearerFormat`, OAuth2 **implicit** and **password** flows, OAuth2/OpenID Connect URLs over plain HTTP, OAuth2 flows/operations without scopes, unknown scheme types.
- **Transport** — plain-HTTP `servers`, credentials embedded in a server URL, localhost servers in a published spec, server template variables that allow HTTP, HTTP `externalDocs`.
- **Responses** — secured operations missing **401** / **403**, operations without **429** or rate-limit headers (`RateLimit-*`, `Retry-After`), mutating operations without a 400/422, missing responses, `text/html` and XML content types, verbose error fields (`stackTrace`, `exception`, `sql`, …) in response schemas.
- **Data exposure** — sensitive fields (`password`, `token`, `secret`, `apiKey`, `ssn`, card fields, …) in response schemas, hard-coded-looking secrets in examples/defaults (JWT, AWS key, private key, bearer/GitHub/API keys), plausible real values in password/token examples, sensitive query parameters (`?api_key=…`).
- **Input validation** — object schemas without `additionalProperties: false`, objects without `required`, unbounded strings (no `maxLength`), arrays (no `maxItems`) and numbers (no `maximum`), weak password `minLength`, mass-assignment fields in request schemas (`isAdmin`, `role`, `permissions`, …), parameters without schemas, pagination `limit` without `maximum`, collection endpoints without pagination.
- **Uploads** — binary/multipart file fields without size/type restrictions, `*/*` / `application/octet-stream` upload content types.
- **Misc** — CORS wildcard hints (`Access-Control-Allow-Origin: *`), Swagger/OpenAPI 2.0 documents, missing `openapi`/`info`/`paths`, missing `operationId`/`summary`, deprecated operations, `TRACE` operations, `requestBody` not marked `required`.

Scoring: start at 100, subtract 25/12/6/3/0 points per critical/high/medium/low/info finding, floor 0. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, E ≥ 50, F < 50. Repetitive schema problems (unbounded fields, missing `additionalProperties`, …) are grouped into one finding with a count and examples, so one systematic issue does not zero the score by itself.

## Demos

The built-in demos use fictional `example.com` APIs, so their scores never change:

| Demo | Score | Grade | What it shows |
|---|---|---|---|
| `good` | 100/100 | A | HTTPS, bearer JWT + OAuth2 scopes, 401/403/429 everywhere, bounded strict schemas |
| `mixed` | 61/100 | D | HTTP staging server, public product list, unauthenticated DELETE, one unbounded field |
| `bad` | 0/100 | F | HTTP, Basic + API-key-in-query + implicit/password OAuth, open admin DELETE, leaked token example, unrestricted upload, CORS `*` |

## Run the web UI

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131
```

Paste your OpenAPI JSON and submit. Past audits are kept in a local SQLite history (summary, operations table and findings) and each report can be downloaded as Markdown.

## Run the CLI

```bash
python cli.py --demo good                    # built-in demo
python cli.py --list-demos
python cli.py --file openapi.json            # your own spec
python cli.py --file openapi.json --name "My API" --out report.md
python cli.py --list                         # saved audits
python cli.py --demo bad --no-save           # do not save to history
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Project layout

- `checker.py` — OpenAPI JSON parser + checks, scoring (`audit_text` / `audit_spec`)
- `demo_data.py` — good/mixed/bad demo specs
- `app.py` — Flask web UI on port 3131
- `cli.py` — command-line interface
- `db.py` — SQLite audit history
- `report.py` — Markdown report export
- `templates/`, `static/` — web UI (including the KADIM Mohamed signature)
- `tests/` — pytest suite

## License

MIT — see [LICENSE](LICENSE).

BY: KADIM Mohamed
