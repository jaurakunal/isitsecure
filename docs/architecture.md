# Architecture

isitsecure is a unified security scanning pipeline that runs SAST, DAST, and LLM-powered analysis in a single orchestrated flow. This document explains how the pieces fit together.

## The Scan Pipeline

Every scan follows this sequence: `agent.scan()` runs 18 phase methods (the numbered phases below, including the .x sub-phases) and then builds the report (Phase 10), 19 steps in all; with fix generation the list below has 20 entries. Phases are skipped automatically based on scan mode and available inputs. Phase 11 (fix generation) is not part of `scan()`; it runs afterwards, on request.

```
Phase 1:  URL Ingestion          ─── Playwright captures HTML + JS bundles
Phase 2:  Endpoint Discovery     ─── JS bundles + OpenAPI specs + HTML forms + active probing
Phase 3:  Authenticated Crawl    ─── Browser login + BFS page discovery
Phase 3.5: OOB Registration      ─── Setup blind SSRF/injection callbacks
Phase 4:  DAST Scanners          ─── 16 scanners run in parallel (quick; deep adds 3 = 19)
Phase 5:  Authenticated DAST     ─── JWT, RLS, privilege escalation, cross-user IDOR
Phase 5.5: Probe Analysis        ─── Cross-scanner pattern detection on HTTP pairs
Phase 5.6: OOB Collection        ─── Poll for blind vulnerability callbacks
Phase 6:  Repo Ingestion         ─── Clone + index repository
Phase 6.5: LSP Initialization    ─── Start TypeScript Language Server
Phase 7:  SAST Scanners          ─── 18 scanners run in parallel (+1 LLM verifier with an API key)
Phase 7.5: LSP Validation        ─── Trace auth flows, suppress false positives
Phase 8:  LLM Code Review        ─── AI analyzes high-risk routes
Phase 9:  Cross-Reference        ─── Pair DAST and SAST findings by category
Phase 9.1: SAST-Guided DAST     ─── Generate targeted tests from code findings
Phase 9.2: LLM Business Logic    ─── AI plans business logic attacks
Phase 9.4: Injection Adjudication ── AI drops heuristic injection false positives
Phase 9.5: LLM Triage           ─── Deduplicate, enrich, prioritize, theme
Phase 10: Report                 ─── Build DeepScanReport
Phase 11: Fix Generation         ─── AI generates code patches (separate step after scan(), --output fixes)
```

## How Each Phase Works

### Phase 1–2: Discovery

The scanner first understands your application's attack surface using **several complementary discovery strategies** (`EndpointDiscoveryScanner`), so it works on SPAs, classic server-rendered apps, and frontend-less REST APIs alike:

1. **Playwright** navigates to your URL and captures the rendered HTML + all loaded JavaScript bundles.
   Bundles are collected from `<script src>` **and** from `<link href="….js">` — modulepreload,
   preload and prefetch. A code-split SPA ships its entry bundle as a `<script>` and every lazy
   route chunk as a `<link>`, so a script-only sweep sees the shell and none of the routes. On
   Juice Shop that gap hid 10 of the 13 JavaScript files, and with them `/api/Users` and
   `/api/Feedbacks`: adding the `<link>` source took url-only discovery from 61 endpoints to 123
2. **Seven regex patterns** extract API endpoints from the JS code: fetch calls, axios requests, Supabase `from()` queries, route definitions, parameterized paths
3. **OpenAPI/Swagger spec discovery** — probes 13 well-known spec locations (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/v2/api-docs`, `/swagger/v1/swagger.json`, `/.well-known/openapi.json`, …) for each API base, parses any spec it finds, and extracts every declared endpoint with its methods, path parameters (including `{templated}` segments), and query parameters. This surfaces APIs with no crawlable frontend
4. **HTML form/link discovery** (`html_endpoint_extractor`) — parses server-rendered pages with a stdlib `HTMLParser` to extract `<form action>` targets (with their `<input>`/`<select>`/`<textarea>` field names as parameters) and `<a href>` links that carry query parameters. This surfaces classic MVC apps that have no JS API bundle. It runs both in url-only discovery (bounded same-origin crawl) and inside the authenticated crawler after each page load
5. **Cross-origin backend mining** (`js_bundle_miner`) — a static-shell SPA often keeps its API on another host (an API-gateway origin) named only inside the bundle. The miner pulls plausible first-party backend origins out of the bundle (third-party providers, CDN/bucket hosts, IPs and hosts with no API evidence are rejected, so a mined host never widens scope to an unrelated party), resolves `(METHOD, path)` call sites including base+property URL concatenation (`this.http.post(this.server + this.host)`), and, only when the user opts in with `--follow-mined-backends`, feeds both into the inventory and the active-probe set (by default a mined origin is just logged with its evidence, never probed). It also provides SPA route mining and catch-all-200 static-shell detection helpers
6. **Active probing** hits common API base paths (`/api`, `/graphql`, `/rest/v1/`) to discover endpoints not visible in JS
7. Each endpoint is categorized: `USER_DATA`, `RESOURCE_CRUD`, `AUTH`, `ADMIN`, `PAYMENT`, `FILE_ACCESS`, `PUBLIC`

This matters because SPAs hide their API surface in JavaScript bundles, server-rendered apps expose it only in HTML forms, and REST APIs may expose nothing but an OpenAPI spec. Traditional crawlers miss most of it.

**Endpoint prioritization + time budget** — before the DAST scanners run, a shared prioritizer (`endpoint_prioritizer.rank()`) scores endpoints per attack dimension (INJECTION, IDOR, XSS, CSRF, AUTH) so the most likely-vulnerable endpoints are tested first. The injection, XSS, IDOR, CSRF, auth-bypass, and HTTP-probe scanners use this shared prioritizer. Separately, every DAST scanner that loops over endpoints, pages, or requests works within a cooperative `TimeBudget`, checking `budget.expired()` at the top of that loop so high-risk paths get covered — and the findings gathered so far are returned — before the external hard timeout cancels the scanner (which would discard them). See [When a scanner runs out of time](#when-a-scanner-runs-out-of-time).

Ranking has to account for injection that arrives somewhere other than a parameter. A file upload takes no query string, no path parameter and no body field — its payload *is* the file — so every parameter-shaped signal scores it zero and a cap of 30 never reaches it. `EndpointCategory.FILE_ACCESS` therefore counts toward the INJECTION dimension: on Juice Shop that moved `/file-upload` from 73rd of 77 to 6th, and with it the two XXE vulnerabilities behind it.

### Phase 3: Authenticated Crawl

If credentials are provided:

1. Playwright launches a headless browser and logs in via the actual login form. **Form-scoped login-field detection** (`BrowserLoginHelper.detect_and_fill_login`) locates the visible password field, scopes to its enclosing `<form>`, and fills the identity field in that same form — so it logs in even when the identity field isn't named `email` (e.g. `userName`, `login`, `handle`) without any hardcoded selectors. Login is hardened for heavy SPAs: it waits for network-idle and a rendered password input, **discovers the login page** from a bare origin (a "log in" link, then common routes such as `/#/login`), and submits via the fixed selectors, then a structural form-submit, then the Enter key. The token is captured by **polling both browser storage and the wire** (the Bearer JWT the app itself sends), with a reload nudge as a last resort. A JWT that the app both keeps in storage and sends in a **request header of its own** (not `Authorization`) is taken as the session token ahead of any other stored JWT: the header sent on the most requests wins, and the session then carries that header instead of `Authorization: Bearer`, together with the other headers the app set on the same request (for example an API key the backend needs next to the token; headers the browser adds by itself are left out). A JWT in a custom header that is not in the app's storage (a third-party script's token) is ignored. An unsigned (`alg: none`) token with an empty signature counts as a JWT. When storage holds several JWTs and the app has not yet shown which one it uses, the capture watches for about two more seconds and then reloads the page once so the app sends its session token, because a login flow can store and send a one-off token before the real one. Storage is searched by JWT *shape* (`looks_like_jwt`) under any key, including double-serialized blobs such as Redux-persist. A **cookie-only session** is accepted (with a loud warning that JWT attacks cannot run), and the Playwright `storage_state` is exposed in `AuthSession.user_metadata["storage_state"]` alongside `["cookies"]` so a later crawl can replay the logged-in browser state. Tokens and passwords are never logged
2. Network interception captures every API call the authenticated app makes
3. BFS (breadth-first search) crawls dashboard pages, discovering endpoints that only appear after login — the same HTML form/link extractor runs after each page load
4. The crawler extracts **owned resource IDs** — UUIDs and numeric IDs that belong to the authenticated user
5. These IDs are used later for IDOR testing: "can User B access User A's resources?"

For frontend-less REST APIs, `RestLoginAuthProvider` (the `token` auth provider) skips the browser entirely: it POSTs credentials to a login endpoint (auto-discovered, or given via `--login-url`), extracts the bearer token from the JSON response (or via JWT regex), and builds an authenticated session directly.

After the crawl, the orchestrator hands the captured auth (bearer token and/or session cookie) to every HTTP DAST scanner that exposes `_auth_headers` (the `AuthAwareScanner` mixin in `engine/shared/auth_aware.py`). Each such scanner passes those headers as `extra_headers` to its `RateLimitedClient`, so the standard probes — injection, CSRF, SSRF, CORS, headers, open-redirect, mass-assignment, file-upload, GraphQL, HTTP-probe, source-map — run behind the login wall against protected endpoints instead of being redirected to the login page. Two deep-only scanners that use a raw `httpx` client (rate-limit and password-reset) are also auth-aware (#119): they merge the session into their client's base headers so behind-login rate-limit/reset endpoints are reachable. The auth-bypass scanner is deliberately **not** auth-aware — its tests depend on the absence or manipulation of auth, so injecting a live session would make bypass attempts spuriously succeed; the `hasattr(_, "_auth_headers")` guard skips it.

### Phase 4–5: DAST Scanners

16 standard scanners run in parallel at quick depth (deep adds 3 aggressive
ones — rate-limit, auth-bypass, password-reset — for 19), each with a hard
per-scanner timeout (`ScannerTimeouts`, resolved in `agent.py`; any scanner
not listed gets the 600s default):

| Scanner | Hard timeout | Depth |
|---|---|---|
| SQLi / injection (`active_injection_scanner`) | 5400s | quick + deep |
| XSS | 3600s hard cap; the scanner's own budget is 900s at quick, 3600s at deep | quick + deep |
| Auth bypass | 1800s | deep only |
| Rate limit | 900s | deep only |
| HTTP probe | 900s | quick + deep |
| CSRF, CORS, SSRF, headers, GraphQL, upload, open redirect, session, mass assignment, source map, mixed content, SRI, client exposure | 600s (default) | quick + deep |
| Password reset | 600s (default) | deep only |

The authenticated and special passes use their own limits: IDOR cross-user and privilege escalation 1800s, DOM XSS 1800s, SAST-guided DAST 1800s. On the SAST side the git-secret scanner has 90s and the Semgrep taint analyzer 150s; every other SAST scanner gets the 600s default.

**Timeout isolation**: If one scanner hangs or crashes, the rest continue. `run_scanner_safe()` wraps every scanner with timeout + exception handling, and publishes its deadline so a scanner short of time returns what it found rather than being cancelled holding it. A scanner that times out or crashes (including by `CancelledError`) is recorded in `DeepScanReport.scanner_errors`; the streamed runners always post a completion marker so the drain loop cannot wait forever. When `ingestion_errors` or `scanner_errors` is non-empty the launch verdict becomes an explicit "scan incomplete" state (never "safe to launch") and the grade is labelled provisional; the thresholds are unchanged, and critical/high findings still produce their normal verdicts. The same flag drives the MCP `scan`/`verify`/markdown export (`incomplete`, `coverage_gaps`), the GitHub commit status (`error` instead of `success`) and the badge text. After the SAST, LLM review and business-logic phases the agent also reads each scanner's `skipped_files`, `skipped_steps` and `unchecked_packages` into `scanner_errors` (`record_skipped_work`); the business-logic scanner contributes "plan skipped: inconclusive" entries there when a plan's steps got no usable response, so a plan that could not be tested never reads as a clean pass. A worker cancelled or interrupted still posts its completion marker and then re-raises, so cancelling a scan still cancels. Only the JSON report carries `scanner_errors`, `ingestion_errors` and `launch_verdict.incomplete`; SARIF carries none of these fields, and the CLI exit code changes only for an ingestion failure.

**Web server guard**: `server/app.py` carries no auth, so it is loopback-only by design and defends itself against browser-borne attacks on a local port. A `HostOriginGuard` answers `421` to any `Host` that is not `localhost`, `127.0.0.1`, `[::1]` or the `--host` value (extendable with `ISITSECURE_ALLOWED_HOSTS`), which blocks DNS rebinding, and it refuses state-changing requests and WebSocket upgrades whose `Origin` is not same-origin (extendable with `ISITSECURE_ALLOWED_ORIGINS`). It keeps at most 50 finished scans in memory, and a scan that errors is reported as `failed`. The exact rules are in the README's *Security model*.

**Evidence redaction**: probe captures in reports have cookies, `Authorization`/API-key/CSRF headers, any header whose name contains token/secret/key/session, token- or password-like JSON and form fields, Bearer values and JWTs replaced with a `REDACTED` placeholder; the rest of the body is kept so the evidence stays useful. JWTs shown in auth-bypass finding text are masked to an 8-character prefix plus length. A capture's curl command therefore will not replay an authenticated request verbatim.

**Shared redactor and evidence pair (#282)**: `engine/shared/redaction.py` layers PII and token masks on the key-based redaction above, and every export (JSON, HTML, SARIF, Markdown, and the MCP `export` tool) runs the report through `redact_report` first, so `description`, `technical_detail`, `evidence`, `request_payload`, the response previews, probe captures and IDOR previews carry no raw secrets. Masks keep the shape so a finding still shows what was exposed: emails become `a***@example.com`, SSNs `***-**-****`, phone/card numbers keep their separators with digits starred, JWTs `eyJ…[redacted JWT, 3 segments]`, and long hex or letters-plus-digits secrets `[redacted token]`; credential header values (Authorization, Cookie, Set-Cookie, X-API-Key, ...) are replaced and their names kept. Known provider keys keep their prefix (`sk_live_[redacted token]`, `ghp_…`, `xoxb-…`, `AIza…`, `AKIA…`), PEM private-key blocks are masked as one unit, and SAST code snippets are masked for secrets only (the line structure and the `>>>` flagged-line marker stay). Not masked: hyphenated UUIDs, ISO timestamps, epoch seconds/milliseconds, version strings, digit runs under 12 and digit runs under an `id`-style key (so 9-12 digit ids still prove an IDOR/BOLA), plain words and identifiers without digits, hashes that follow a `commit`/`sha`/`revision`/`build`/`hash` label, token metadata keys (`token_type`, `tokenCount`, `max_tokens`) and `true`/`false`/`null`. An ungrouped 9-11 digit phone number is therefore not masked. Redaction is regex-based best effort, lossy by design, and not a DLP guarantee: a secret in an unknown shape can pass through. Redaction happens at export, not at scan time, so the injection adjudicator still sees raw responses. An exported copy is pinned to the raw finding's fingerprints (masking the flagged line would otherwise change them), so `.isitsecureignore` entries and baselines keep matching. The MCP `explain`, `scan` and `export` outputs and the finding text in a `fix` brief are redacted; a fix brief's `file_content` is the user's local source and stays raw. In the web server the STORED report is unredacted (fixes and verification need it); `/api/scan/{id}/report`, `report.html` and the event stream redact on the way out and fail closed (a report that does not validate is scrubbed value by value, or rendered as an error, never returned raw), while `/api/fix` input stays raw. Fix output (`--output fixes`, `/api/fix` diffs, a host-written fix) may echo secret-shaped strings from the source; redacting finding text fed to the fix prompts is not done yet. DAST findings may also carry `evidence_pair` (`EvidencePair`): a redacted baseline (control) and proof request/response excerpt with status, body length and a one-line note, built with `engine/shared/evidence_pair.build_evidence_pair`. Today the error-based SQLi and NoSQL findings set it; other scanners that already hold a control response adopt it by calling the same builder. Older report JSON without the field still loads.

**Rate limiting**: All HTTP requests go through `RateLimitedClient` with configurable concurrency and per-request delays. This prevents getting blocked by the target's WAF.

Authenticated scanners run separately with two sessions (User A and User B) for cross-user testing:
- **JWT Scanner**: Tests alg:none bypass, weak secrets, key confusion
- **RLS Deep Scanner**: Queries Supabase tables with anon key and cross-user tokens
- **Privilege Escalation**: 8 tests including admin route access, role self-elevation, RPC bypass
- **Cross-User IDOR (BOLA)**: User B tries to read/write/delete User A's resources. The scanner harvests User A's real object IDs from parent collections (e.g. `GET /api/tasks` yields task IDs — handling both numeric and UUID id shapes), then swaps them into User B's requests. An **anonymous-access guard** first probes each resource without any auth and suppresses the finding if the endpoint is simply public, and a content-match check confirms User B actually received User A's data rather than an empty or generic response

### Phase 6–7: SAST Scanners

The repository is cloned (shallow, to temp dir) and indexed:

1. **Framework detection** — reads `package.json` to identify Next.js, Remix, SvelteKit, Express, etc.
2. **Backend detection** — identifies Supabase, Firebase, Prisma, Drizzle, tRPC
3. **Route mapping** — framework-specific mappers extract route files and their HTTP methods:
   - `NextJSRouteMapper`: `app/api/**/route.ts` → route pattern + methods
   - `ExpressRouteMapper`: `app.get('/path', ...)` → route pattern + methods
   - `TRPCRouteMapper`: `router.query/mutation` → procedures
   - `GraphQLRouteMapper`: schema definitions → query/mutation types
4. **File indexing** — reads all source files into memory (filtered by extension and size limit). Vendored/generated directories are skipped by matching the path relative to the scan root, so a clone that lives under a directory named `build` or `env` is still scanned. Symlinked files and anything reached through a symlinked directory are never read, by ingestion or by any route mapper, the Kubernetes scanner, the semgrep language probe or the auth-flow tracer (they all go through `iter_repo_files` / `read_repo_file` in `shared_utils.py`; in-repo links are skipped too, and a clone whose own parent path contains symlinks still works). Semgrep itself does not follow symlinks either, and workspace globs from `package.json`/`pnpm-workspace.yaml` that are absolute, contain `..`, or resolve outside the clone are ignored with a warning.

18 SAST scanners then run in parallel against the indexed codebase (plus the LLM-powered Semantic Rule Verifier when an API key is available). One of them, the **Semgrep Taint Analyzer** (`semgrep_taint`), is a deterministic source→sink injection floor for JS/TS, Python, Java, Kotlin, and Go that sits beneath the LLM code reviewer: it catches the mechanical SQLi/XSS/SSRF/path-traversal/command-injection/SSTI cases reproducibly and for free, leaving the LLM to cover business logic and uncatalogued libraries. It is opt-in (`[taint]` extra) and no-ops if the `semgrep` binary is absent.

Each phase is a method on the agent (`_phase_url_ingestion`,
`_phase_dast_scanners`, …) taking a `ScanContext` — the twenty-seven values
that cross a phase boundary, named in `engine/scan_context.py` rather than
held as locals. `scan()` itself is the sequence of those calls.

### Phase 7.5: LSP Validation

If TypeScript and Node.js are available, the **TypeScript Language Server** is used to trace auth flows.

The server carries no TypeScript of its own and resolves one from the workspace — but ingestion strips `node_modules`, so there is never one there. Phase 6.5 therefore locates a TypeScript 5.x `tsserver.js` (`lsp/tsserver_locator.py`: `$ISITSECURE_TSSERVER_PATH` → the scanned project → `~/.isitsecure/lsp` → the global npm root) and passes it as `tsserver.path` in the handshake. Without it the server refuses to start and this phase is skipped entirely.



```
Route file: app/api/tasks/[id]/route.ts
  → imports protectedProcedure from @/lib/trpc
    → LSP go-to-definition → trpc.ts:42
      → finds supabase.auth.getUser() call
        → Auth IS genuinely applied → suppress false positive
```

Findings the tracer disproves are removed from the report, matched back **per
route** — a finding carries the route it is about, so one guarded route in a
file of a hundred cannot vouch for the rest.

This is unique — no commercial SAST tool uses compiler-level definition resolution to verify that auth middleware actually works.

### Phase 8: LLM Code Review

Not every route gets LLM review (too expensive). Five **review triggers** select which routes are worth the API cost:

| Trigger | Priority | Logic |
|---|---|---|
| **Financial Operation** | 0 (always) | Route pattern or content contains payment/checkout/billing keywords |
| **Cross-Scanner Flagged** | 1 | Route flagged by 2+ different SAST scanners |
| **State Mutation** | 2 | POST/PUT/PATCH/DELETE routes |
| **Risk Indicator** | 3 | Route content matches risk patterns (eval, exec, raw SQL) |
| **Import Graph Centrality** | 4 | Non-route files imported by many high-risk routes |

Each trigger type gets a **specialized system prompt**. The financial operation trigger uses a prompt focused on race conditions, idempotency, and price manipulation. The injection trigger uses a prompt focused on data flow and sanitization.

**Import graph centrality** is worth explaining: the scanner builds a module dependency graph, identifies files with high fan-in from already-selected routes, and sends those shared helpers to LLM review too. A bug in `lib/db.ts` imported by 15 routes has massive blast radius — this catches it regardless of content.

### Phase 9: Cross-Referencing

The cross-referencer (`engine/cross_referencer.py`) pairs DAST and SAST findings by category **and by target**:

```
DAST: IDOR on /api/tasks/[id]    ──┐
                                     ├── CONFIRMED: IDOR + missing auth
SAST: Missing auth on tasks/[id]  ──┘
```

A category match alone is not enough: unrelated findings that merely share a category (an IDOR on `/api/orders/1` and an IDOR in `admin/reports.py`) are left as separate, unboosted findings. A pair must also be *related*: the DAST endpoint shares a distinctive word (a path segment such as `orders`, or a query parameter name; generic words like `api` or `routes` do not count) with the SAST finding's file path or text, or both findings quote the same long opaque token (a leaked secret). Six category pairs (DAST + SAST) can produce a confirmed finding:
- IDOR + IDOR → **Confirmed IDOR**
- IDOR + Auth weakness (missing auth) → **IDOR with missing auth**
- RLS misconfiguration + RLS misconfiguration → **Confirmed RLS gap**
- Exposed secrets + Exposed secrets → **Confirmed secret leak**
- Exposed API endpoint + Auth weakness → **Confirmed exposed endpoint**
- Injection risk + Injection risk → **Confirmed injection**

Each SAST finding is consumed at most once (first related match wins), and the confirmed finding takes the higher of the two severities boosted by one level (capped at critical; two INFO findings are not boosted). Confirmed findings are appended alongside the original DAST and SAST findings; the originals are not removed here.

Cross-referenced findings get higher confidence and boosted severity because they're proven from both sides.

### Phase 9.1: SAST-Guided DAST

This is the core differentiator. Six strategies generate targeted DAST tests from SAST findings:

| Strategy | SAST Input | DAST Test Generated |
|---|---|---|
| **Auth Bypass** | Route missing auth check | Send an unauthenticated GET/HEAD to the endpoint (never a mutating method; the route is matched on whole path segments) |
| **IDOR Targeted** | Route missing ownership check | Request the endpoint's discovered URL with its own method; when a parameter name is known, send `param=00000000-0000-0000-0000-000000000001` (query string for GET, JSON body otherwise; the path ID is not swapped) |
| **Injection Targeted** | Raw SQL concatenation detected | Send `' OR '1'='1' --` (and a UNION probe) to the flagged parameter, plus XSS payloads. Only with a safe method (GET/HEAD): an endpoint that exposes only unsafe methods (DELETE/PUT/PATCH/POST) is skipped with a logged note, and is probed with GET only when its route also declares GET. Payloads are never stacked statements |
| **Mass Assignment** | Schema has `isAdmin` field | POST/PUT/PATCH (only the methods the route declares, or the discovered endpoint's own mutation method when the route lists none; a POST is never invented) `{"isAdmin": true}` to the endpoint |
| **Race Condition** | LLM flags TOCTOU | Fire 5 concurrent mutations (payment-like endpoints are dry-run only) |
| **RLS Bypass** | Table missing RLS policy | Query Supabase REST API with anon key |

Guided tests are de-duplicated against findings already reported on the same URL by test type (an existing XSS finding does not suppress the SQLi probe, an existing auth finding does not suppress the race test). **A probe is a finding only when the response body shows it, never on a bare HTTP 200.** The runner puts parameters where the server reads them (query string for GET/HEAD/DELETE/OPTIONS, JSON body for POST/PUT/PATCH) and judges each strategy on evidence: SQLi needs a database error that a benign value does not produce (a bare 5xx under the payload is only a MEDIUM, low-confidence finding); XSS needs the payload reflected unescaped in a non-JSON response; RLS bypass needs rows returned (`[]` is what a protected table returns); unauthenticated access needs data that differs from the app's catch-all page (JSON data is CRITICAL, any other distinct page a low-confidence MEDIUM, a single-page-app shell nothing); an IDOR probe needs a JSON object that is not an HTML shell (MEDIUM, or LOW when the body is identical for any id); mass assignment is HIGH only when the privileged field is echoed back (otherwise LOW, "unverified"); a race needs more than one successful non-HTML response (MEDIUM when the bodies differ, otherwise LOW). Tests already covered by an existing finding on the same endpoint and category are skipped, and the five requests of a race batch are kept together.

Commercial tools call DAST↔SAST correlation "IAST" and sell it as post-hoc matching. isitsecure's approach is **generative** — code findings create new dynamic tests that wouldn't have been run otherwise.

### Phase 9.4: Injection Adjudication

The active DAST injection scanner uses heuristics — response-size deltas and error strings — to flag SQL/NoSQL/command/template/XXE injection. Those heuristics misfire on benign behaviour: a redirect that renders the single-page-app shell, pagination, timestamps, or dynamic content can inflate a response just as much as a real data leak (issue #5).

The **injection adjudicator** (`engine/triage/injection_adjudicator.py`) runs before triage and hands the LLM, for each borderline DAST injection finding, the payload plus the **baseline (safe-value) response** and the **injected response**, asking whether the difference is genuinely caused by injection or is normal application behaviour. Findings judged benign are dropped. Design guarantees:

- It only ever **removes** a candidate — never creates or mutates findings — and only DAST injection findings whose title is in the adjudicated set. The deterministic Semgrep taint (SAST) findings are never touched.
- It **fails open** on any LLM or parse error (a failed/malformed response keeps every finding), and the prompt resolves genuine uncertainty to "genuine." It is a precision filter, not a hard guarantee: a confident-but-wrong `benign` verdict can still drop a true positive, so it trades a little recall for fewer false positives. The target's response bodies are fenced as untrusted data in the prompt, and the target-derived one-line fields (title, URL, payload, detail) are collapsed to a single line and length-bounded so a hostile target cannot forge a finding header or inject a "benign" verdict to suppress its own findings. The verdict array is read tolerantly (the last well-formed array, so bracketed prose around it is harmless) and a non-string `id` is ignored.
- It is a **strict no-op without an LLM client**, so the deterministic `--llm none` scan (and the benchmark floor) is unaffected — the false positives it removes are a with-API-key precision improvement, not a change to the rule-based detection.

To make this possible, the scanner attaches the baseline (safe-value) response body to the borderline findings — the NoSQL size-oracle findings and the error-based SQLi findings (`DeepFinding.baseline_response_preview`) — so the model has both sides to compare. For error-based SQLi this lets it separate a real injection (the SQL error appears only under the payload) from a false positive (the "error" text is already in the baseline, or isn't really a query error) — the flaky `vampi-secure` SQLi false positives (#125). As with the rest of this phase, that clean-up only happens when an API key is present; the `--llm none` scan still emits the raw finding.

### Phase 9.5: LLM Triage

The triage service processes all findings through four stages:

**Stage 0: Rule-based deduplication** (no LLM cost)
- Pass 1: Exact title match → keep highest severity (per location for one-handler-at-a-time categories; the other source locations are listed on the survivor)
- Pass 2: Same file + line number **and same category** → merge (the other titles are listed under "Also affects")
- Pass 3: Same scanner + category + file with 3+ findings → group into one (for one-handler-at-a-time categories the title is part of the key, so SQL injection, command injection and XSS in one file stay separate)
- Pass 4: Fuzzy title match (60% word overlap; 90% for shared-root categories such as dependencies and secrets, whose titles differ in exactly the package or key type) within one category → deduplicate, never across differing locations of an instance-scoped finding

**Finding fingerprints** (`engine/identity.py`) additionally carry a discriminator: the flagged source line (SAST, line number excluded, used only when the `>>>` flagged-line marker positively identifies it; a finding whose line is unknown or came from an LLM keeps the legacy value so an import added at the top of a file cannot change it) or the first injected parameter name the scanner recorded (DAST; only as stable as the scanner's choice of parameter). Two same-titled findings in one file therefore get different fingerprints, so suppressing one does not hide the other and a newly added second instance shows up under `--baseline`. A finding without a discriminator keeps its original fingerprint value, and lookups against `.isitsecureignore` and baseline files accept either the current or the legacy fingerprint, so existing entries keep matching (a legacy entry still covers every instance, as it always did). SARIF results carry both: `isitsecure/v1` (legacy) and `isitsecure/v2` (current). SARIF also gives every result a `security-severity` score in its properties, and each rule's default level and score come from its most severe finding rather than the first one seen, so code-scanning buckets alerts by the worst case.

**Stage 1: LLM enrichment** (batched, bounded concurrency)
- The findings are sent inside an untrusted-data fence, and the model's output is validated before it is applied: `duplicate_ids` must be ids of the same batch; a finding the model presents as a duplicate (listed in a surviving finding's `merged_ids`) is removed, at any severity, only into a surviving finding with the same category and place (same endpoint and injected parameter for DAST, same file and line for SAST) and at least its severity, otherwise it is kept and a warning is logged; an unclaimed MEDIUM/LOW false-positive flag still works, but only for a few findings per batch (at most a quarter), and a reply that flags more than that drops nothing; `severity_adjustment` moves a severity by at most one level from the scanner's own value
- Assigns impact category (FINANCIAL, DATA_BREACH, LEGAL, OPERATIONAL, REPUTATIONAL)
- Assigns likelihood level (ACTIVELY_EXPLOITABLE, REQUIRES_AUTH, REQUIRES_ADMIN, THEORETICAL)
- Derives priority (1–4) from impact × likelihood matrix

**Stage 1.5: Calibration** (named `Phase 1.6` in `llm_triage_service.py`)
- Auto-escalates HIGH → CRITICAL if impact is financial/data_breach AND likelihood is actively_exploitable

**Stage 2: Owner summary**
- Generates a plain-language summary for non-technical site owners
- Assigns A–F grade
- Lists top 5 key risks in plain English
- Provides phased remediation plan

### Phase 11: AI Fix Generation (Optional)

Fix generation (`isitsecure/engine/fixes/`) turns findings into applied code
changes. For each critical/high finding with a code location, the full source
file plus finding details are sent to the LLM with a security-aware system
prompt, and the fixed file is parsed back out. There are three delivery modes:

**a) Markdown fix plan** — `scan --output fixes` exports a unified diff +
explanation per finding, designed to paste directly into Cursor or Claude Code
("Apply all the security fixes in this document").

**b) Local apply + verify** (`isitsecure fix --repo <path>`) — git-free:
`fixes/safety_net.py` backs up the files about to change first (a git-stash-create
ref when all are plain tracked files, otherwise a file-copy backup stored
**outside the repo** under `~/.isitsecure/backups/<repo>-<hash>/<stamp>`; skip-worktree,
assume-unchanged, untracked and ignored targets force the copy; no backup means no
write). `fixes/safe_apply.py` then writes the files (strict UTF-8, newline style
and BOM preserved, nothing under `.git/` or outside the repo): atomically
(temp file + `os.replace`, mode kept), refusing any file whose bytes changed since
it was read, and rolling back every file already written if a later write fails.
Then the code is **re-scanned to verify each finding is resolved**, only for
findings whose fix is really on disk and only when no remaining finding matches any
of its v2 or legacy fingerprints; if the re-scan cannot run, or the scanner that
raised a finding did not (missing optional semgrep, timeout, OSV unreachable),
nothing is counted as fixed. `fixes/plain_results.py` classifies the outcome (fixed / needs review /
couldn't fix, counted per finding and clamped so the three never exceed what was
attempted) into a plain-language summary (`--technical` surfaces the backup
mechanics). The CLI exits non-zero when a write failed, a finding could not be
fixed, or the re-check did not run.

**b2) Web "Fix all"** (`server/fix_service.py`, started from `POST /api/fix-all`) —
for a scan of a local git repo with a clean tree: fixes are generated, the clean
tree / HEAD / branch are re-checked under a per-repo lock, and the fixes are
committed on a new `isitsecure/fixes[-N]` branch via `safe_apply`; the user's
branch is then restored with a plain `git checkout` (never `--force`; if it is
refused because files changed, the user stays on the fix branch and is told).
If the tree changed during generation, files are gitignored/untracked/skip-worktree
(never written), or the target is a dirty tree, a non-git folder or a remote/URL
scan, the result is a markdown plan built from the real file contents instead.
Jobs (`app._fix_jobs`) are in memory only: capped (50 finished retained, 3
concurrent), de-duplicated per scan, cancellable (`DELETE /api/fix-all/{id}`;
a job with no SSE watcher for a minute is cancelled), each with an LLM call
budget, and API keys / GitHub tokens are scrubbed from logs, stored errors and git
stderr. If a job is cancelled while its (shielded) apply is running, the apply still finishes and the job keeps its result, so the fix branch is reported rather than stranded. The MCP `fix` tool shares the generator and the strict source reader but
never writes (it returns a diff for the host to apply).

**c) Remote clone → per-category PRs** (`isitsecure fix --repo <github-url>`) —
`fixes/pr_flow.py` clones the repo, groups fixed findings (per-category by
default; also per-file / per-finding / single), and opens one pull request per
group — one commit per finding, onto a feature branch, never the base branch.
`--max-prs` caps the count; excess low-severity categories batch into one PR.
The clone is of the scanned branch (`DeepScanReport.repo_branch`, else the
looked-up default branch; a lookup failure is an error, never a guess). Git runs
through `fixes/git_ops.py` (`GitRunner`): per-command timeout, own process group
killed on timeout/cancel, no prompts, bot commit identity, hooks and gpg signing
off, and the token supplied only via `GIT_CONFIG_*` environment variables as an
`http.<github>.extraheader` (never in a URL, argv or `.git/config`); the clone
sits in a `0700` directory removed in `finally`. Per-file/per-finding branch names carry a stable content hash so groups
cannot collide; `git ls-remote` runs before any LLM call, a name with an open PR
is skipped, and a name that exists without one (merged, or orphaned by a failed
PR) is never reused or overwritten: the next free `-2`...`-9` name is used, so a
re-run is never blocked. There is never a force-push, and a pushed branch whose
PR could not be opened is returned in `orphaned_branches`. Every git child
ignores the operator's global/system git config (`GIT_CONFIG_GLOBAL`/
`GIT_CONFIG_NOSYSTEM`), and timeouts kill the whole process tree (process group
on POSIX, `taskkill /T` on Windows). Untrusted finding text is
flattened, redacted and markdown-escaped by `fixes/pr_text.py`. Grouping relies on findings carrying their true `FindingCategory`, which for
LLM-review findings is assigned by `code_analysis/category_classifier.py`.

### Language-Specific Route Mapping

The repo ingestion phase uses framework-specific route mappers:

| Mapper | Framework | What It Parses |
|---|---|---|
| `NextJSRouteMapper` | Next.js App Router | `app/api/**/route.ts` |
| `ExpressRouteMapper` | Express.js | `app.get('/path', handler)` |
| `TRPCRouteMapper` | tRPC | `router.query/mutation` |
| `GraphQLRouteMapper` | GraphQL | Schema types |
| `DjangoRouteMapper` | Django/DRF | `urls.py`, `path()`, `router.register()` |
| `FastAPIRouteMapper` | FastAPI/Flask | `@app.get()`, `@app.route()` |
| `SpringRouteMapper` | Spring Boot | `@GetMapping`, `@RequestMapping` |

All mappers implement `RouteMapperProtocol` and are registered in `factory.py`. Adding a new language requires implementing one mapper — no changes to existing code.

`ExpressRouteMapper` searches the whole repository rather than a list of
directory names, because Express projects put routes wherever they like — a
list of `src`, `routes`, `api` mapped **zero** routes for a project keeping
them in `app/routes`, and downstream nothing can tell "no routes" apart from
"did not look". Vendored and generated directories (`node_modules`, `dist`,
`.git`, …) are pruned, and the walk is capped at
`ExpressRouteMapperConfig.MAX_FILES_SCANNED`.

Searching everywhere then raises a second question, since a repo also holds
route-shaped code that never runs — Juice Shop ships 135 route definitions
under `data/static/codefixes` as fixtures for its own coding challenges. A
candidate is kept only if it is **reachable**: imported by another file
(per `ImportGraphBuilder`), or an entry point nothing imports because it *is*
the start (a top-level script, or `server`/`app`/`index`/`main`). Route files
are often loaded by globbing a directory, which leaves no import to find, so
one reachable route file keeps every route file beside it; and if *nothing*
looks reachable the graph is uninformative — the entry point may be a `.jsx`
or a compiled artefact — so the filter stands down rather than dropping the
whole project.

### Endpoint Discovery

For a single-page app, the served HTML is a shell: the routes and the API
calls both live in the JavaScript bundle, which `EndpointDiscoveryScanner`
parses alongside the HTML.

Two kinds of path appear there, and only one is attack surface — the routes
the app's own router renders are not endpoints, while the paths it calls are.
They are told apart by **how each is written**, a request-making token
(`fetch`, `axios`, `url:`, `hostServer`, …) just before the path:

```js
uploader = new Es({url: Z.hostServer + "/file-upload", ...})   // an endpoint
{path: "/about", component: AboutComponent}                    // a route
```

This replaced a list of interesting-looking directory names (`/dashboard`,
`/api`, `/apps`, `/admin`, `/account`). On Juice Shop that list kept 11 of 55
paths and discarded `/file-upload`, `/dataerasure`, `/profile` and
`/data-export` — and a scanner cannot test an endpoint nothing told it about,
so the four file-upload vulnerabilities behind `/file-upload` were unreachable
no matter how good the file-upload scanner was.

### Coverage limits

Scanners used to stop after a fixed number of endpoints — 20 for XSS, 30 for
injection, 5 for CORS. Against an app with 77 endpoints those caps decided
which quarter got examined, in ranked order, and nothing said so.

They are gone. Probing costs HTTP requests rather than tokens: measured over
nine scans, a DAST run costs $0.12–$0.18 whether it covers 59 endpoints or
154, while a SAST run is a flat ~$1.28 because its cost is the LLM reading
files. The endpoint was never the scarce thing.

What bounds a scan now is **time**, per scanner, via `TimeBudget` — raised
accordingly, since timing out should mean something is wrong rather than that
the app was large. A scan that takes half an hour and finishes beats one that
takes ten minutes having skipped two thirds of the surface, provided it says
what it is doing: every scanner that walks endpoints emits per-endpoint
progress, so a long run is legible rather than silent.

Two caps remain because they bound something genuinely scarce:
`MAX_ENDPOINTS_IN_PROMPT` (LLM tokens) and `MAX_OOB_POST_ENDPOINTS`
(registrations against an external callback service).

### When a scanner runs out of time

`run_scanner_safe` cancels a scanner at its hard timeout, and a cancelled
coroutine cannot hand anything back — so every finding it had accumulated is
discarded. Measured: `http_probe_scanner` ran 901s against a 900s timeout
holding four real findings, an exposed `/.env` among them, and reported none
of them.

Scanners therefore stop *themselves*. The runner publishes its deadline; a
`TimeBudget()` with no argument inherits it, so a scanner opts in with two
lines and never needs to know its own timeout — which is how the inner and
outer values drift apart. The hard cancel remains as a backstop for something
genuinely hung, and logs loudly when it fires, because reaching it now means
a scanner failed to yield rather than merely ran long.

Granularity matters more than it looks. Checking between phases is not
enough when one phase walks the whole inventory: it enters before the
deadline, runs 800s, and is cancelled with everything in it. The check
belongs in the per-endpoint loop.

Order matters too. `http_probe` runs its fixed-cost checks — the ones probing
a handful of known paths — before the ones that scale with the inventory, so
a large app cannot spend its whole budget on method tampering and never reach
the check that finds an exposed `.env`.

### Testing the mutation surface

`--probe-writes` derives state-changing endpoints from REST shape — POST to a
collection, PUT to an item — because a path in a JS bundle carries no method,
so everything is otherwise discovered as a GET and scanners filtering on
POST/PUT find nothing to do. Stored XSS, mass assignment and CSRF all live
behind that filter.

It is off by default: it makes a scan write to whatever it is pointed at.
DELETE is derived and deliberately never emitted — a scanner that destroys a
record to prove it could is not worth the finding.

Measured on Juice Shop, url-only: **22/45 → 28/45**, gaining CSRF, mass
assignment, three XSS challenges (1/7 to 4/7) and one IDOR, losing nothing. The scan takes
about 72 minutes against 27, since the inventory doubles.

That number was not always what it looked like. The first measurement read
neutral — six gained, six lost — and the six "lost" were `exposed_data` and
`info_disclosure`, both of which score off `http_probe_scanner`. It was
running one second past its timeout and having every finding discarded by the
hard cancel; the doubled inventory pushed it over. One bug wearing the
costume of a trade-off, and worth remembering when a measurement shows a
suspiciously tidy wash.

### Remediation scope

Findings arrive one per affected location, which is right for detection and
wrong for reporting. `RemediationScope` says how many places a category has
to be fixed in, and deduplication follows it:

| scope | means | reported | categories |
|---|---|---|---|
| `SERVER` | one config change covers everything | once, listing affected endpoints as evidence | missing headers, CORS, mixed content, source maps, SRI |
| `INSTANCE` | each occurrence is its own fix | every one, never collapsed across locations | IDOR, injection, auth, privilege escalation, business logic, open redirect |
| `SHARED_ROOT` | one cause, many call sites | grouped under the cause, sites listed | exposed secrets, dependencies, RLS, client exposure |

The two failure modes point opposite ways, which is why one rule cannot serve
both. "Missing Content-Security-Policy" restated on 76 endpoints buries a
report; four IDORs collapsed into one hides three vulnerabilities behind
something that looks handled. Deduplicating on the title alone — the only
signal available before this existed — does the first correctly and the
second silently.

Every pass consults it, the fuzzy title pass included: that one is the
loosest, so a wrong merge there is both most likely and least visible.

Deduplication needs no LLM, and no longer waits for one. It used to sit
behind the triage phase, so `--llm none` shipped the raw list — 296 findings
on Juice Shop, of which 272 were five issues restated per endpoint.

## Design Principles

### Protocol-Based (Dependency Inversion)

Every component depends on protocols (interfaces), not concrete implementations:

```python
class DASTScannerProtocol(Protocol):
    @property
    def scanner_name(self) -> str: ...

    async def scan(self, endpoints, snapshot) -> list[DeepFinding]: ...
```

This means:
- New scanners are added by implementing the protocol and appending to the list in `factory.py`
- No existing code changes when adding new scanners (Open/Closed Principle)
- Every scanner is independently testable with mocked dependencies

### Graceful Degradation

The scanner works at any completeness level:

| Missing | What Happens |
|---|---|
| No LLM API key | Rule-based scanners only. No business logic review, no semantic verification, no triage enrichment |
| No Playwright | URL ingestion falls back to httpx. No authenticated crawl, no DOM XSS |
| No language server for the project's language | LSP validation skipped. Auth flow tracing unavailable, more false positives. The server is chosen from the code (see [lsp-setup.md](lsp-setup.md)), so an installed server for a *different* language is never substituted |
| No TypeScript 5.x runtime | Same — `typescript-language-server` won't start without a `tsserver.js`. `isitsecure setup --lsp` provisions one; see [lsp-setup.md](lsp-setup.md) |
| No repo URL | SAST skipped entirely. DAST-only scan |
| Repo fails to clone | Code-only: the scan stops and exits 1 (no report). Full: DAST findings are kept, the reason is recorded in `ingestion_errors`, and the CLI exits 1 — a zero-finding report must never read as "your code is fine" |
| No target URL | SAST-only scan against code |
| Scanner times out or crashes | The rest continue; recorded in `scanner_errors`; verdict "scan incomplete", grade provisional; exit code unchanged |
| No credentials | Authenticated scanners skipped. No IDOR cross-user, no privilege escalation |

### Timeout Isolation

Every scanner runs inside `run_scanner_safe()`:

```python
async def run_scanner_safe(scanner_name, scan_coro, timeout_seconds):
    try:
        # Publishes the deadline so the scanner can stop itself and RETURN
        # what it found — a cancel here discards everything.
        with scanner_deadline(timeout_seconds):
            return await asyncio.wait_for(scan_coro, timeout=timeout_seconds)
    except asyncio.TimeoutError:
        logger.warning(f"{scanner_name} timed out — findings discarded")
        return []
    except Exception as e:
        logger.error(f"{scanner_name} failed: {e}")
        return []
```

A single scanner failure never kills the scan. Timeouts are per-scanner-type
and generous, because the endpoint caps are gone and time is the only bound
left: the default is 600s, injection gets 5400s, XSS 3600s.

Reaching the `asyncio.TimeoutError` branch is now a **failure signal**, not
the ordinary way a scanner ends — it means the scanner did not stop on the
cooperative deadline, so it blocked between `budget.expired()` checks (or is
one of the passive, no-loop scanners that do no per-endpoint network work and
so carry no budget). Every DAST scanner that loops over endpoints, pages, or
requests checks the budget at the top of that loop.

### Event-Driven Progress

The scan generator yields `DeepScanEvent` objects for real-time progress:

```python
async for event in agent.scan(target_url=url, repo_url=repo):
    print(f"[{event.progress}%] {event.phase}: {event.message}")
```

This powers both the CLI progress bar and the web UI's real-time dashboard.

## Package Structure

```
isitsecure/
├── engine/                     # The scanner engine
│   ├── agent.py                # 18-phase scan orchestrator (+ report)
│   ├── factory.py              # Dependency injection + wiring
│   ├── models.py               # DeepFinding, DeepScanReport, etc.
│   ├── enums.py                # All enumerations
│   ├── constants.py            # All configuration constants
│   ├── identity.py             # Stable cross-scan finding fingerprint (#38 trust)
│   ├── suppression.py          # .isitsecureignore parsing + filter (#51)
│   ├── baseline.py             # Baseline accept/diff — show only new findings (#52)
│   ├── reverify.py             # Per-finding re-verification (SAST + DAST) (#53)
│   ├── cross_referencer.py     # DAST ↔ SAST finding matcher
│   ├── scan_config.py          # User-configurable scan settings
│   ├── scanners/               # 16 DAST scanners (quick) + special scanners
│   ├── code_analysis/          # 18 SAST scanners + route mappers + LSP + semgrep_rules/
│   │   └── category_classifier.py  # Maps LLM-review findings to their FindingCategory
│   ├── fixes/                  # AI fix gen: safety_net, safe_apply, verifier, plain_results, pr_flow, git_ops, pr_text
│   ├── guided_dast/            # SAST → DAST test generation (6 strategies)
│   ├── auth/                   # Auth providers (Supabase, Firebase, Browser, Token)
│   ├── shared/                 # Rate limiter, OOB callbacks, JWT utils, target_health (stop-sending rule), request_contract (learns 400/422/415 contracts, repairs probes, reports "contract-blocked"), js_bundle_miner (cross-origin backend hosts and SPA routes from JS bundles), redaction + evidence_pair (shape-preserving masking of evidence at export; redacted baseline-vs-proof pair), verdict (proven / not-proven / inconclusive oracle results: a transport failure or rejected request is never "safe" or "vulnerable")
│   ├── triage/                 # LLM triage + priority calculator
│   ├── reporting/              # Report gen (JSON, HTML) + plain_english remediation layer
│   ├── ingestion/              # URL snapshot capture
│   ├── verification/           # Ownership verification
│   ├── projects/               # Project + certification management
│   └── integrations/           # CI/CD + notification services
├── llm/                        # LLM client adapters
│   ├── protocol.py             # LLMClientProtocol (DIP)
│   └── adapters.py             # Anthropic + Google implementations
├── server/                     # FastAPI server for web UI
│   ├── app.py                  # API routes + SSE streaming
│   └── static/                 # Pre-built Next.js UI (bundled)
├── mcp_server.py               # Local stdio MCP server (`scan` tool for AI coding tools)
└── cli.py                      # Typer CLI (scan, fix, badge, launch, mcp, setup)
```

## Data Flow

```
                    ┌─────────────────────┐
                    │   User Input        │
                    │   URL / Repo / Creds│
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │   URL Ingestion     │
                    │   (Playwright)      │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │ Endpoint Discovery  │──── DiscoveredEndpoint[]
                    │ (JS bundle parsing) │
                    └──────────┬──────────┘
                               │
              ┌────────────────┼────────────────┐
              │                │                │
    ┌─────────▼────────┐ ┌────▼────────┐ ┌─────▼──────────┐
    │  DAST Scanners   │ │ Auth DAST   │ │ Repo Ingestion │
    │  (16 parallel)   │ │ (JWT, IDOR  │ │ (git clone +   │
    │                  │ │  RLS, PrivE) │ │  index)        │
    └─────────┬────────┘ └────┬────────┘ └─────┬──────────┘
              │               │                 │
              │               │         ┌───────▼──────────┐
              │               │         │  SAST Scanners   │
              │               │         │  (18 parallel)   │
              │               │         └───────┬──────────┘
              │               │                 │
              └───────────────┼─────────────────┘
                              │
                   ┌──────────▼──────────┐
                   │  Cross-Reference    │
                   │  DAST ↔ SAST match  │
                   └──────────┬──────────┘
                              │
                   ┌──────────▼──────────┐
                   │  SAST-Guided DAST   │
                   │  (6 strategies)     │
                   └──────────┬──────────┘
                              │
                   ┌──────────▼──────────┐
                   │  LLM Triage         │
                   │  Dedup + Enrich     │
                   └──────────┬──────────┘
                              │
                   ┌──────────▼──────────┐
                   │  DeepScanReport     │
                   │  (JSON/HTML/SARIF)  │
                   └─────────────────────┘
```
