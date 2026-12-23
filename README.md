# Keydra

Find what your vibe-coded app is leaking — before someone else does.

AI app builders (Lovable, Bolt, Cursor, v0, …) ship fast, and often ship with a
database wide open or a secret key inside the JavaScript bundle. `keydra`
looks at your **deployed** app the same way an outsider would, or at your
**source tree** before you deploy, and tells you what is exposed, with a
copy-paste fix.

> [!IMPORTANT]
> **keydra is primarily designed to run as a standalone CLI tool. Running keydra as a publicly accessible service may expose sensitive data and introduce security risks. Use it with caution and implement appropriate security controls.**

```
$ keydra scan https://my-app.example.com
                         █▄
   ▄▄                    ██ ▄
   ██ ▄█▀ ▄█▀█▄ ██ ██ ▄████ ████▄▄▀▀█▄
   ████   ██▄█▀ ██▄██ ██ ██ ██   ▄█▀██
  ▄██ ▀█▄▄▀█▄▄▄▄▄▀██▀▄█▀███▄█▀  ▄▀█▄██
                  ██                    v1.2.0
                ▀▀▀

keydra — find what your vibe-coded app is leaking.

  url   https://my-app.example.com
  2 pages · 14 files scanned · 2.1s

  1  [Supabase] Supabase table "profiles" is publicly readable
     │ The table can be read with the public anon key. ...
     │ evidence  GET /rest/v1/profiles → 206, rows visible to anonymous role: 1204
     │ fix       alter table public.profiles enable row level security; …
```

## Quick start

**1. Install Go.** You need Go 1.27 or newer (`go version` to check; download from
https://go.dev/dl). With Go 1.21+ the right toolchain is fetched automatically
based on `go.mod`.

**2. Get the code and build it.**

```bash
git clone https://github.com/noerarief23/keydra && cd keydra
go build -o bin/keydra ./cmd/keydra   # or: make build
```

Windows (PowerShell): `go build -o bin\keydra.exe ./cmd/keydra`

**3. Run your first scan.**

```bash
# source code, before you deploy: safe, no network
./bin/keydra scan --repo .

# a deployed app you own (or have written permission to test)
./bin/keydra scan https://my-app.example.com

# also follow internal links, because secrets often hide on /admin or /dashboard
./bin/keydra scan https://my-app.example.com --depth 2

# see every check Keydra performs
./bin/keydra rules
```

**4. Optional: install it on your PATH.**

```bash
go install ./cmd/keydra      # installs to $(go env GOPATH)/bin
keydra version
```

**5. Optional: run the tests.** `go test ./...` (or `make test`).

Notes: colors turn on automatically in a terminal. On legacy Windows `cmd.exe`
you may see raw escape codes; use Windows Terminal/PowerShell or `--no-color`.
The large banner is skipped when output is piped, when the terminal is narrower
than the banner (`COLUMNS`), or with `--no-banner`.

## Install

```
go install github.com/noerarief23/keydra/cmd/keydra@latest
```

or `make build` and use `bin/keydra`.

## Usage

```
keydra scan <url> [flags]          # scan a deployed app
keydra scan --repo <dir> [flags]   # scan source before you deploy
keydra scan --list <file> [flags]  # scan every URL in the file, one per line (max 50)
keydra rules                       # list every check
keydra <url>                       # shortcut for scan

  --repo <dir>      scan a local source tree instead of a URL (no network)
  --list <file>     scan a list of URLs, one per line (# comments and blank lines ignored, max 50)
  --format <fmt>    text | json | sarif (default text); --json is a shortcut
  --no-banner       one-line title instead of the ASCII-art banner
  --color <mode>    auto|always|never (honors NO_COLOR and FORCE_COLOR; --no-color also works)
  --no-probe        static analysis only, never contact discovered backends
  --validate        opt-in: ask each provider (one read-only request) whether a detected secret is still active
  --redact          mask detected credential values in text/json output (SARIF always masks them)
  --allow-private   allow discovered backends on local/private addresses (local development)
  --fail-on <sev>   exit 1 at/above severity: info|low|medium|high|critical|never (default high)
  --depth N         page levels to crawl in URL mode: 1 = only the given page (default),
                    2 = also its internal links, up to 5
  --max-pages N     maximum HTML pages to fetch in URL mode (default 20, max 200)
  --sitemap         also scan pages listed in /sitemap.xml (sitemap indexes included)
  --cookie <c>      Cookie header for pages behind a login, e.g. "session=abc"
  --header <h>      extra "Name: value" request header, repeatable
  --header-file <f> read such headers from a file, one per line
  --baseline <f>    repo mode: hide findings recorded in this file
  --write-baseline <f>  repo mode: record all current findings in this file, exit 0
  --max-files N     max files to read: JS downloads in URL mode, source files in
                    repo mode (default 40 in URL mode; repo 5000 unless set)
  --third-party     also scan scripts hosted on other origins
  --timeout 15s     per-request timeout
  -v                show full fix snippets
```

Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` error. With
`--list`, `2` also means "at least one target failed to scan" (unless findings
already forced exit 1).

### What the output looks like

A repo scan of a small vibe-coded app (`--no-color --no-banner`; on an
interactive terminal the banner is ASCII art and the `│` gutter is colored by
severity — red critical, orange high, blue low):

```
  KEYDRA  v1.2.0

  repo  my-app
  3 files scanned · 1ms

  1  [Supabase] Supabase service/secret key found in source code
     │ This key bypasses Row Level Security. Whoever holds it has full read/write access to the whole database.
     │ evidence eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWowMTIzNDU2Nzg5Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc0OTgxODI0OSwiZXhwIjoyMDY1Mzk0MjQ5fQ.AAAAAAAAbbbbbbbbCCCCCCCCddddddddEEEEEEEE
     │ where    lib/api.js:1
     │ fix      Rotate the key in Supabase → Project Settings → API now, remove it from the frontend and use it only from server-side code.

  2  [Repository] .env is not covered by .gitignore
     │ Environment files normally hold server secrets. If this file is committed, every secret in it is in your git history.
     │ where    .env
     │ fix      Add ".env*" and "!.env.example" to .gitignore. If it was already committed: `git rm --cached .env`, then rotate every key inside and purge history.

  note: Supabase configuration found in source; run `keydra scan <deployed-url>` to test the live backend
```

Every finding shows the matched value in full (evidence), where it was found,
and a copy-paste fix — so a scan report is all you need to start remediation.
Pass `--redact` to mask credential evidence before sharing a text or JSON
report (SARIF output always masks it). Values above are examples, not real keys.

## Crawling more than one page

By default only the page you give is scanned (plus its scripts, lazy chunks and
source maps). Use `--depth` to follow internal links, and `--sitemap` to add the
pages a site lists in `/sitemap.xml`:

```
keydra scan https://my-app.example.com --depth 3 --max-pages 40
keydra scan https://my-app.example.com --sitemap
```

* Crawling stays on the same host, is breadth-first, capped by `--max-pages` and
  paced with a short pause between pages.
* Only `GET` requests are sent. Links that look like actions (`logout`,
  `sign-out`, `delete`, `remove`, `unsubscribe`, `cancel`, …) and static assets
  are never followed.
* `--depth` follows links found in the HTML. Client-rendered apps (a bare
  `<div id="root">`) have almost none; their routes live in the JavaScript
  bundles, which Keydra already reads. If `--depth` finds no links you get a
  note, and `--sitemap` is the next thing to try. Server-rendered sites (Next.js
  SSR, Astro, Rails, PHP) benefit the most.

## Scanning pages behind a login

Log in with your browser, copy the session cookie (or token), and pass it along:

```
keydra scan https://my-app.example.com/dashboard --cookie "session=…"
keydra scan https://my-app.example.com/dashboard --header-file headers.txt
```

```
# headers.txt: keeps the token out of your shell history
Authorization: Bearer …
```

* These headers go only to the exact origin you scan (same scheme, host and
  port). Other hosts, third-party scripts, backend probes, `--validate` and
  redirects to another origin, including `www.`, never receive them.
* Keydra never prints the values. It warns when the site redirects you away,
  which usually means the session has expired.
* Use a test account. Keydra only sends `GET` and skips links that look like
  actions, but with `--depth` it does follow links as that user.
* They need a single URL, so they cannot be combined with `--list`.

## Bulk testing a list of URLs

Put your targets in a plain text file, one URL per line:

```
# staging and production for my-app
https://staging.my-app.example.com
https://www.my-app.example.com
https://admin.my-app.example.com
```

Blank lines and `#` comment lines are ignored. Then scan them all in one go:

```
keydra scan --list urls.txt                       # text report, one section per target
keydra scan --list urls.txt --format json > report.json
keydra scan --list urls.txt --format sarif > report.sarif
keydra scan --list urls.txt --validate            # also live-check the secrets it finds
```

How bulk mode works:

* Targets are scanned **sequentially**, one after another, so a list never
  floods a host or the network. Every `scan` flag (`--depth`, `--sitemap`,
  `--validate`, `--fail-on`, …) applies to each target.
* **Text output** prints one full report per target, separated by a rule line,
  and ends with a one-line tally:
  `2 of 3 targets scanned · 1 clean · 1 with findings · 1 failed (see stderr)`.
* **JSON** is a single array with one element per scanned target; **SARIF** is
  one log with one run per target (GitHub code scanning accepts multi-run
  files).
* A target that fails to scan (DNS failure, refused connection, timeout) is
  reported on `stderr` and the remaining targets continue.
* **Exit codes** work over all targets combined: `1` if any finding meets
  `--fail-on` anywhere, `2` only if *no* target could be scanned — or, when
  some but not all failed, `2` after the findings check. `0` means every
  target was scanned and clean.

The list is capped at 50 URLs per run. This tool is for auditing your own
estate — it is not a mass-scanning utility.

## Repo mode (before you deploy)

```
keydra scan --repo .
```

Static checks on your source tree, no network at all:

* `.env` files not covered by `.gitignore` (ignored `.env` files are skipped, not flagged)
* secrets behind browser-exposed prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`)
* Supabase SQL migrations: tables created without RLS, RLS explicitly disabled, `using (true)` policies open to anon/public
* Supabase `security definer` functions that skip RLS, were never revoked from the public and do not check the caller
* Firebase rules: `if true`, `allow read;` with no condition, `.read/.write: true`, time-limited test-mode rules
* Convex functions that never check the caller's identity (heuristic)
* every secret detector from URL mode, run over all source and build output

Findings point at `file:line`. `.gitignore` files in subfolders count too.

Limits: `.gitignore` files above the scanned folder are not read, SQL is parsed with regexes (ORM-only
schemas such as Prisma/Drizzle are not understood), and the Convex check is a
heuristic. Treat findings as leads to verify.

### Accepting known findings

To introduce Keydra in an existing project, record what is there today and only
fail on what is new:

```
keydra scan --repo . --write-baseline keydra-baseline.json   # commit this file
keydra scan --repo . --baseline keydra-baseline.json         # in CI
```

The file holds hashes, check IDs and paths, not the secrets. Findings stay
hidden when they move within a file, and come back when the file is renamed or
the value changes. The report always says how many were hidden.

For a single line, such as a fake key in a test, add `keydra:ignore` in a comment
on that line. Everything on it is skipped.

## CI and GitHub code scanning

`--format sarif` writes SARIF 2.1.0, which GitHub shows as code-scanning alerts.
The banner and notes are printed with the text report on stdout; `json` and
`sarif` keep stdout machine-readable. SARIF always masks credential evidence
because these logs are commonly uploaded to third-party services:

```yaml
# .github/workflows/keydra.yml  (pin actions to their current major versions)
name: keydra
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: stable }
      - run: go install github.com/noerarief23/keydra/cmd/keydra@latest
      - run: keydra scan --repo . --format sarif --fail-on never > keydra.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: keydra.sarif }
```

SARIF is most useful with `--repo`, where alerts point at the file and line.
Findings from a deployed URL have no line and are anchored to line 1.
To fail a pipeline on a deployed staging app instead:

```
keydra scan https://staging.my-app.com --fail-on high
```

## Detector reference

Generated from the code by `scripts/sync-readme.sh` (`make docs`); a test fails if
this list drifts from the real checks. `keydra rules` prints the same list.

<!-- detectors:start -->

**Secrets · Payments**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `stripe-secret-key` | critical | Stripe live secret key | URL + repo |
| `stripe-restricted-key` | high | Stripe restricted key | URL + repo |
| `midtrans-server-key` | critical | Midtrans server key | URL + repo |
| `xendit-secret-key` | critical | Xendit secret key | URL + repo |
| `square-token` | critical | Square access token | URL + repo |
| `razorpay-key` | critical | Razorpay live key | URL + repo |

**Secrets · AI providers**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `openai-key` | critical | OpenAI API key | URL + repo |
| `anthropic-key` | critical | Anthropic API key | URL + repo |
| `groq-key` | high | Groq API key | URL + repo |
| `perplexity-key` | high | Perplexity API key | URL + repo |
| `openrouter-key` | critical | OpenRouter API key | URL + repo |
| `xai-key` | critical | xAI API key | URL + repo |
| `replicate-token` | high | Replicate API token | URL + repo |
| `huggingface-token` | medium | Hugging Face token | URL + repo |

**Secrets · Cloud & source control**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `github-token` | critical | GitHub token | URL + repo |
| `github-pat` | critical | GitHub fine-grained personal access token | URL + repo |
| `gitlab-token` | high | GitLab personal access token | URL + repo |
| `npm-token` | high | npm access token | URL + repo |
| `digitalocean-token` | high | DigitalOcean API token | URL + repo |
| `aws-access-key` | high | AWS access key ID | URL + repo |
| `aws-secret-access-key` | critical | AWS secret access key | URL + repo |
| `cloudflare-user-token` | critical | Cloudflare user API token | URL + repo |
| `cloudflare-account-credential` | critical | Cloudflare global key, account token or Access secret | URL + repo |
| `vercel-token` | critical | Vercel access token or API key | URL + repo |
| `google-api-key` | low | Google API key | URL + repo |

**Secrets · Messaging & email**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `slack-token` | high | Slack token | URL + repo |
| `sendgrid-key` | high | SendGrid API key | URL + repo |
| `mailgun-key` | high | Mailgun API key | URL + repo |
| `resend-key` | high | Resend API key | URL + repo |
| `telegram-bot-token` | high | Telegram bot token | URL + repo |
| `discord-webhook` | medium | Discord webhook URL | URL + repo |
| `discord-bot-token` | high | Discord bot token | URL + repo |

**Secrets · Databases**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `neon-connection-string` | critical | Neon Postgres connection string | URL + repo |
| `upstash-redis-url` | critical | Upstash Redis connection URL | URL + repo |
| `upstash-rest-token` | high | Upstash REST token | URL + repo |
| `turso-auth-token` | critical | Turso database auth token | URL + repo |
| `planetscale-credential` | critical | PlanetScale password or token | URL + repo |
| `database-url-with-password` | critical | Database connection string with password | URL + repo |

**Secrets · Auth**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `clerk-secret-key-live` | critical | Clerk live secret key | URL + repo |
| `clerk-secret-key-test` | high | Clerk development secret key | URL + repo |
| `auth0-client-secret` | high | Auth0 client secret | URL + repo |

**Secrets · Backend platforms**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `appwrite-api-key` | critical | Appwrite server API key | URL + repo |
| `appwrite-set-key` | high | Appwrite server key hardcoded via setKey() | URL + repo |
| `convex-deploy-key` | critical | Convex deploy key | URL + repo |
| `supabase-access-token` | critical | Supabase account access token | URL + repo |
| `shopify-token` | high | Shopify access token | URL + repo |
| `notion-token` | high | Notion integration token | URL + repo |

**Secrets · Other**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `webhook-signing-secret` | high | Webhook signing secret (Stripe, Svix, …) | URL + repo |
| `private-key` | critical | Private key block | URL + repo |
| `high-entropy-string` | low | Possible unnamed secret (high-entropy string) | URL + repo |

**Supabase**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `supabase-service-key-exposed` | critical | Supabase service_role / secret key shipped to the browser | URL + repo |
| `supabase-table-exposed` | high/critical | Table readable with the public anon key (missing or weak RLS) | URL |
| `supabase-storage-listable` | high | Storage bucket whose files can be listed with the public key | URL |
| `supabase-rls-missing` | high/critical | Table created in SQL migrations without Row Level Security | Repo |
| `supabase-rls-disabled` | high | Row Level Security explicitly disabled | Repo |
| `supabase-policy-open` | medium/high | Policy with using (true) open to anon/public | Repo |
| `supabase-function-exposed` | medium | SECURITY DEFINER function anyone can call through the API | Repo |

**Firebase**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `firebase-rtdb-open` | high/critical | Realtime Database readable without login | URL |
| `firebase-firestore-open` | high/critical | Firestore collection readable without login | URL |
| `firebase-storage-listable` | high | Storage bucket listable without login | URL |
| `firebase-rules-open` | high/critical | Rules with `if true` or .read/.write: true | Repo |
| `firebase-rules-test-mode` | high | Time-limited test-mode rules still in place | Repo |

**Appwrite**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `appwrite-collection-exposed` | high/critical | Collection readable with the "Any" role (Databases API) | URL |
| `appwrite-table-exposed` | high/critical | Table readable with the "Any" role (TablesDB API) | URL |
| `appwrite-bucket-exposed` | high | Storage bucket listable without login | URL |

**PocketBase**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `pocketbase-collection-exposed` | high/critical | Collection with an empty (public) List rule | URL |
| `pocketbase-admin-ui-public` | low | Admin dashboard reachable from the internet | URL |

**Convex**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `convex-public-query-returns-data` | medium | Query returns data to unauthenticated callers | URL |
| `convex-public-functions-no-auth` | medium | Public functions that never check the caller's identity (heuristic) | Repo |

**Repository**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `env-file-not-ignored` | high | .env file not covered by .gitignore | Repo |
| `secret-in-public-env` | high | Secret stored in a NEXT_PUBLIC_ / VITE_ / REACT_APP_ / EXPO_PUBLIC_ variable | Repo |

**Exposure**

| ID | Severity | Detects | Where |
|---|---|---|---|
| `source-map-exposed` | low | Public JavaScript source map | URL |

<!-- detectors:end -->

## Safety and ethics

* **Only scan apps you own or have written permission to test.**
* Checks are passive and read-only: plain `GET` requests, plus `POST` to two
  endpoints that only read (Convex queries and Supabase storage listing),
  throttled and capped per backend. Nothing is written, deleted or modified.
* Database functions (`supabase.rpc(…)`) are never called, because running one
  can change data. Use `--repo` to check their definitions.
* `--validate` is opt-in and off by default. When enabled, each detected secret
  is sent once to its own provider's read-only endpoint (for example
  `api.github.com/user`) to confirm whether the credential is still active,
  rejected or unverifiable. That request goes to the provider, never to the
  target, and only the verdict is shown in the report.
* Response bodies are not stored. Only status codes, row counts and top-level
  key names are used as evidence.
* Redirects stay on the scanned host, and backend endpoints discovered in page
  code are only contacted on public addresses. A local target
  (`localhost`/`127.0.0.1`) is allowed automatically; use `--allow-private`
  when a public target legitimately points at a local development backend.
* Secrets are shown in full in text and JSON reports by default; use `--redact`
  before sharing one. SARIF always masks credential evidence. Treat any scan
  output as sensitive: it can contain live credentials, so don't paste it into
  issues, chats or logs others can read.
* There is no parallel or unbounded mass-scan mode: list scanning (`--list`) is
  sequential and capped at 50 URLs per run.

## Project layout

```
cmd/keydra/        entry point (thin main)
internal/cli/        commands, flags, exit codes
internal/scanner/    orchestrates fetch → extract → detect → probe (URL and repo mode)
internal/fetcher/    downloads page, scripts, lazy chunks, source maps
internal/netutil/    host and private-address checks for redirects and endpoints
internal/extractor/  pulls backend config (Supabase, Firebase, Appwrite, PocketBase, Convex) out of JS
internal/detectors/  secret rules (with validators) and the check catalog
internal/probe/      read-only backend checks
internal/repo/       --repo mode: file walker, .gitignore, source-level checks
internal/baseline/   accepted findings for --baseline
internal/report/     terminal, JSON and SARIF output
internal/model/      shared types
internal/buildinfo/  version injected via ldflags
scripts/             README generator
```

## Adding a detector

1. Append a rule in `internal/detectors/rules.go` (use `.validated(...)` to reject
   placeholders or look-alikes from other services).
2. Add a case to `TestServiceSpecificDetectors` in `rules_test.go`. Build
   secret-shaped test strings at runtime so the repo never trips secret scanners.
3. Run `make docs` to refresh the table above.

Checks that are not regex rules (probes, repo checks) are listed in
`internal/detectors/catalog.go`.

## Known limitations

* Detection depends on config being readable in the JavaScript bundle. Heavily
  obfuscated or server-rendered apps may not expose it.
* `--depth` only discovers pages through HTML `<a href>` links and the sitemap.
  Keydra does not execute JavaScript or log in by itself; pass a session with
  `--cookie` or `--header` to reach pages behind a login.
* Supabase no longer lists tables for the public key, so only tables and buckets
  named in client code are checked. Add others with `--tables`. The storage check
  has been tested against mock servers only.
* Convex function names are often not recoverable from modern bundles
  (`api.module.fn` property chains), so URL mode only probes the string-style
  references it can find. Use `--repo` for Convex projects.
* Appwrite's Databases API (collections) and TablesDB API (tables) are both
  checked; the response shapes follow the public docs and have been tested
  against mock servers only.
* An empty table or one fully hidden by RLS looks identical from outside, so
  those are never reported.
* Database URLs in client code are flagged as Critical unless they look like
  placeholders or local development hosts.

## Roadmap

* `.env` files that are ignored now but already committed
* Supabase views that bypass Row Level Security
* Baselines for URL mode
* Live validation for more providers

## Credits and license

This is an independently developed fork of
[drau6/keydra](https://github.com/drau6/keydra), based on its v1.1.0 release.
Both are licensed under the [Apache License 2.0](LICENSE).
