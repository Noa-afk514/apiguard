<div align="center">

# 🛡️ ApiGuard

**Shift-Left REST API Security Posture, Authorization Policy (BOLA/BFLA) & JWT Auditor**

[![CI](https://github.com/Noa-afk514/apiguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Noa-afk514/apiguard/actions/workflows/ci.yml)
[![Live Demo Audit](https://github.com/Noa-afk514/apiguard/actions/workflows/live-demo-audit.yml/badge.svg)](https://github.com/Noa-afk514/apiguard/actions/workflows/live-demo-audit.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Ruff](https://img.shields.io/badge/Linter-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)](./LICENSE)

*Deterministic API security verification, multi-role RBAC/IDOR policy enforcement, and offline JWT hygiene linting — built to run in sub-second CI/CD quality gates.*

[Quick Start](#quick-start) · [Live Demo](#visual-output-live-audit-on-swagger-petstore-sandbox) · [How It Works](#architecture--5-phase-pipeline) · [Rule Reference](#rule-reference) · [Policy Manifest](#declarative-rbac--bola-policy-manifest) · [CI/CD Gate](#cicd-integration-github-actions)

</div>

---

## Why ApiGuard?

Traditional scanners miss the two things engineering and AppSec teams care about most:

| The Gap | How ApiGuard Solves It |
| :--- | :--- |
| **Blindness to Business-Layer Access Control** | Traditional DAST cannot know whether `anonymous` or `User B` should be blocked from `/rest/basket/1` or `/api/Users`. ApiGuard enforces **declarative YAML authorization assertions** across roles to catch **BOLA/IDOR** and **BFLA** regressions before merge. |
| **Heavy, Slow Security Feedback Loops** | Instead of waiting on slow black-box crawlers, ApiGuard runs deterministic **HTTP header, cookie, CORS, SPA-aware exposure, and offline JWT hygiene** checks in seconds, exiting non-zero on `--fail-on <Severity>` in CI/CD. |

---

## Standards & Coverage

* **OWASP API Security Top 10 (2023)**
  * `API1:2023` Broken Object Level Authorization & `API5:2023` Broken Function Level Authorization (`AUTHZ-*`)
  * `API2:2023` Broken Authentication — offline RFC 7519 JWT header/claim auditing (`JWT-*`)
  * `API8:2023` Security Misconfiguration — CSP/HSTS/clickjacking headers, `Set-Cookie` flags, leaky banners, and CORS origin trust boundaries (`HDR-*`, `COOKIE-01`, `CORS-*`)
  * `API9:2023` Improper Inventory Management — SPA-aware Swagger/OpenAPI, Prometheus `/metrics`, and sensitive directory probes (`EXP-*`)
* **Baseline CVSS-Aligned Severity Mapping & Actionable Remediation** — every finding outputs standardized severity (`Critical` → `Info`), a baseline severity score, raw evidence, and concrete engineering remediation across Rich terminal tables, JSON, and self-contained HTML reports.

---

## Quick Start

> **Requires:** Python `3.11+`

### Zero-Setup Run (`uvx`) or Global CLI Install (`uv` / `pipx`)

Run ApiGuard immediately without cloning or managing virtual environments:

```bash
# Run ephemerally with uvx (no global install)
uvx --from git+https://github.com/Noa-afk514/apiguard.git apiguard --help

# Or install globally as an isolated CLI tool
uv tool install git+https://github.com/Noa-afk514/apiguard.git
# Alternative with pipx:
pipx install git+https://github.com/Noa-afk514/apiguard.git
```

### Verify It Works

```bash
apiguard --version
apiguard inspect-jwt "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
```

<details>
<summary><strong>Developer Setup & Standard <code>pip</code> / <code>venv</code> Installation</strong></summary>

#### With `uv` (recommended for contributors)

```bash
git clone https://github.com/Noa-afk514/apiguard.git
cd apiguard
uv sync --all-extras
uv run apiguard --help
```

#### With standard `python -m venv` + `pip`

```bash
git clone https://github.com/Noa-afk514/apiguard.git
cd apiguard
python -m venv .venv
```

Activate the virtual environment:
* **Linux / macOS:** `source .venv/bin/activate`
* **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`
* **Windows (CMD):** `.venv\Scripts\activate.bat`

Install:
```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"   # use `python -m pip install .` for CLI-only
```

</details>

---

## Usage & CLI Reference

### 1. Audit an API Target

```bash
# Quick HTTPS posture audit (e.g. Swagger Petstore public sandbox)
apiguard audit https://petstore.swagger.io \
  --json-out reports/petstore-audit.json \
  --html-out reports/petstore-audit.html

# Full audit with two-user BOLA policy manifest, JSON/HTML reports, and CI gate
export USER_A_TOKEN="<jwt-for-user-a>"
export USER_B_TOKEN="<jwt-for-user-b>"
export BID_A="<basket-id-a>"
export BID_B="<basket-id-b>"
apiguard audit http://127.0.0.1:3000 \
  --policy examples/juice-shop-policy.yaml \
  --json-out reports/audit.json \
  --html-out reports/audit.html \
  --fail-on High

# Or run the unauthenticated baseline policy (no tokens required)
apiguard audit http://127.0.0.1:3000 --policy examples/anonymous-baseline-policy.yaml
```

*(On Windows PowerShell, replace `\` line continuations with backticks `` ` `` or run on a single line. Both `apiguard` and `python -m apiguard` work identically.)*

### 2. Inspect a JWT Token Offline

Pass `-` to read the token from `stdin` so secrets stay out of shell history:

```bash
printf '%s' "<jwt-token>" | apiguard inspect-jwt - --json-out reports/jwt-audit.json
```

### CLI Options & Exit Codes

| Command / Flag | Description | Default |
| :--- | :--- | :--- |
| `apiguard audit <URL>` | Run posture, CORS, exposure, and optional policy/JWT checks | Required |
| `--policy, -p <PATH>` | YAML authorization policy manifest for role/access checks | `None` |
| `--jwt <TOKEN>` | Optional JWT string to lint offline (pass `-` to read from `stdin`) | `None` |
| `--json-out <PATH>` | Write machine-readable JSON audit report | `None` |
| `--html-out <PATH>` | Write self-contained HTML audit report | `None` |
| `--fail-on <SEVERITY>` | CI gate (`Critical`, `High`, `Medium`, `Low`, `Info`, case-insensitive) | `None` |
| `--safe-methods-only` | Skip mutating policy rules (`POST`, `PUT`, `PATCH`, `DELETE`) | `False` |
| `--timeout <SECONDS>` | HTTP request timeout | `10.0` |
| `apiguard inspect-jwt <TOKEN>` | Standalone offline JWT linter (pass `-` to read from `stdin`) | Required |
| `apiguard --version, -V` | Print installed version and exit | — |

**Exit Codes:** `0` = audit completed (below `--fail-on` threshold) · `1` = finding met/exceeded `--fail-on` gate · `2` = audit failed or incomplete (target unreachable, invalid policy schema, failed `positive_control`, unexpected `3xx` on a rule, or HTTP `429`/`5xx`/connectivity error on root, CORS, exposure, or rule requests — including servers returning `500` on unknown paths even without a policy; `404` on an exposure probe does not mark the audit incomplete).

---

## Visual Output (Live Audit on Swagger Petstore Sandbox)

### Live HTTPS CLI Security Posture Audit (`https://petstore.swagger.io`)

![ApiGuard Live CLI Audit](./docs/screenshots/cli-output.png)

### Offline JWT Hygiene Linter

![ApiGuard Offline JWT Linter](./docs/screenshots/jwt-output.png)

### Self-Contained HTML Audit Report

![ApiGuard HTML Audit Report](./docs/screenshots/html-report.png)

---

## Architecture & 5-Phase Pipeline

```mermaid
flowchart LR
    A["Target URL + Policy YAML"] --> B["Phase 1: Headers & Cookies"]
    B --> C["Phase 2: CORS Origin Probe"]
    C --> D["Phase 3: SPA-Aware Exposure"]
    D --> E["Phase 4: RBAC / BOLA Matrix"]
    E --> F["Phase 5: Offline JWT Linter"]
    F --> G["Rich CLI + JSON + HTML + CI Gate"]
```

1. **Headers, Banners & Cookies ([`headers.py`](src/apiguard/checks/headers.py)):** Validates `Content-Security-Policy` (flagging `*`, `'unsafe-inline'`, `'unsafe-eval'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options` (`DENY`/`SAMEORIGIN` with non-wildcard `CSP frame-ancestors` awareness), `Referrer-Policy`, `Strict-Transport-Security` (`max-age >= 15768000`), leaky disclosure headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Recruiting`), and parsed `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`). HTTP `429`/`5xx` on the root request records `ROOT-ERR` and marks the audit incomplete (`exit 2`).
2. **CORS Trust Boundary ([`cors.py`](src/apiguard/checks/cors.py)):** Probes with `Origin: https://untrusted.example` and `Origin: null` to detect arbitrary/`null` origin reflection and wildcard `*` policies. HTTP `429`/`5xx` or connectivity errors record `CORS-ERR` and mark the audit incomplete (`exit 2`).
3. **SPA-Aware Operational Exposure ([`exposure.py`](src/apiguard/checks/exposure.py)):** Probes `/api-docs/`, `/docs`, `/swagger.json`, `/v2/swagger.json`, `/openapi.json`, `/v3/api-docs`, `/metrics`, `/ftp`, `/encryptionkeys`, `/support/logs`, `/.env`, and `/actuator/health` while filtering out Single Page App HTML catch-all responses. HTTP `429`/`5xx` or connectivity errors record `EXP-ERR` and mark the audit incomplete (`exit 2`) — including servers returning `500` for unknown paths even without a policy — whereas `404` does not.
4. **Declarative RBAC / BOLA Matrix ([`auth_matrix.py`](src/apiguard/checks/auth_matrix.py)):** Validates policy schema strictly (requiring relative `path` values without scheme/host, supporting `type: bola | bfla | auth` defaulting to `auth`, and defaulting `positive_control` rules to `[200]` while rejecting non-`2xx` expected statuses), interpolates `${ENV_VAR}` secrets, executes requests with `follow_redirects=False` by default and blocks any cross-origin redirect to protect role credentials, treats unexpected `3xx` as `RedirectWarning` (incomplete, `exit 2`) while passing listed `3xx` statuses, treats `429`/`5xx` as `ExecutionError` (incomplete, `exit 2`), and emits an `Info` warning on unexpected `404` (while failing `positive_control` rules as `ControlFailure`, `exit 2`).
5. **Offline JWT Hygiene & Reporting ([`jwt_audit.py`](src/apiguard/checks/jwt_audit.py), [`reporter.py`](src/apiguard/reporter.py)):** Decodes compact JWS segments offline to flag `alg=none`, HMAC usage notes, missing/invalid/expired `exp`, excessive TTLs (`> 24h` with or without `iat`), and sensitive claims (`password`, `secret`, `ssn`, `credit_card`, `private_key`, etc.).

---

## Declarative RBAC / BOLA Policy Manifest

Define expected access boundaries per role in YAML using `${ENV_VAR}` placeholders so secrets are never committed (see [`examples/juice-shop-policy.yaml`](examples/juice-shop-policy.yaml)).

* **Rule `path`:** Must be a relative path (schemes, hosts, `//` prefixes, and backslashes are rejected; role credentials are never sent off-origin).
* **Rule `type`:** `bola` (`API1:2023`), `bfla` (`API5:2023`), or `auth` (`API2:2023`, default).
* **`positive_control: true`:** Defaults `expected_statuses` to `[200]` and rejects non-`2xx` values; a failed positive control exits `2` (`ControlFailure`) rather than reporting a BOLA finding.

```yaml
roles:
  anonymous: {}
  user_a:
    bearer_token: "${USER_A_TOKEN}"
  user_b:
    bearer_token: "${USER_B_TOKEN}"
  service_client:
    headers:
      X-API-Key: "${SERVICE_API_KEY}"

rules:
  - method: GET
    path: /rest/basket/${BID_A}
    role: user_a
    type: bola
    positive_control: true
    description: "Positive control: User A can read own basket"

  - method: GET
    path: /rest/basket/${BID_B}
    role: user_a
    type: bola
    expected_statuses: [401, 403]
    severity: High
    cvss_score: 8.1
    description: "Cross-user BOLA: User A must not read User B's basket"

  - method: DELETE
    path: /api/admin/users/42
    role: user_a
    type: bfla
    expected_statuses: [403]
    severity: Critical
    cvss_score: 9.1
    description: Standard user must not delete admin-managed accounts
```

---

## Rule Reference

<details>
<summary><strong>View All Built-In Detection Rules (20+ Deterministic Checks)</strong></summary>

| Rule ID | Check | Default Severity | CVSS |
| :--- | :--- | :--- | :--- |
| `HDR-01` | Missing or weak `Content-Security-Policy` header (`*`, `'unsafe-inline'`, `'unsafe-eval'`) | Medium | 5.4 |
| `HDR-02` | Missing or invalid `X-Content-Type-Options` header (must be `nosniff`) | Low | 3.7 |
| `HDR-03` | Missing or weak clickjacking protection (`X-Frame-Options` / `CSP frame-ancestors`) | Low | 3.7 |
| `HDR-04` | Missing `Referrer-Policy` header | Info | 0.0 |
| `HDR-05` | Missing or weak `Strict-Transport-Security` (HSTS `max-age < 15768000`) | Medium (HTTPS) / Low (HTTP) | 5.3 / 3.1 |
| `HDR-06` | Information disclosure via `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Recruiting` | Info | 0.0 |
| `COOKIE-01` | `Set-Cookie` attribute missing `HttpOnly`, `Secure` (HTTPS / `SameSite=None`), or `SameSite` | Medium | 5.3 |
| `CORS-01` | Arbitrary `Origin` reflected in `Access-Control-Allow-Origin` | High (with credentials) / Medium | 8.1 / 5.4 |
| `CORS-02` | Permissive wildcard `Access-Control-Allow-Origin: *` | Low | 3.7 |
| `CORS-03` | Permissive `Origin: null` reflected in `Access-Control-Allow-Origin` | High (with credentials) / Medium | 8.1 / 5.4 |
| `EXP-01` | Publicly accessible interactive API docs (`/api-docs/`, `/docs`) | Low | 3.7 |
| `EXP-02` | Publicly accessible OpenAPI/Swagger JSON (`/swagger.json`, `/v2/swagger.json`, `/openapi.json`, `/v3/api-docs`) | Low | 3.7 |
| `EXP-03` | Unauthenticated Prometheus metrics (`/metrics`) | Medium | 5.3 |
| `EXP-04` | Unauthenticated sensitive file directory (`/ftp`) | High | 7.5 |
| `EXP-05` | Unauthenticated encryption keys directory (`/encryptionkeys`) | High | 7.5 |
| `EXP-06` | Unauthenticated application logs directory (`/support/logs`) | High | 7.5 |
| `EXP-07` | Unauthenticated environment file exposed (`/.env`) | Critical | 9.1 |
| `EXP-08` | Unauthenticated Spring Boot Actuator endpoint (`/actuator/health`) | Low | 3.7 |
| `ROOT-ERR` | Root request failed or returned `429`/`5xx` (marks audit incomplete, exits `2`) | Info | 0.0 |
| `CORS-ERR` | CORS probe failed or returned `429`/`5xx` (marks audit incomplete, exits `2`) | Info | 0.0 |
| `EXP-ERR` | Exposure probe failed or returned `429`/`5xx` (marks audit incomplete, exits `2`) | Info | 0.0 |
| `AUTHZ-xx` | Declarative role/endpoint authorization policy violation (`type`: `bola`, `bfla`, or `auth`) | Configurable (default `High`) | 7.5 |
| `AUTHZ-WARN-xx` | Unexpected `404 Not Found` (warning) or unexpected `3xx` redirect (`RedirectWarning`, exits `2`) | Info | 0.0 |
| `AUTHZ-ERR-xx` | Unexpected `429`/`5xx`, blocked cross-origin redirect, or connectivity error (exits `2`) | Info | 0.0 |
| `CTRL-xx` | Failed positive control check (`positive_control: true`, marks audit incomplete, exits `2`) | Info | 0.0 |
| `JWT-00` | Malformed or unparseable JWT structure | Low | 3.1 |
| `JWT-01` | Insecure JWT algorithm (`alg=none` or missing) | Critical | 9.1 |
| `JWT-02` | Symmetric HMAC JWT signing note (`HS*`) | Info | 0.0 |
| `JWT-03` | Missing or non-numeric `exp` expiration claim | Medium | 5.3 |
| `JWT-04` | Excessive token TTL (`> 24h`, with or without `iat`) | Low | 3.7 |
| `JWT-05` | Sensitive claim embedded in JWT payload (`password`, `secret`, `ssn`, etc.) | Medium | 5.3 |
| `JWT-06` | Expired JWT access token (`exp` in the past) | Low | 3.1 |

</details>

---

## CI/CD Integration (GitHub Actions)

You can try ApiGuard directly in GitHub Actions using the included [`live-demo-audit.yml`](.github/workflows/live-demo-audit.yml) workflow (**Actions → Live Demo Audit → Run workflow** with an optional `target_url` or an ephemeral OWASP Juice Shop container, publishing a Job Summary table and downloadable HTML/JSON artifacts).

To add ApiGuard as a pull-request quality gate in your own repository (add `--policy ./your-policy.yaml` if you maintain an authorization manifest in your repo):

```yaml
name: API Security Gate

on: [pull_request]

jobs:
  apiguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - name: Run ApiGuard Security Audit
        run: |
          uvx --from git+https://github.com/Noa-afk514/apiguard.git apiguard audit \
            "${{ vars.STAGING_API_URL }}" \
            --json-out reports/audit.json \
            --html-out reports/audit.html \
            --fail-on High
            # Add `--policy ./policy.yaml` once you create an RBAC/BOLA manifest
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: apiguard-report
          path: reports/
```

---

## Repository Layout

```text
apiguard/
├── .github/workflows/
│   ├── ci.yml                      # Automated Ruff lint + pytest CI pipeline
│   └── live-demo-audit.yml         # Manual CI demo (OWASP Juice Shop container or custom URL)
├── docs/screenshots/               # Live CLI, JWT linter & HTML report screenshots
├── examples/
│   ├── juice-shop-policy.yaml          # Two-user RBAC & BOLA manifest (${USER_A_TOKEN}/${USER_B_TOKEN})
│   └── anonymous-baseline-policy.yaml  # Unauthenticated baseline policy manifest
├── samples/                        # Verified JSON & HTML sample outputs
├── src/apiguard/
│   ├── cli.py                      # Typer CLI (`audit`, `inspect-jwt`, `--version`)
│   ├── models.py                   # Finding, Severity & AuditReport models
│   ├── reporter.py                 # Rich console table, JSON & Jinja2 HTML reports
│   └── checks/
│       ├── headers.py              # Security headers, banners & Set-Cookie flags
│       ├── cors.py                 # CORS trust-boundary checker
│       ├── exposure.py             # SPA-aware Swagger, metrics & directory probes
│       ├── auth_matrix.py          # Declarative RBAC/BOLA policy verifier
│       └── jwt_audit.py            # Offline JWT structure & claim linter
├── tests/test_checks.py            # Automated unit test suite (httpx.MockTransport)
├── LICENSE                         # MIT License
└── pyproject.toml                  # PEP 621 package metadata & tooling config
```

### Development Checks

```bash
ruff check src tests
pytest -v
```

---

## Limitations

ApiGuard is intentionally scoped as a lightweight `v0.1` shift-left CLI and currently has the following known boundaries:

1. **Status-code assertions only (no response-body checks):** Policy rules and positive controls (`positive_control: true`, defaulting to `[200]` and requiring `2xx` expected statuses) validate HTTP status codes without inspecting response bodies. An endpoint returning `200 OK` with `{"data": null}` for a nonexistent object is flagged as an authorization violation, and a positive control returning an HTML `200` login page passes the status check.
2. **Basic CSP directive inspection:** `HDR-01` checks only `default-src` and `script-src` for `*`, `'unsafe-inline'`, and `'unsafe-eval'`. It does not audit permissive schemes in other directives (such as `default-src https: data:` or `img-src`), and flags `'unsafe-inline'` even when paired with a CSP `'nonce-...'` or `'strict-dynamic'`.
3. **Static exposure paths (no OpenAPI import) and `500` sensitivity:** Operational exposure checks probe a fixed list of common endpoints (`/api-docs/`, `/docs`, `/swagger.json`, `/v2/swagger.json`, `/openapi.json`, `/v3/api-docs`, `/metrics`, `/.env`, `/actuator/health`, etc.) rather than parsing a live OpenAPI schema. Because `429`/`5xx` on root, CORS, exposure, or rule requests marks the audit incomplete (`exit 2`), servers returning `500` for unknown probe paths will cause `EXP-ERR` and exit `2` even when no `--policy` is used (whereas `404` on exposure probes does not).
4. **Baseline severity weights:** Numeric scores in findings are baseline severity weights aligned with CVSS qualitative tiers rather than dynamically computed CVSS v3.1 vector strings.

---

## Author & Disclaimer

Built by **Aditya Mundhe** — [LinkedIn](https://www.linkedin.com/in/aditya-mundhe-84b69b375) · [TryHackMe (Top 9%)](https://tryhackme.com/p/Novaonline74) · `mundheaditya083@gmail.com`

> **Disclaimer:** ApiGuard is built strictly for **authorized security QA, CI/CD regression testing, and defensive configuration auditing** on systems you own or have explicit written permission to test.
