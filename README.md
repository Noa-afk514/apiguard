# ApiGuard — Automated REST API Security Posture & Policy Auditor

![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/pytest-8%20passed-brightgreen)
![Linter](https://img.shields.io/badge/ruff-clean-000000)
![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**Author:** Aditya Mundhe ([LinkedIn](https://www.linkedin.com/in/aditya-mundhe-84b69b375) | [TryHackMe Top 9%](https://tryhackme.com/p/Novaonline74) | `mundheaditya083@gmail.com`)

> **A lightweight, CI/CD-ready Python CLI for AppSec engineers, VAPT analysts, and developers to verify REST API security posture, catch BOLA/IDOR authorization regressions, and lint JWT claims before code ships.**

---

## Live HTML Report Preview (Tested on OWASP Juice Shop)

![ApiGuard HTML Audit Report](./docs/screenshots/html-report.png)

---

## Why ApiGuard?

Traditional scanners miss **business-layer authorization rules** and are too heavy for quick CI/CD checks. **ApiGuard** focuses on high-signal, zero-noise AppSec and VAPT checks:

1. **HTTP Security Headers & Cookie Hygiene (`HDR-*`, `COOKIE-01`):** Audits `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options` (respecting CSP `frame-ancestors`), `Referrer-Policy`, info-disclosure headers (`Server`, `X-Powered-By`, `X-Recruiting`), and `Set-Cookie` (`HttpOnly`, `Secure`, `SameSite`).
2. **CORS Policy Verification (`CORS-*`):** Detects wildcard CORS (`*`) and arbitrary `Origin` reflection paired with `Access-Control-Allow-Credentials: true`.
3. **Operational & OpenAPI Exposure Checks (`EXP-*`):** Identifies unauthenticated `/api-docs/`, `/swagger.json`, `/metrics`, and exposed operational directories while filtering out SPA HTML catch-all false positives.
4. **Declarative Role-Based Access-Control Verifier (`AUTHZ-*`):** Runs YAML-defined authorization expectations (`examples/juice-shop-policy.yaml`) across user roles (`anonymous`, `user`, `admin`) to detect BOLA/IDOR and missing-auth regressions.
5. **Offline JWT Hygiene Linter (`JWT-*`):** Audits token headers and claims locally for `alg=none`, missing `exp`, excessive lifetimes (`> 24h`), and embedded sensitive claims (`password`, `secret`, `private_key`).
6. **CI/CD Severity Gate & Dual Reporting:** Exports **JSON** and self-contained **HTML** reports, with `--fail-on <Severity>` exit codes for GitHub Actions pipelines.

---

## Sample Live Execution (`http://127.0.0.1:3000`)

```powershell
python -m apiguard audit http://127.0.0.1:3000 `
  --policy examples/juice-shop-policy.yaml `
  --json-out samples/juice-shop-audit.json `
  --html-out samples/juice-shop-audit.html
```

* **10 Verified Findings (`0 Critical | 3 High | 2 Medium | 3 Low | 2 Info`):**
  * **High (`7.5`):** Unauthenticated `/ftp`, `/encryptionkeys`, and `/support/logs` exposure (`EXP-04`, `EXP-05`, `EXP-06`)
  * **Medium (`5.4` / `5.3`):** Missing `Content-Security-Policy` (`HDR-01`) and exposed Prometheus `/metrics` (`EXP-03`)
  * **Low (`3.7` / `3.1`):** Wildcard CORS (`CORS-02`), public `/api-docs/` (`EXP-01`), missing `HSTS` (`HDR-05`)
  * **Info (`0.0`):** Missing `Referrer-Policy` (`HDR-04`) and `x-recruiting` banner disclosure (`HDR-06`)
* **Authorization Matrix (`examples/juice-shop-policy.yaml`):** All 4 protected routes returned expected `401`/`403` denials (`0` policy violations).

### Offline JWT Linter Demo

```powershell
python -m apiguard inspect-jwt "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMDAxIiwicm9sZSI6ImFkbWluIiwicGFzc3dvcmQiOiJzZWNyZXQifQ."
```

Flags **`JWT-01` (Critical — CVSS 9.1, `alg='none'`)**, **`JWT-03` (Medium — missing `exp`)**, and **`JWT-05` (Medium — `password` claim embedded in payload)**.

---

## Project Architecture

```text
apiguard/
├── .github/workflows/ci.yml        # Automated Ruff linting + pytest CI pipeline
├── docs/screenshots/               # HTML report preview screenshot
├── examples/juice-shop-policy.yaml # Declarative RBAC/BOLA policy manifest
├── samples/                        # Sample JSON & HTML outputs from local audit
├── src/apiguard/
│   ├── cli.py                      # Typer CLI (`audit`, `inspect-jwt`)
│   ├── models.py                   # Finding, Severity & AuditReport models
│   ├── reporter.py                 # Rich console summary, JSON & Jinja2 HTML reports
│   └── checks/
│       ├── headers.py              # Security headers, banners & Set-Cookie flags
│       ├── cors.py                 # CORS policy checker
│       ├── exposure.py             # Swagger, metrics & directory exposure checks
│       ├── auth_matrix.py          # Declarative RBAC/BOLA policy verifier
│       └── jwt_audit.py            # Offline JWT structure & claim linter
└── tests/test_checks.py            # 8 unit tests using httpx.MockTransport
```

---

## Installation & Verification

```bash
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

## Disclaimer

ApiGuard is built strictly for **authorized security QA, CI/CD regression testing, and defensive configuration auditing** in environments you own or have explicit permission to assess.
