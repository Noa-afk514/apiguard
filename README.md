# ApiGuard — Automated REST API Security Posture & Authorization Policy Auditor

![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/pytest-8%20passed-brightgreen)
![Linter](https://img.shields.io/badge/ruff-clean-000000)
![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**Author:** Aditya Mundhe ([LinkedIn](https://www.linkedin.com/in/aditya-mundhe-84b69b375) | [TryHackMe Top 9%](https://tryhackme.com/p/Novaonline74) | `mundheaditya083@gmail.com`)

> **A lightweight, CI/CD-ready Python CLI for AppSec engineers, VAPT analysts, and developers to verify REST API security posture, prevent BOLA/IDOR authorization regressions, and audit JWT claim hygiene before code ships.**

---

## 1. Motive & Problem Statement

Modern web applications and microservices rely heavily on REST APIs, yet traditional vulnerability scanners struggle in two critical areas:

1. **Blindness to Business-Layer Access Control:** Scanners cannot automatically tell whether an anonymous caller or `User B` should be permitted to access `/rest/basket/1` or `/api/Users` without explicit role expectations—leaving **Broken Object Level Authorization (BOLA/IDOR)** and **Broken Function Level Authorization (BFLA)** undetected until manual VAPT engagements or production incidents.
2. **Slow Feedback Loops:** Heavy DAST suites are difficult to run inside fast pull-request pipelines, causing missing security headers, permissive CORS rules, exposed Swagger/Prometheus endpoints, and weak JWT configurations to slip into staging and production.

**ApiGuard** solves this by shifting deterministic API security posture checks and declarative role-based authorization verification left into a sub-second CLI tool and GitHub Actions quality gate.

---

## 2. Core Security Concepts & Standards Alignment

* **OWASP API Security Top 10 (2023):**
  * `API1:2023` Broken Object Level Authorization (BOLA) & `API5:2023` Broken Function Level Authorization — enforced via declarative multi-role policy assertions (`AUTHZ-*`).
  * `API2:2023` Broken Authentication — offline RFC 7519 JWT header/claim hygiene checks (`JWT-*`).
  * `API8:2023` Security Misconfiguration — HTTP security headers, cookie attribute validation (`HttpOnly`, `Secure`, `SameSite`), and CORS trust-boundary checks (`HDR-*`, `COOKIE-01`, `CORS-*`).
  * `API9:2023` Improper Inventory Management — unauthenticated OpenAPI/Swagger, Prometheus `/metrics`, and operational directory checks (`EXP-*`).
* **Defense-in-Depth & Origin Trust Boundaries:** Validates both browser-side protections (`CSP`, `HSTS`, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options`) and cross-origin access controls (flagging wildcard `*` or arbitrary `Origin` reflection with credentials).
* **CVSS v3.1 Severity Mapping & CI Policy Gating:** Every finding includes a standardized severity tier, CVSS score, verifiable evidence, and concrete engineering remediation, with `--fail-on <Severity>` exit codes for automated pipeline enforcement.

---

## 3. Working Methodology (5-Phase Execution Pipeline)

```mermaid
flowchart LR
    A["Target URL + Policy YAML"] --> B["Phase 1: HTTP Headers & Cookies"]
    B --> C["Phase 2: CORS Origin Probe"]
    C --> D["Phase 3: SPA-Aware Exposure Checks"]
    D --> E["Phase 4: Declarative RBAC / BOLA Matrix"]
    E --> F["Phase 5: Offline JWT Linter"]
    F --> G["Rich CLI + JSON + HTML Report + CI Gate"]
```

1. **Phase 1 — Transport, Headers & Cookie Audit (`headers.py`):** Evaluates response headers against hardened defaults, flags `CSP frame-ancestors` awareness to avoid clickjacking false positives, inspects `Set-Cookie` flags, and identifies leaky banners (`Server`, `X-Powered-By`, `X-Recruiting`).
2. **Phase 2 — CORS Trust Boundary Check (`cors.py`):** Sends a controlled untrusted `Origin` probe to verify whether the API reflects arbitrary origins or permits wildcard `*` access alongside credentials.
3. **Phase 3 — SPA-Aware Operational Exposure Probing (`exposure.py`):** Probes high-risk endpoints (`/api-docs/`, `/swagger.json`, `/metrics`, `/ftp`, `/encryptionkeys`, `/support/logs`) while filtering out Single Page Application (SPA) HTML catch-all routes to eliminate false positives.
4. **Phase 4 — Declarative Authorization Matrix (`auth_matrix.py`):** Executes requests defined in YAML (`examples/juice-shop-policy.yaml`) across declared roles and verifies expected `401`/`403` denials against actual HTTP status codes.
5. **Phase 5 — Offline JWT Hygiene Linting (`jwt_audit.py`) & Reporting (`reporter.py`):** Parses Base64URL JWT segments offline to detect `alg=none`, missing `exp` claims, excessive token TTLs (`> 24h`), and sensitive claims (`password`, `secret`, `private_key`), then renders Rich terminal tables, JSON, and self-contained HTML reports.

---

## 4. Visual Demo & Screenshots (Verified on OWASP Juice Shop)

### Live Web & API Audit (`audit`)

![ApiGuard Live CLI Audit](./docs/screenshots/cli-output.png)

### Offline JWT Hygiene Linter (`inspect-jwt`)

![ApiGuard Offline JWT Linter](./docs/screenshots/jwt-output.png)

### Generated Self-Contained HTML Audit Report

![ApiGuard HTML Audit Report](./docs/screenshots/html-report.png)

---

## 5. Project Architecture

```text
apiguard/
├── .github/workflows/ci.yml        # Automated Ruff linting + pytest CI pipeline
├── docs/screenshots/               # Live CLI, JWT linter & HTML report screenshots
├── examples/juice-shop-policy.yaml # Declarative RBAC/BOLA policy manifest
├── samples/                        # Verified JSON & HTML sample outputs
├── src/apiguard/
│   ├── cli.py                      # Typer CLI (`audit`, `inspect-jwt`)
│   ├── models.py                   # Finding, Severity & AuditReport models
│   ├── reporter.py                 # Rich console table, JSON & Jinja2 HTML reports
│   └── checks/
│       ├── headers.py              # Security headers, banners & Set-Cookie flags
│       ├── cors.py                 # CORS policy checker
│       ├── exposure.py             # Swagger, metrics & directory exposure checks
│       ├── auth_matrix.py          # Declarative RBAC/BOLA policy verifier
│       └── jwt_audit.py            # Offline JWT structure & claim linter
└── tests/test_checks.py            # 8 automated unit tests (httpx.MockTransport)
```

---

## 6. Installation, Usage & Verification

### Install

```bash
pip install -e ".[dev]"
```

### Run an API Security & Authorization Policy Audit

```bash
python -m apiguard audit http://127.0.0.1:3000 \
  --policy examples/juice-shop-policy.yaml \
  --json-out samples/juice-shop-audit.json \
  --html-out samples/juice-shop-audit.html \
  --fail-on High
```

### Inspect a JWT Token Offline

```bash
python -m apiguard inspect-jwt "<jwt-token>"
```

### Run Linting & Automated Unit Tests

```bash
ruff check src tests
pytest -v
```

---

## Disclaimer

ApiGuard is designed strictly for **authorized security QA, CI/CD regression checks, and defensive configuration auditing** in environments you own or have explicit permission to test.
