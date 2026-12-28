"""Offline JWT header and claim hygiene linter."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from apiguard.models import Finding, Severity

SENSITIVE_CLAIMS = {"password", "passwd", "secret", "ssn", "credit_card", "pin", "private_key"}
MAX_RECOMMENDED_TTL_SECONDS = 24 * 60 * 60


def _decode_b64json(segment: str) -> dict[str, Any]:
    """Decode a Base64URL-encoded JWT segment into a JSON object."""
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise TypeError("JWT segment did not decode to a JSON object")
    return parsed


def _walk_keys(obj: Any, prefix: str = "") -> list[str]:
    """Collect nested dictionary keys for sensitive-claim inspection."""
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            full = f"{prefix}.{key}" if prefix else str(key)
            found.append(full)
            found.extend(_walk_keys(value, full))
    return found


def _is_numeric_timestamp(value: Any) -> bool:
    """Return True if value is an int or float (excluding bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def inspect_jwt_token(
    token: str,
    target_label: str = "JWT Token",
    *,
    now: float | None = None,
) -> list[Finding]:
    """Audit a JWT string offline for insecure algorithms, expiry, lifetime, and sensitive claims."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return [
            Finding(
                rule_id="JWT-00",
                title="Malformed JWT Structure",
                category="A07:2021 Identification and Authentication Failures",
                severity=Severity.LOW,
                cvss_score=3.1,
                target=target_label,
                evidence=f"Expected 3 dot-separated segments, found {len(parts)}.",
                remediation="Ensure tokens follow RFC 7519 compact JWS serialization.",
            )
        ]

    try:
        header = _decode_b64json(parts[0])
        payload = _decode_b64json(parts[1])
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [
            Finding(
                rule_id="JWT-00",
                title="Unparseable JWT Segment",
                category="A07:2021 Identification and Authentication Failures",
                severity=Severity.LOW,
                cvss_score=3.1,
                target=target_label,
                evidence=f"Failed to decode Base64URL JSON object: {exc}",
                remediation="Validate token formatting before verification.",
            )
        ]

    findings: list[Finding] = []
    alg = str(header.get("alg", "")).lower()

    if not alg or alg == "none":
        findings.append(
            Finding(
                rule_id="JWT-01",
                title="Insecure JWT Algorithm (`alg=none` or Missing)",
                category="A02:2021 Cryptographic Failures",
                severity=Severity.CRITICAL,
                cvss_score=9.1,
                target=target_label,
                evidence=f"JWT header specifies alg={header.get('alg')!r}.",
                remediation="Reject `alg=none` strictly and enforce an explicit server-side allowlist (e.g., RS256 or ES256).",
            )
        )
    elif alg.startswith("hs"):
        findings.append(
            Finding(
                rule_id="JWT-02",
                title=f"Symmetric JWT Signing Algorithm ({alg.upper()})",
                category="A02:2021 Cryptographic Failures",
                severity=Severity.INFO,
                cvss_score=0.0,
                target=target_label,
                evidence=f"Token signed with symmetric HMAC ({alg.upper()}).",
                remediation="Ensure high-entropy >=256-bit secrets or prefer asymmetric signing (RS256/ES256) for distributed services.",
            )
        )

    current_ts = time.time() if now is None else now
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        findings.append(
            Finding(
                rule_id="JWT-03",
                title="JWT Missing Expiration (`exp`) Claim",
                category="A07:2021 Identification and Authentication Failures",
                severity=Severity.MEDIUM,
                cvss_score=5.3,
                target=target_label,
                evidence="Decoded payload does not contain an `exp` timestamp.",
                remediation="Always issue short-lived access tokens with an explicit `exp` claim.",
            )
        )
    elif not _is_numeric_timestamp(exp):
        findings.append(
            Finding(
                rule_id="JWT-03",
                title="Invalid JWT Expiration (`exp`) Claim Type",
                category="A07:2021 Identification and Authentication Failures",
                severity=Severity.MEDIUM,
                cvss_score=5.3,
                target=target_label,
                evidence=f"JWT `exp` claim must be a numeric Unix timestamp, got {exp!r}.",
                remediation="Set `exp` to a numeric NumericDate Unix timestamp (RFC 7519).",
            )
        )
    else:
        if exp < current_ts:
            findings.append(
                Finding(
                    rule_id="JWT-06",
                    title="Expired JWT Access Token",
                    category="A07:2021 Identification and Authentication Failures",
                    severity=Severity.LOW,
                    cvss_score=3.1,
                    target=target_label,
                    evidence=f"JWT expired (exp={exp} < current_ts={int(current_ts)}).",
                    remediation="Reject expired tokens server-side and refresh short-lived credentials.",
                )
            )
        ttl_baseline = iat if _is_numeric_timestamp(iat) else current_ts
        if (exp - ttl_baseline) > MAX_RECOMMENDED_TTL_SECONDS:
            ttl_hours = round((exp - ttl_baseline) / 3600, 1)
            findings.append(
                Finding(
                    rule_id="JWT-04",
                    title="Excessive JWT Access Token Lifetime",
                    category="A07:2021 Identification and Authentication Failures",
                    severity=Severity.LOW,
                    cvss_score=3.7,
                    target=target_label,
                    evidence=f"Token TTL is {ttl_hours} hours (exceeds 24h recommendation).",
                    remediation="Shorten access token TTL (e.g., 15m-1h) and use revocable refresh tokens.",
                )
            )

    for claim_path in _walk_keys(payload):
        leaf = claim_path.rsplit(".", 1)[-1].lower()
        if leaf in SENSITIVE_CLAIMS:
            findings.append(
                Finding(
                    rule_id="JWT-05",
                    title=f"Sensitive Field (`{claim_path}`) Embedded in JWT Payload",
                    category="A02:2021 Cryptographic Failures",
                    severity=Severity.MEDIUM,
                    cvss_score=5.3,
                    target=target_label,
                    evidence=f"Claim `{claim_path}` is Base64URL-encoded (readable by anyone holding the token).",
                    remediation="Remove sensitive credentials/PII from JWT payloads; store only minimal subject/scope claims.",
                )
            )

    return findings
