from __future__ import annotations
import asyncio
from urllib.parse import urlsplit
from app.scanner.url_safety import normalize_url, hostname_and_port, resolve_public_ips, UnsafeTarget
from app.scanner.heuristics import analyze_url
from app.scanner.dns_checks import inspect_dns
from app.scanner.tls_checks import inspect_tls
from app.scanner.http_checks import inspect_http
from app.scanner.threat_intel import lookup_reputation
from app.scanner.scoring import calculate_scores


def run_scan(raw_url: str) -> dict:
    normalized = normalize_url(raw_url)
    host, port, initial_scheme = hostname_and_port(normalized)
    # Reject local and restricted targets before the scanner makes any request.
    ips = resolve_public_ips(host, port, timeout=4.0)
    findings = analyze_url(normalized)
    dns = inspect_dns(host, port)

    try:
        http = asyncio.run(inspect_http(normalized))
    except UnsafeTarget:
        raise
    except Exception as exc:
        http = {"final_url": normalized, "final_host": host, "http_status": None,
                "headers": {}, "header_findings": [], "cookie_summary": {"status": "unavailable"},
                "cookie_findings": [], "redirect_chain": [], "redirect_findings": [],
                "error": f"HTTP inspection unavailable: {type(exc).__name__}", "response_headers_available": False}
    findings.extend(http.get("header_findings", []))
    findings.extend(http.get("cookie_findings", []))
    findings.extend(http.get("redirect_findings", []))
    if not http.get("response_headers_available"):
        findings.append({"module": "http", "code": "HTTP_RESPONSE_UNAVAILABLE", "severity": "info",
            "description": "HTTP response headers could not be collected, so some website configuration checks are unavailable.",
            "evidence": {"reason": http.get("error") or "No response headers were returned."},
            "confidence": "high", "risk_points": 0, "security_deduction": 0,
            "recommendation": "Treat unavailable checks as unknown. Recheck later or inspect the site from an authorized network."})

    final_url = http.get("final_url") or normalized
    final_host, final_port, final_scheme = hostname_and_port(final_url)
    tls = {"available": False, "valid": False, "hostname": final_host, "issuer": None,
           "subject": None, "not_before": None, "not_after": None, "days_remaining": None,
           "error": "TLS is not applicable because the final destination uses HTTP."}
    if final_scheme == "https":
        tls = inspect_tls(final_host, 443, timeout=5.0)
        if not tls.get("available") or not tls.get("valid"):
            findings.append({"module": "tls", "code": "TLS_CERTIFICATE_INVALID_OR_UNAVAILABLE", "severity": "high",
                "description": "The final HTTPS destination certificate could not be verified successfully.",
                "evidence": {"hostname": final_host, "error": tls.get("error") or "Certificate validity check failed."},
                "confidence": "high", "risk_points": 4, "security_deduction": 40,
                "recommendation": "Do not ignore certificate warnings. Confirm the hostname and certificate with the website owner."})
    else:
        findings.append({"module": "tls", "code": "HTTPS_NOT_USED", "severity": "medium",
            "description": "The final destination uses unencrypted HTTP rather than HTTPS.",
            "evidence": {"scheme": "http", "initial_scheme": initial_scheme}, "confidence": "high", "risk_points": 2,
            "security_deduction": 40, "recommendation": "Use the official HTTPS address. Avoid sending credentials or personal data over HTTP."})
        if initial_scheme == "https":
            findings.append({"module": "redirects", "code": "HTTPS_DOWNGRADE", "severity": "high",
                "description": "The redirect chain ended on an unencrypted HTTP destination after starting with HTTPS.",
                "evidence": {"initial_scheme": initial_scheme, "final_scheme": final_scheme},
                "confidence": "high", "risk_points": 5, "security_deduction": 0,
                "recommendation": "Do not continue through an HTTPS-to-HTTP downgrade unless the destination is independently verified."})

    provider = lookup_reputation(normalized)
    if provider.get("status") == "success" and provider.get("risk_points", 0) > 0:
        stats = provider.get("summary", {})
        findings.append({"module": "threat_intelligence", "code": "REPUTATION_PROVIDER_FLAG", "severity": "critical" if stats.get("malicious", 0) >= 3 else "high",
            "description": "The configured threat-intelligence provider reported suspicious or malicious detections for this URL.",
            "evidence": stats, "confidence": "medium", "risk_points": 0,
            "security_deduction": 0, "recommendation": "Avoid visiting this URL and verify it using a trusted security team or source."})
    score = calculate_scores(findings, tls, http, provider, final_scheme == "https")
    return {"normalized_url": normalized, "hostname": host, "ip_addresses": ips,
            "dns": dns, "tls": tls, "http": http, "provider": provider,
            "findings": findings, "score": score}
