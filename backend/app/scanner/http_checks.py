from __future__ import annotations
import asyncio
import socket
from urllib.parse import urljoin, urlsplit
import aiohttp
from aiohttp.abc import AbstractResolver
from app.core.config import settings
from app.scanner.url_safety import normalize_url, hostname_and_port, resolve_public_ips, UnsafeTarget


class PublicOnlyResolver(AbstractResolver):
    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        # Resolve in the connector's own connection path and return only the
        # checked IP literals. This pins the socket to a validated DNS answer.
        addresses = await asyncio.to_thread(resolve_public_ips, host, port, 4.0)
        output = []
        for address in addresses:
            output.append({"hostname": host, "host": address, "port": port,
                           "family": socket.AF_INET6 if ":" in address else socket.AF_INET,
                           "proto": 0, "flags": socket.AI_NUMERICHOST})
        return output

    async def close(self):
        return None


def _cookie_findings(set_cookie_headers: list[str]) -> tuple[list[dict], dict]:
    if not set_cookie_headers:
        return [], {"visible_cookie_count": 0, "status": "not_observed"}
    from http.cookies import SimpleCookie
    details = []
    findings = []
    for header in set_cookie_headers[:20]:
        cookie = SimpleCookie()
        try:
            cookie.load(header)
        except Exception:
            continue
        for name, morsel in cookie.items():
            flags = {"secure": bool(morsel["secure"]), "httponly": bool(morsel["httponly"]),
                     "samesite": morsel["samesite"] or None}
            details.append({"name": name[:60], **flags})
            missing = [flag for flag, present in (("Secure", flags["secure"]), ("HttpOnly", flags["httponly"]), ("SameSite", bool(flags["samesite"])) ) if not present]
            if missing:
                findings.append({"module": "cookies", "code": "COOKIE_FLAGS_MISSING", "severity": "medium" if "Secure" in missing else "low",
                    "description": "One or more observable cookies are missing recommended security attributes.",
                    "evidence": {"cookie_name": name[:60], "missing_attributes": missing}, "confidence": "high",
                    "risk_points": 0, "security_deduction": min(8, len(missing) * 2.5),
                    "recommendation": "Set Secure on cookies served over HTTPS, HttpOnly for cookies not needed by JavaScript, and an appropriate SameSite policy."})
    return findings, {"visible_cookie_count": len(details), "cookies": details, "status": "available" if details else "not_observed"}


async def inspect_http(initial_url: str) -> dict:
    timeout = aiohttp.ClientTimeout(total=settings.scan_timeout_seconds, connect=5, sock_read=6)
    resolver = PublicOnlyResolver()
    connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False, limit=3, ssl=True)
    headers = {"User-Agent": "SecureURLScanner/1.0 (+defensive educational scanner)", "Accept": "text/html,application/xhtml+xml,*/*;q=0.5"}
    current = initial_url
    chain = []
    final_headers = {}
    final_status = None
    set_cookie = []
    error = None
    start_host = urlsplit(initial_url).hostname
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=headers,
                                         trust_env=False, auto_decompress=False) as session:
            for hop in range(settings.max_redirects + 1):
                current = normalize_url(current)
                host, port, _ = hostname_and_port(current)
                # Explicit preflight before the request; connector resolver also
                # validates and pins the actual address used by the socket.
                await asyncio.to_thread(resolve_public_ips, host, port, 4.0)
                async with session.head(current, allow_redirects=False, max_redirects=0) as response:
                    final_status = response.status
                    final_headers = {k.lower(): v for k, v in response.headers.items()}
                    set_cookie = response.headers.getall("Set-Cookie", [])
                    location = response.headers.get("Location")
                    if response.status in {301, 302, 303, 307, 308} and location:
                        if hop >= settings.max_redirects:
                            error = "Redirect limit reached."
                            break
                        next_url = urljoin(current, location)
                        next_url = normalize_url(next_url)
                        next_host, next_port, _ = hostname_and_port(next_url)
                        await asyncio.to_thread(resolve_public_ips, next_host, next_port, 4.0)
                        chain.append({"status": response.status, "from_host": host, "to_host": next_host,
                                      "from_scheme": urlsplit(current).scheme, "to_scheme": urlsplit(next_url).scheme,
                                      "cross_domain": (host or "").lower() != (next_host or "").lower()})
                        current = next_url
                        continue
                    break
    except UnsafeTarget:
        raise
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        error = f"HTTP request unavailable: {type(exc).__name__}"
    finally:
        await connector.close()

    header_checks = {
        "strict_transport_security": bool(final_headers.get("strict-transport-security")),
        "content_security_policy": bool(final_headers.get("content-security-policy")),
        "x_content_type_options": "nosniff" in final_headers.get("x-content-type-options", "").lower(),
        "referrer_policy": bool(final_headers.get("referrer-policy")),
        "frame_protection": bool(final_headers.get("x-frame-options") or "frame-ancestors" in final_headers.get("content-security-policy", "").lower()),
    }
    header_findings = []
    header_meta = [
        ("strict_transport_security", "STRICT_TRANSPORT_SECURITY_MISSING", "Strict-Transport-Security", 8),
        ("content_security_policy", "CONTENT_SECURITY_POLICY_MISSING", "Content-Security-Policy", 8),
        ("x_content_type_options", "X_CONTENT_TYPE_OPTIONS_MISSING", "X-Content-Type-Options: nosniff", 5),
        ("referrer_policy", "REFERRER_POLICY_MISSING", "Referrer-Policy", 4),
        ("frame_protection", "FRAME_PROTECTION_MISSING", "X-Frame-Options or CSP frame-ancestors", 5),
    ]
    for key, code, label, penalty in header_meta:
        if final_status is not None and not header_checks[key]:
            header_findings.append({"module": "headers", "code": code, "severity": "low" if penalty <= 5 else "medium",
                "description": f"The response did not include {label}.", "evidence": {"header": label},
                "confidence": "high", "risk_points": 0, "security_deduction": penalty,
                "recommendation": f"Configure {label} with a policy appropriate for this website."})
    cookie_findings, cookie_summary = _cookie_findings(set_cookie)
    same_host_redirect_count = len(chain)
    redirect_findings = []
    if same_host_redirect_count >= 4:
        redirect_findings.append({"module": "redirects", "code": "LONG_REDIRECT_CHAIN", "severity": "medium",
            "description": "The URL passed through a long redirect chain.", "evidence": {"redirect_count": same_host_redirect_count},
            "confidence": "medium", "risk_points": 4, "security_deduction": 0,
            "recommendation": "Use a trusted, direct URL and verify the final hostname before continuing."})
    if any(item["cross_domain"] for item in chain):
        redirect_findings.append({"module": "redirects", "code": "CROSS_DOMAIN_REDIRECT", "severity": "low",
            "description": "At least one redirect changed the hostname. This can be legitimate, but should be checked.",
            "evidence": {"redirects": chain[:5]}, "confidence": "low", "risk_points": 3,
            "security_deduction": 0, "recommendation": "Confirm that the destination domain is expected and trusted."})
    return {"final_url": current, "final_host": urlsplit(current).hostname, "http_status": final_status,
            "headers": header_checks, "header_findings": header_findings,
            "cookie_summary": cookie_summary, "cookie_findings": cookie_findings,
            "redirect_chain": chain, "redirect_findings": redirect_findings,
            "error": error, "response_headers_available": final_status is not None,
            "started_host": start_host}
