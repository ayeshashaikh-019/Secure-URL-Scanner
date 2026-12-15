"""URL normalization and SSRF destination guards.

Every target and every redirect is resolved and checked. The HTTP connector also
performs the same check at connection time, which prevents a DNS answer from
changing to a private address between preflight validation and connection.
"""
from __future__ import annotations
import ipaddress
import socket
import dns.resolver
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {"http": {80}, "https": {443}}
MAX_URL_LENGTH = 2048


class UnsafeTarget(ValueError):
    pass


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    # is_global excludes loopback, private, link-local, multicast, unspecified,
    # reserved and documentation ranges in supported Python versions.
    return address.is_global and not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    )


def normalize_url(raw_url: str) -> str:
    if not isinstance(raw_url, str):
        raise UnsafeTarget("A valid URL is required.")
    value = raw_url.strip()
    if not value:
        raise UnsafeTarget("Enter a website URL.")
    if len(value) > MAX_URL_LENGTH:
        raise UnsafeTarget("The URL is too long. Maximum length is 2,048 characters.")
    if any(ord(char) < 32 or char.isspace() for char in value) or "\\" in value:
        raise UnsafeTarget("The URL contains whitespace, control characters, or ambiguous backslashes.")
    if "://" not in value:
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise UnsafeTarget("Only HTTP and HTTPS URLs are supported.")
        if not parsed.hostname:
            raise UnsafeTarget("The URL must include a hostname.")
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeTarget("URLs containing username or password fields are not accepted.")
        if parsed.hostname.endswith("."):
            hostname = parsed.hostname[:-1]
        else:
            hostname = parsed.hostname
        if not hostname or "%" in hostname:
            raise UnsafeTarget("The hostname is invalid.")
        try:
            ipaddress.ip_address(hostname)
            host = hostname.lower()
        except ValueError:
            try:
                host = hostname.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise UnsafeTarget("The hostname contains invalid international characters.") from exc
            labels = host.split(".")
            if len(host) > 253 or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
                raise UnsafeTarget("The hostname is invalid.")
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if port not in ALLOWED_PORTS[scheme]:
            raise UnsafeTarget("Only ports 80 (HTTP) and 443 (HTTPS) are allowed.")
        path = parsed.path or "/"
        # Fragments are browser-only and are never sent to a server.
        netloc = f"[{host}]" if ":" in host else host
        normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))
        if len(normalized) > MAX_URL_LENGTH:
            raise UnsafeTarget("The normalized URL is too long.")
        return normalized
    except UnsafeTarget:
        raise
    except ValueError as exc:
        raise UnsafeTarget("The URL is malformed or uses an invalid port.") from exc


def hostname_and_port(url: str) -> tuple[str, int, str]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return parsed.hostname or "", port, scheme


def resolve_public_ips(hostname: str, port: int, timeout: float = 4.0) -> list[str]:
    """Resolve a host and fail closed if any returned address is not globally routable.

    dnspython is used instead of a system resolver call so the query lifetime is
    bounded. The connection layer receives the checked IP literals and therefore
    does not perform a second, unvalidated DNS lookup.
    """
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [str(literal)]
    except ValueError:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = min(timeout, 3.0)
        resolver.lifetime = timeout
        addresses = []
        for record_type in ("A", "AAAA"):
            try:
                answers = resolver.resolve(hostname, record_type, lifetime=timeout, raise_on_no_answer=False)
                if answers.rrset:
                    addresses.extend(str(item) for item in answers)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except dns.resolver.NoNameservers:
                continue
            except dns.exception.Timeout:
                continue
            except Exception:
                continue
        addresses = sorted(set(addresses))
    if not addresses:
        raise UnsafeTarget("The hostname could not be resolved to a public address.")
    blocked = [address for address in addresses if not _is_public_address(address)]
    if blocked:
        raise UnsafeTarget("This scanner only checks publicly reachable destinations; private or restricted network addresses are blocked.")
    return addresses


def mask_url(raw_url: str) -> str:
    """Remove query values and fragments before persisting a submitted URL."""
    try:
        parsed = urlsplit(raw_url)
        if not parsed.scheme or not parsed.hostname:
            return raw_url[:250]
        query = "[query hidden]" if parsed.query else ""
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        safe_path = "/" if not parsed.path or parsed.path == "/" else "/[path hidden]"
        return urlunsplit((parsed.scheme, host, safe_path, query, ""))[:700]
    except Exception:
        return "[URL hidden]"
