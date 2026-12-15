from __future__ import annotations
from difflib import SequenceMatcher
from urllib.parse import urlsplit, unquote
from app.scanner.url_safety import hostname_and_port

BRAND_DOMAINS = {
    "google": "google.com", "paypal": "paypal.com", "microsoft": "microsoft.com",
    "apple": "apple.com", "amazon": "amazon.com", "facebook": "facebook.com",
    "instagram": "instagram.com", "netflix": "netflix.com", "dropbox": "dropbox.com",
    "dhl": "dhl.com", "adobe": "adobe.com", "linkedin": "linkedin.com",
}
SUSPICIOUS_TERMS = {"login", "signin", "verify", "verification", "secure", "account", "password", "wallet", "update", "banking", "payment", "gift", "bonus", "recover"}


def _base_domain(host: str) -> str:
    # Lightweight built-in approximation for common suffixes; this is a signal
    # helper, not a public-suffix authority or a domain-ownership assertion.
    labels = host.lower().split(".")
    if len(labels) <= 2:
        return host.lower()
    two_level = {"co.uk", "com.au", "co.nz", "com.br", "com.pk", "co.in", "co.jp"}
    suffix2 = ".".join(labels[-2:])
    if suffix2 in two_level and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def analyze_url(url: str) -> list[dict]:
    parsed = urlsplit(url)
    host, port, scheme = hostname_and_port(url)
    base = _base_domain(host)
    labels = host.split(".")
    findings: list[dict] = []

    def add(code, module, severity, description, evidence, confidence, risk, recommendation):
        findings.append({"module": module, "code": code, "severity": severity,
                         "description": description, "evidence": evidence,
                         "confidence": confidence, "risk_points": risk,
                         "security_deduction": 0, "recommendation": recommendation})

    import ipaddress
    try:
        ipaddress.ip_address(host)
        add("IP_ADDRESS_HOST", "domain", "medium", "The URL uses an IP address instead of a recognizable domain name.",
            {"host": host}, "medium", 8, "Confirm the IP address belongs to the organisation you intended to visit.")
    except ValueError:
        pass

    if len(labels) >= 5:
        add("MANY_SUBDOMAINS", "domain", "medium", "The hostname contains an unusually large number of subdomain levels.",
            {"hostname_levels": len(labels), "host": host}, "medium", 6, "Check the actual registrable domain; a familiar word in a subdomain does not make the site official.")
    if "xn--" in host:
        add("PUNYCODE_HOST", "domain", "medium", "The hostname contains an internationalized punycode label that may visually resemble another domain.",
            {"host": host}, "medium", 7, "Inspect the domain carefully and open the organisation through a trusted bookmark instead.")
    if len(host) > 45:
        add("LONG_HOSTNAME", "domain", "low", "The hostname is unusually long, which can make its real domain harder to recognize.",
            {"hostname_length": len(host)}, "low", 3, "Read the hostname from right to left and verify its registrable domain.")
    if host.count("-") >= 3:
        add("MANY_HYPHENS", "domain", "low", "The hostname contains several hyphens, which can be used in deceptive domain names.",
            {"hyphen_count": host.count("-")}, "low", 3, "Check the domain spelling against the organisation's official website.")

    base_label = base.split(".")[0]
    matched = None
    for brand, official_domain in BRAND_DOMAINS.items():
        official_label = official_domain.split(".")[0]
        ratio = SequenceMatcher(None, base_label, official_label).ratio()
        if base_label != official_label and (base_label.startswith(brand) or ratio >= 0.82) and len(base_label) >= 4:
            matched = {"brand_keyword": brand, "observed_base_label": base_label, "similarity": round(ratio, 2)}
            break
    if matched:
        add("POSSIBLE_LOOKALIKE_DOMAIN", "domain", "high", "The registered-looking domain label resembles a well-known brand but is not the exact brand domain.",
            matched, "medium", 12, "Do not enter credentials. Visit the brand by typing its known official address yourself.")
    else:
        host_brand = next((brand for brand in BRAND_DOMAINS if brand in labels[:-2]), None)
        if host_brand and base not in BRAND_DOMAINS.values():
            add("BRAND_IN_SUBDOMAIN", "domain", "medium", "A familiar brand name appears in a subdomain, while the base domain is different.",
                {"brand_keyword": host_brand, "hostname": host}, "medium", 10, "The text before the final domain is not proof of ownership. Verify the base domain.")

    decoded = unquote((parsed.path or "") + "?" + (parsed.query or ""))
    tokens = sorted({term for term in SUSPICIOUS_TERMS if term in decoded.lower().split("/") or term in decoded.lower()})
    if tokens:
        add("SENSITIVE_ACTION_TERMS", "obfuscation", "low", "The URL contains words commonly used on sign-in, account-recovery, or payment pages.",
            {"matched_terms": tokens[:8]}, "low", min(5, len(tokens) * 1.5), "A login-related word is not proof of phishing. Check the domain before entering personal information.")
    if len(url) > 160:
        add("LONG_URL", "obfuscation", "low", "The URL is unusually long and may be harder to inspect manually.",
            {"url_length": len(url)}, "low", 3, "Use a trusted route to the site rather than an unfamiliar long link.")
    if parsed.query.count("%") >= 4 or "%25" in url.lower():
        add("HEAVY_URL_ENCODING", "obfuscation", "medium", "The URL uses repeated percent-encoding, which can make its destination harder to read.",
            {"percent_count": url.count("%")}, "medium", 5, "Decode and inspect the destination before opening it.")
    if "//" in (parsed.path or "") or "\\" in url:
        add("UNUSUAL_PATH_SYNTAX", "obfuscation", "low", "The URL path contains unusual slash or backslash patterns.",
            {"unusual_path_syntax_detected": True}, "low", 2, "Check that the final destination is the expected official domain.")
    return findings
