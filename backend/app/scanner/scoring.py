from __future__ import annotations

PHISHING_GROUP_CAPS = {"threat": 40, "domain": 25, "obfuscation": 15, "redirects": 10, "context": 10}


def phishing_label(score: int) -> str:
    if score >= 75: return "Critical risk"
    if score >= 50: return "High risk"
    if score >= 25: return "Moderate risk"
    return "Low risk"


def security_label(score: int | None) -> str:
    if score is None: return "Unable to assess"
    if score >= 85: return "Strong configuration"
    if score >= 65: return "Reasonable configuration"
    if score >= 40: return "Needs improvement"
    return "Weak configuration"


def calculate_scores(findings: list[dict], tls: dict, http: dict, provider: dict, is_https: bool) -> dict:
    group_scores = {key: 0.0 for key in PHISHING_GROUP_CAPS}
    module_to_group = {"domain": "domain", "obfuscation": "obfuscation", "redirects": "redirects"}
    for finding in findings:
        group = module_to_group.get(finding.get("module"), "context")
        group_scores[group] += float(finding.get("risk_points", 0))
    if provider.get("status") == "success":
        group_scores["threat"] += float(provider.get("risk_points", 0))
    capped = sum(min(PHISHING_GROUP_CAPS[group], value) for group, value in group_scores.items())
    phishing = max(0, min(100, round(capped)))

    # Website posture is a distinct 100-point score. Unavailable checks are
    # recorded as unknown and are not incorrectly treated as secure.
    checks_completed = 0
    security = 0.0
    if is_https:
        if tls.get("available"):
            checks_completed += 1
            security += 40 if tls.get("valid") else 0
        else:
            checks_completed += 1
            security += 0
    else:
        checks_completed += 1
        security += 0
    if http.get("response_headers_available"):
        checks_completed += 1
        checks = http.get("headers", {})
        weights = {"strict_transport_security": 8, "content_security_policy": 8,
                   "x_content_type_options": 5, "referrer_policy": 4, "frame_protection": 5}
        security += sum(weight for name, weight in weights.items() if checks.get(name))
        cookie = http.get("cookie_summary", {})
        if cookie.get("status") == "available":
            checks_completed += 1
            deduction = sum(float(item.get("security_deduction", 0)) for item in http.get("cookie_findings", []))
            security += max(0, 20 - min(20, deduction))
        else:
            checks_completed += 1
            # No cookies observed means cookie configuration is not applicable;
            # award a neutral half-credit rather than assuming secure flags.
            security += 10
        if not is_https:
            has_https_redirect = bool(http.get("redirect_chain")) and (http.get("final_url", "").startswith("https://"))
            security += 10 if has_https_redirect else 0
        else:
            security += 10
    security_assessable = bool(http.get("response_headers_available")) and (not is_https or bool(tls.get("available")))
    if checks_completed == 0 or not security_assessable:
        security_score = None
    else:
        security_score = max(0, min(100, round(security)))

    available_modules = sum([bool(http.get("response_headers_available")), bool(tls.get("available")), True])
    confidence = "high" if available_modules >= 3 and (provider.get("status") in {"success", "disabled", "not_configured"}) else "medium" if available_modules >= 2 else "low"
    if phishing >= 50:
        summary = "Multiple warning signs were found. Avoid entering passwords or payment details until the destination is independently verified."
    elif phishing >= 25:
        summary = "Some warning signs were found. Review the evidence and verify the domain before sharing sensitive information."
    else:
        summary = "Few phishing indicators were detected by the configured checks. This is not a guarantee that the website is safe."
    return {"phishing_score": phishing, "phishing_label": phishing_label(phishing),
            "security_score": security_score, "security_label": security_label(security_score),
            "confidence_level": confidence, "summary": summary}
