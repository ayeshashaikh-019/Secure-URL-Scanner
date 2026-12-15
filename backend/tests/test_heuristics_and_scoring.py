from app.scanner.heuristics import analyze_url
from app.scanner.scoring import calculate_scores, phishing_label, security_label


def test_heuristics_flag_potential_brand_deception():
    findings = analyze_url("https://paypal-secure-login.co/verify-account")
    codes = {item["code"] for item in findings}
    assert "POSSIBLE_LOOKALIKE_DOMAIN" in codes or "BRAND_IN_SUBDOMAIN" in codes


def test_phishing_and_security_are_separate_scores():
    findings = [{"module": "domain", "risk_points": 15, "security_deduction": 0}]
    tls = {"available": True, "valid": True}
    http = {"response_headers_available": True,
            "headers": {"strict_transport_security": True, "content_security_policy": True,
                        "x_content_type_options": True, "referrer_policy": True, "frame_protection": True},
            "cookie_summary": {"status": "not_observed"}, "cookie_findings": [], "redirect_chain": [], "final_url": "https://example.com/"}
    provider = {"status": "disabled", "risk_points": 0}
    scores = calculate_scores(findings, tls, http, provider, True)
    assert scores["phishing_score"] == 15
    assert scores["security_score"] == 90
    assert scores["phishing_score"] != scores["security_score"]


def test_labels_are_readable():
    assert phishing_label(80) == "Critical risk"
    assert security_label(90) == "Strong configuration"
    assert security_label(None) == "Unable to assess"


def test_security_score_is_unavailable_when_http_headers_cannot_be_collected():
    scores = calculate_scores([], {"available": True, "valid": True},
                              {"response_headers_available": False, "headers": {}, "cookie_summary": {}},
                              {"status": "disabled", "risk_points": 0}, True)
    assert scores["security_score"] is None
    assert scores["security_label"] == "Unable to assess"
