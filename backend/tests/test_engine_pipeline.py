from app.scanner import engine


def test_scan_pipeline_keeps_phishing_and_posture_scores_separate(monkeypatch):
    monkeypatch.setattr(engine, "resolve_public_ips", lambda *args, **kwargs: ["93.184.216.34"])
    monkeypatch.setattr(engine, "inspect_dns", lambda *args, **kwargs: {"status": "available", "addresses": ["93.184.216.34"], "mx_records": [], "ns_records": []})
    async def fake_http(url):
        return {
            "final_url": "https://example.com/", "final_host": "example.com", "http_status": 200,
            "headers": {"strict_transport_security": True, "content_security_policy": True,
                        "x_content_type_options": True, "referrer_policy": True, "frame_protection": True},
            "header_findings": [], "cookie_summary": {"status": "not_observed"}, "cookie_findings": [],
            "redirect_chain": [], "redirect_findings": [], "error": None, "response_headers_available": True,
        }

    # run_scan invokes asyncio.run, so return the coroutine directly.
    monkeypatch.setattr(engine, "inspect_http", fake_http)
    monkeypatch.setattr(engine, "inspect_tls", lambda *args, **kwargs: {"available": True, "valid": True, "hostname": "example.com", "issuer": "Test CA"})
    monkeypatch.setattr(engine, "lookup_reputation", lambda url: {"provider": "none", "status": "disabled", "summary": {}, "risk_points": 0})

    result = engine.run_scan("https://example.com")
    assert result["hostname"] == "example.com"
    assert result["score"]["phishing_score"] == 0
    assert result["score"]["security_score"] == 90
    assert result["score"]["phishing_score"] != result["score"]["security_score"]
