from __future__ import annotations
import base64
import httpx
from app.core.config import settings


def lookup_reputation(url: str) -> dict:
    provider = settings.threat_intel_provider.lower()
    if provider == "none" or not provider:
        return {"provider": "none", "status": "disabled", "summary": {"message": "No external reputation provider is configured."}, "risk_points": 0}
    if provider != "virustotal" or not settings.virustotal_api_key:
        return {"provider": provider, "status": "not_configured", "summary": {"message": "Provider key or supported provider is not configured."}, "risk_points": 0}
    # VirusTotal's URL lookup endpoint uses a URL-safe base64 identifier. This
    # lookup shares the submitted URL with VirusTotal; the UI and README disclose it.
    identifier = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = httpx.get(f"https://www.virustotal.com/api/v3/urls/{identifier}",
                             headers={"x-apikey": settings.virustotal_api_key}, timeout=6.0,
                             follow_redirects=False, trust_env=False)
        if response.status_code == 404:
            return {"provider": "VirusTotal", "status": "not_found", "summary": {"message": "No URL report was found."}, "risk_points": 0}
        response.raise_for_status()
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(value) for value in stats.values() if isinstance(value, (int, float)))
        points = 40 if malicious >= 3 else 30 if malicious else 12 if suspicious else 0
        return {"provider": "VirusTotal", "status": "success",
                "summary": {"malicious": malicious, "suspicious": suspicious, "total_engines": total},
                "risk_points": points}
    except Exception as exc:
        return {"provider": "VirusTotal", "status": "unavailable",
                "summary": {"message": f"Provider lookup unavailable: {type(exc).__name__}"}, "risk_points": 0}
