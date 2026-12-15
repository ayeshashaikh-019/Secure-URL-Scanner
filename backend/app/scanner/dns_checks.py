from __future__ import annotations
import dns.resolver
from app.scanner.url_safety import resolve_public_ips, UnsafeTarget


def inspect_dns(hostname: str, port: int) -> dict:
    result = {"addresses": [], "mx_records": [], "ns_records": [], "status": "available", "notes": []}
    try:
        result["addresses"] = resolve_public_ips(hostname, port, timeout=3.0)
    except UnsafeTarget:
        raise
    except Exception as exc:
        result["status"] = "partial"
        result["notes"].append(f"Address lookup unavailable: {type(exc).__name__}")
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2.0
    resolver.lifetime = 3.0
    for record_type, key in (("MX", "mx_records"), ("NS", "ns_records")):
        try:
            answers = resolver.resolve(hostname, record_type, raise_on_no_answer=False)
            if answers.rrset:
                result[key] = [str(item).rstrip(".") for item in answers][:8]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            result["notes"].append(f"No {record_type} records were returned.")
        except Exception as exc:
            result["notes"].append(f"{record_type} lookup unavailable: {type(exc).__name__}")
    return result
