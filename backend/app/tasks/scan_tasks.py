from datetime import datetime, timezone
from app.tasks.celery_app import celery_app
from app.db.session import SessionLocal, engine, Base
from app.db.models import Scan, Finding, Score, ProviderCheck, AuditEvent
from app.scanner.engine import run_scan


@celery_app.task(name="app.tasks.scan_tasks.execute_scan", bind=True, max_retries=0)
def execute_scan(self, scan_id: str, user_id: int, raw_url: str):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == user_id).first()
        if not scan:
            return {"status": "missing"}
        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        db.commit()
        result = run_scan(raw_url)
        for item in result["findings"]:
            db.add(Finding(scan_id=scan.id, **item))
        db.add(Score(scan_id=scan.id, **result["score"]))
        provider = result.get("provider", {})
        db.add(ProviderCheck(scan_id=scan.id, provider_name=provider.get("provider", "none"),
                             status=provider.get("status", "disabled"), result_summary=provider.get("summary", {})))
        scan.normalized_host = result["hostname"]
        http = result.get("http", {})
        scan.technical_details = {
            "ip_addresses": result.get("ip_addresses", []),
            "dns": result.get("dns", {}),
            "tls": result.get("tls", {}),
            "http": {
                "final_host": http.get("final_host"),
                "http_status": http.get("http_status"),
                "headers": http.get("headers", {}),
                "cookie_summary": http.get("cookie_summary", {}),
                "redirect_chain": http.get("redirect_chain", []),
                "error": http.get("error"),
                "response_headers_available": http.get("response_headers_available", False),
            },
            "provider": result.get("provider", {}),
        }
        scan.status = "completed"
        scan.completed_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor_id=user_id, event_type="scan.completed", safe_metadata={"scan_id": scan.id, "finding_count": len(result["findings"])}))
        db.commit()
        return {"status": "completed", "scan_id": scan.id}
    except Exception as exc:
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            # Only short, non-sensitive error messages are persisted.
            message = str(exc) if isinstance(exc, ValueError) else f"Scan failed: {type(exc).__name__}"
            scan.status = "failed"
            scan.error_summary = message[:480]
            scan.completed_at = datetime.now(timezone.utc)
            db.add(AuditEvent(actor_id=user_id, event_type="scan.failed", safe_metadata={"scan_id": scan.id, "error_type": type(exc).__name__}))
            db.commit()
        return {"status": "failed", "scan_id": scan_id}
    finally:
        db.close()
