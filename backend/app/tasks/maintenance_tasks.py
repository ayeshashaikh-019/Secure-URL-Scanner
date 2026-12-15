from datetime import datetime, timedelta, timezone
from app.tasks.celery_app import celery_app
from app.db.session import SessionLocal
from app.db.models import Scan, AuditEvent
from app.core.config import settings


@celery_app.task(name="app.tasks.maintenance_tasks.cleanup_expired_data")
def cleanup_expired_data():
    """Apply configured history retention for scan reports and old audit events."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, settings.retention_days))
    db = SessionLocal()
    try:
        removed_scans = db.query(Scan).filter(Scan.created_at < cutoff).delete(synchronize_session=False)
        audit_cutoff = datetime.now(timezone.utc) - timedelta(days=max(90, settings.retention_days * 3))
        removed_events = db.query(AuditEvent).filter(AuditEvent.created_at < audit_cutoff).delete(synchronize_session=False)
        db.commit()
        return {"deleted_scans": removed_scans, "deleted_audit_events": removed_events}
    finally:
        db.close()
