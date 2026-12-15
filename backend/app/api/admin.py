from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.db.session import get_db
from app.db.models import Scan, User, AuditEvent
from app.api.deps import require_admin
from app.core.config import settings

router = APIRouter(prefix="/api/admin", tags=["Administration"])


@router.get("/overview")
def overview(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    since = datetime.now(timezone.utc) - timedelta(days=7)
    return {
        "total_users": db.query(func.count(User.id)).scalar() or 0,
        "total_scans": db.query(func.count(Scan.id)).scalar() or 0,
        "scans_last_7_days": db.query(func.count(Scan.id)).filter(Scan.created_at >= since).scalar() or 0,
        "queued_scans": db.query(func.count(Scan.id)).filter(Scan.status == "queued").scalar() or 0,
        "running_scans": db.query(func.count(Scan.id)).filter(Scan.status == "running").scalar() or 0,
        "failed_scans": db.query(func.count(Scan.id)).filter(Scan.status == "failed").scalar() or 0,
        "max_scans_per_hour": settings.max_scans_per_hour,
        "scan_timeout_seconds": settings.scan_timeout_seconds,
        "retention_days": settings.retention_days,
        "threat_intel_provider": settings.threat_intel_provider,
    }


@router.get("/recent-scans")
def recent_scans(limit: int = 25, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    limit = max(1, min(limit, 100))
    rows = db.query(Scan, User.email).join(User, User.id == Scan.user_id).order_by(Scan.created_at.desc()).limit(limit).all()
    return [{"id": scan.id, "email": email, "host": scan.normalized_host, "status": scan.status,
             "created_at": scan.created_at} for scan, email in rows]
