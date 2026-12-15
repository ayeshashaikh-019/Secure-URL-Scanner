from datetime import datetime, timedelta, timezone
from io import BytesIO
from urllib.parse import urlsplit
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session, selectinload
from sqlalchemy import desc
from app.db.session import get_db
from app.db.models import Scan, User, AuditEvent
from app.schemas import ScanCreate, ScanResponse, FindingResponse, ScoreResponse
from app.api.deps import get_current_user
from app.scanner.url_safety import normalize_url, mask_url, UnsafeTarget
from app.tasks.scan_tasks import execute_scan
from app.services.report import create_pdf_report

router = APIRouter(prefix="/api/scans", tags=["Scans"])


def to_response(scan: Scan) -> ScanResponse:
    return ScanResponse(
        id=scan.id, submitted_url_masked=scan.submitted_url_masked, normalized_host=scan.normalized_host,
        status=scan.status, error_summary=scan.error_summary, technical_details=scan.technical_details or {}, created_at=scan.created_at,
        started_at=scan.started_at, completed_at=scan.completed_at,
        score=ScoreResponse.model_validate(scan.score) if scan.score else None,
        findings=[FindingResponse.model_validate(item) for item in scan.findings],
        provider_checks=[{"provider_name": x.provider_name, "status": x.status,
                          "checked_at": x.checked_at, "result_summary": x.result_summary} for x in scan.provider_checks]
    )


@router.post("", response_model=ScanResponse, status_code=202)
def create_scan(payload: ScanCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    try:
        normalized = normalize_url(payload.url)
    except UnsafeTarget as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    parsed = urlsplit(normalized)
    hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    recent_count = db.query(Scan).filter(Scan.user_id == user.id, Scan.created_at >= hour_ago).count()
    from app.core.config import settings
    if recent_count >= settings.max_scans_per_hour and user.role != "admin":
        raise HTTPException(status_code=429, detail=f"Hourly scan limit reached ({settings.max_scans_per_hour}). Try again later.")
    scan = Scan(user_id=user.id, submitted_url_masked=mask_url(normalized), normalized_host=parsed.hostname or "unknown", status="queued")
    db.add(scan)
    db.flush()
    db.add(AuditEvent(actor_id=user.id, event_type="scan.queued", safe_metadata={"scan_id": scan.id, "hostname": parsed.hostname}))
    db.commit()
    db.refresh(scan)
    try:
        execute_scan.delay(scan.id, user.id, normalized)
    except Exception:
        scan.status = "failed"
        scan.error_summary = "The background scan queue is unavailable. Start Redis and the scanner worker, then try again."
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
    return to_response(scan)


@router.get("", response_model=list[ScanResponse])
def list_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scans = (db.query(Scan).options(selectinload(Scan.score), selectinload(Scan.findings), selectinload(Scan.provider_checks))
             .filter(Scan.user_id == user.id).order_by(desc(Scan.created_at)).limit(50).all())
    return [to_response(scan) for scan in scans]


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = (db.query(Scan).options(selectinload(Scan.score), selectinload(Scan.findings), selectinload(Scan.provider_checks))
            .filter(Scan.id == scan_id, Scan.user_id == user.id).first())
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report was not found.")
    return to_response(scan)


@router.get("/{scan_id}/export")
def export_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = (db.query(Scan).options(selectinload(Scan.score), selectinload(Scan.findings), selectinload(Scan.provider_checks))
            .filter(Scan.id == scan_id, Scan.user_id == user.id).first())
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report was not found.")
    if scan.status != "completed":
        raise HTTPException(status_code=409, detail="The scan has not completed yet.")
    file_bytes = create_pdf_report(scan)
    filename = f"secure-url-report-{scan.id[:8]}.pdf"
    return StreamingResponse(BytesIO(file_bytes), media_type="application/pdf",
                             headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report was not found.")
    db.add(AuditEvent(actor_id=user.id, event_type="scan.deleted", safe_metadata={"scan_id": scan.id}))
    db.delete(scan)
    db.commit()
    return None
