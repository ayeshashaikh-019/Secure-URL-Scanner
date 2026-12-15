from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.core.security import hash_password
from app.db.session import Base, engine, SessionLocal
from app.db.models import User
from app.api.auth import router as auth_router
from app.api.scans import router as scans_router
from app.api.admin import router as admin_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        email = settings.admin_email.lower().strip()
        if not db.query(User).filter(User.email == email).first():
            admin = User(name="System Administrator", email=email,
                         password_hash=hash_password(settings.admin_password), role="admin")
            db.add(admin)
            db.commit()
    finally:
        db.close()
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", description="Explainable phishing risk and website security scanner", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
                   allow_methods=["GET", "POST", "DELETE", "OPTIONS"], allow_headers=["Authorization", "Content-Type"])
app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(admin_router)


@app.get("/api/health", tags=["System"])
def health():
    return {"status": "ok", "service": "secure-url-scanner-api", "version": app.version}


@app.get("/api/config/public", tags=["System"])
def public_config():
    provider = settings.threat_intel_provider.lower()
    enabled = provider == "virustotal" and bool(settings.virustotal_api_key)
    return {"threat_intel_enabled": enabled,
            "provider_name": "VirusTotal" if enabled else None,
            "external_lookup_notice": "When enabled, submitted URLs are shared with the configured reputation provider." if enabled else None}


@app.get("/", include_in_schema=False)
def root():
    return {"message": "Secure URL Scanner API", "docs": "/docs", "health": "/api/health"}
