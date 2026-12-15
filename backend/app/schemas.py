from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    email: EmailStr
    role: str
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class ScanCreate(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    module: str
    code: str
    severity: str
    description: str
    evidence: dict
    confidence: str
    recommendation: str


class ScoreResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    phishing_score: int
    phishing_label: str
    security_score: int | None
    security_label: str
    confidence_level: str
    summary: str


class ScanResponse(BaseModel):
    id: str
    submitted_url_masked: str
    normalized_host: str
    status: str
    error_summary: str | None = None
    technical_details: dict = Field(default_factory=dict)
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    score: ScoreResponse | None = None
    findings: list[FindingResponse] = Field(default_factory=list)
    provider_checks: list[dict] = Field(default_factory=list)
