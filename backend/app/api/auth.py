from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.db.models import User, AuditEvent
from app.schemas import RegisterRequest, LoginRequest, AuthResponse, UserResponse
from app.api.deps import get_current_user
from app.core.security import hash_password, verify_password, create_access_token

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=AuthResponse, status_code=201)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    if not any(char.isalpha() for char in payload.password) or not any(char.isdigit() for char in payload.password):
        raise HTTPException(status_code=422, detail="Use a password with at least one letter and one number.")
    user = User(name=payload.name.strip(), email=email, password_hash=hash_password(payload.password), role="user")
    db.add(user)
    db.flush()
    db.add(AuditEvent(actor_id=user.id, event_type="account.created", safe_metadata={}))
    db.commit()
    db.refresh(user)
    return AuthResponse(access_token=create_access_token(str(user.id), user.role), user=UserResponse.model_validate(user))


@router.post("/login", response_model=AuthResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Email or password is incorrect.")
    db.add(AuditEvent(actor_id=user.id, event_type="account.login", safe_metadata={}))
    db.commit()
    return AuthResponse(access_token=create_access_token(str(user.id), user.role), user=UserResponse.model_validate(user))


@router.get("/me", response_model=UserResponse)
def me(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return UserResponse.model_validate(user)
