from app.db.session import Base, engine, SessionLocal
from app.db.models import User
from app.core.config import settings
from app.core.security import hash_password

Base.metadata.create_all(bind=engine)
db = SessionLocal()
try:
    email = settings.admin_email.lower().strip()
    if not db.query(User).filter(User.email == email).first():
        db.add(User(name="System Administrator", email=email,
                    password_hash=hash_password(settings.admin_password), role="admin"))
        db.commit()
    print("Database tables are ready. Administrator account has been checked.")
finally:
    db.close()
