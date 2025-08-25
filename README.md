# ===============================
# app/core/config.py
# ===============================
from pydantic import BaseSettings
from sqlmodel import create_engine

class Settings(BaseSettings):
    PROJECT_NAME: str = "Institutional Finance Backend"
    DATABASE_URL: str = "sqlite:///./finance.db"
    JWT_SECRET: str = "supersecurekey"

    @property
    def engine(self):
        return create_engine(self.DATABASE_URL, echo=True)

settings = Settings()


# ===============================
# app/core/security.py
# ===============================
from jose import jwt
from passlib.context import CryptContext
from datetime import datetime, timedelta

SECRET_KEY = "supersecurekey"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, exp: int = ACCESS_TOKEN_EXPIRE_MINUTES):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=exp)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


# ===============================
# app/models/user.py
# ===============================
from sqlmodel import SQLModel, Field
from typing import Optional

class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    email: str
    hashed_password: str
    role: str


# ===============================
# app/models/account.py
# ===============================
from sqlmodel import SQLModel, Field
from typing import Optional

class Account(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    type: str
    currency: str
    balance: float = 0.0


# ===============================
# app/models/transaction.py
# ===============================
from sqlmodel import SQLModel, Field
from typing import Optional
from datetime import datetime

class Transaction(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    description: str
    status: str = "pending"
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# ===============================
# app/api/endpoints/auth.py
# ===============================
from fastapi import APIRouter, HTTPException
from sqlmodel import Session, select
from app.models.user import User
from app.core.security import verify_password, create_access_token, get_password_hash
from app.core.config import settings

auth_router = APIRouter()

@auth_router.post("/login")
def login(email: str, password: str):
    with Session(settings.engine) as session:
        statement = select(User).where(User.email == email)
        user = session.exec(statement).first()
        if not user or not verify_password(password, user.hashed_password):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        token = create_access_token({"sub": str(user.id)})
        return {"access_token": token, "token_type": "bearer"}

@auth_router.post("/register")
def register(email: str, password: str, role: str = "user"):
    hashed_password = get_password_hash(password)
    user = User(email=email, hashed_password=hashed_password, role=role)
    with Session(settings.engine) as session:
        session.add(user)
        session.commit()
        session.refresh(user)
        return {"id": user.id, "email": user.email}


# ===============================
# app/api/routes.py
# ===============================
from fastapi import APIRouter
from app.api.endpoints.auth import auth_router

api_router = APIRouter()
api_router.include_router(auth_router, prefix="/auth", tags=["auth"])
# Add other routers for accounts, transactions as needed


# ===============================
# app/main.py
# ===============================
from fastapi import FastAPI
from sqlmodel import SQLModel
from app.api.routes import api_router
from app.core.config import settings

app = FastAPI(title=settings.PROJECT_NAME)

app.include_router(api_router, prefix="/api/v1")

@app.on_event("startup")
def on_startup():
    SQLModel.metadata.create_all(settings.engine)
