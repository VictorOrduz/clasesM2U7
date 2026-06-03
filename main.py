from fastapi import FastAPI, HTTPException, Header
from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel, Field
import secrets

HASH_SCHEME = "argon2"
SECRET_KEY = secrets.token_urlsafe(32)
ALGORITHM = "HS256"
ACCESS_TOKEN = 30

# Modelos de pydantic
class LoginData(BaseModel):
    username: str = Field(examples=["usuario1"])
    password: str = Field(examples=["MiPassword123"])
    
class RegistroData(BaseModel):
    username: str = Field(examples=["usuario1"])
    password: str = Field(examples=["MiPassword123"])
    
app = FastAPI()

pwd_context = CryptContext(schemes=[HASH_SCHEME], deprecated="auto")

usuarios = {}

def hashear_password(password: str) -> str:
    return pwd_context.hash(password)

def verificar_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

    
