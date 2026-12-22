"""Register, login and logout. Passwords are hashed with scrypt; only token hashes are stored."""
import hashlib, hmac, os, secrets, time
import pymysql
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from db import query

router = APIRouter(prefix="/auth", tags=["auth"])
attempts = {}  # key -> recent request times (resets on restart)


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=30, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=8, max_length=128)


def allow(key, limit):
    now = time.monotonic()
    recent = [t for t in attempts.get(key, []) if now - t < 60]
    if len(recent) >= limit:
        raise HTTPException(429, "Too many requests. Wait a minute and try again.")
    attempts[key] = recent + [now]


def rate_limit(request: Request):
    allow(request.client.host, 10)


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


def check_password(password, stored):
    salt = bytes.fromhex(stored.split(":")[0])
    return hmac.compare_digest(hash_password(password, salt), stored)


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def bearer(authorization: str = Header("")):
    kind, _, token = authorization.partition(" ")
    if kind.lower() != "bearer" or not token:
        raise HTTPException(401, "Please log in.")
    return token


def current_user(token: str = Depends(bearer)):
    rows = query("SELECT u.user_id, u.username FROM sessions s JOIN users u ON u.user_id=s.user_id "
                 "WHERE s.token_hash=%s AND s.expires_at > NOW()", (token_hash(token),))
    if not rows:
        raise HTTPException(401, "Your session has ended. Please log in again.")
    allow(rows[0]["user_id"], 120)
    return rows[0]


@router.post("/register", status_code=201, dependencies=[Depends(rate_limit)])
def register(body: Credentials):
    try:
        query("INSERT INTO users (username, password_hash) VALUES (%s,%s)",
              (body.username.lower(), hash_password(body.password)))
    except pymysql.IntegrityError:
        raise HTTPException(409, "That username is taken.")
    return {"message": "Account created. You can log in now."}


@router.post("/login", dependencies=[Depends(rate_limit)])
def login(body: Credentials):
    rows = query("SELECT user_id, password_hash FROM users WHERE username=%s", (body.username.lower(),))
    if not rows or not check_password(body.password, rows[0]["password_hash"]):
        raise HTTPException(401, "Wrong username or password.")
    token = secrets.token_urlsafe(32)
    query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s,%s,NOW() + INTERVAL 7 DAY)",
          (token_hash(token), rows[0]["user_id"]))
    return {"token": token, "username": body.username.lower()}


@router.get("/me")
def me(user=Depends(current_user)):
    return {"username": user["username"]}


@router.post("/logout")
def logout(token: str = Depends(bearer)):
    query("DELETE FROM sessions WHERE token_hash=%s", (token_hash(token),))
    return {"message": "Logged out."}
