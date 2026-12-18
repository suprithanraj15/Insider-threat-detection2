
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import jwt
import psycopg
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from psycopg.rows import dict_row


# --------------------------------------------------
# Environment and database configuration
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

DB_CONFIG = {
    "host": os.environ["DB_HOST"],
    "port": int(os.environ["DB_PORT"]),
    "dbname": os.environ["DB_NAME"],
    "user": os.environ["DB_USER"],
    "password": os.environ["DB_PASSWORD"],
    "connect_timeout": 5,
}

JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

if len(JWT_SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError(
        "JWT_SECRET_KEY must contain at least 32 bytes. "
        "Configure it in the project .env file."
    )


# --------------------------------------------------
# Router and security
# --------------------------------------------------

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

bearer_scheme = HTTPBearer(auto_error=False)


# --------------------------------------------------
# Request model
# --------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


# --------------------------------------------------
# Database helper
# --------------------------------------------------

def get_db_connection():
    return psycopg.connect(
        **DB_CONFIG,
        row_factory=dict_row
    )


# --------------------------------------------------
# JWT helper
# --------------------------------------------------

def create_access_token(user: dict) -> str:
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user["user_id"]),
        "username": user["username"],
        "role": user["role"],
        "iat": now,
        "exp": now + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        ),
    }

    return jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM
    )


# --------------------------------------------------
# Login endpoint
# --------------------------------------------------

@router.post("/login")
def login(request: LoginRequest):

    with get_db_connection() as conn:

        user = conn.execute(
            """
            SELECT
                user_id,
                username,
                email,
                full_name,
                password_hash,
                role,
                employee_id,
                is_active
            FROM app_users
            WHERE username = %s
            """,
            (request.username.strip(),)
        ).fetchone()

        # Use a generic response for invalid credentials.
        if not user or not user["is_active"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password."
            )

        password_matches = bcrypt.checkpw(
            request.password.encode("utf-8"),
            user["password_hash"].encode("utf-8")
        )

        if not password_matches:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password."
            )

        # Update successful login timestamp.
        conn.execute(
            """
            UPDATE app_users
            SET last_login_at = NOW(),
                updated_at = NOW()
            WHERE user_id = %s
            """,
            (user["user_id"],)
        )

        # Record successful login in audit log.
        conn.execute(
            """
            INSERT INTO audit_log (
                user_id,
                action,
                target_type,
                target_id
            )
            VALUES (%s, %s, %s, %s)
            """,
            (
                user["user_id"],
                "LOGIN_SUCCESS",
                "app_users",
                str(user["user_id"])
            )
        )

    access_token = create_access_token(user)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user_id": user["user_id"],
        "username": user["username"],
        "role": user["role"],
        "full_name": user["full_name"],
        "employee_id": user["employee_id"],
    }


# --------------------------------------------------
# Current authenticated user dependency
# --------------------------------------------------

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None:
        raise unauthorized

    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = payload.get("sub")

        if not user_id:
            raise unauthorized

    except (jwt.InvalidTokenError, ValueError, TypeError):
        raise unauthorized

    with get_db_connection() as conn:

        user = conn.execute(
            """
            SELECT
                user_id,
                username,
                email,
                full_name,
                role,
                employee_id,
                monitored_username,
                is_active,
                account_type,
                cert_user_id,
                department,
                job_role
            FROM app_users
            WHERE user_id = %s
            """,
            (user_id,)
        ).fetchone()

    if not user or not user["is_active"]:
        raise unauthorized

    return user


# --------------------------------------------------
# Current user endpoint
# --------------------------------------------------

@router.get("/me")
def get_me(current_user: dict = Depends(get_current_user)):

    return {
        "user_id": current_user["user_id"],
        "username": current_user["username"],
        "email": current_user["email"],
        "full_name": current_user["full_name"],
        "role": current_user["role"],
        "employee_id": current_user["employee_id"],
    }


# --------------------------------------------------
# Role-based access control
# --------------------------------------------------

def require_role(*allowed_roles):

    def role_checker(
        current_user: dict = Depends(get_current_user)
    ):

        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource."
            )

        return current_user

    return role_checker
