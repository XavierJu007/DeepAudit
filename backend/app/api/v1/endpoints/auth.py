import asyncio
from collections import OrderedDict, deque
from datetime import timedelta
from math import ceil
from threading import Lock
from time import monotonic
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr, field_validator
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core import security
from app.core.config import settings
from app.db.session import get_db
from app.models.user import User
from app.schemas.token import Token
from app.schemas.user import User as UserSchema
from app.schemas.user import _validate_password, normalize_username
from app.services.audit_log_service import record_audit_event

router = APIRouter()

if TYPE_CHECKING:
    _OptionalRequest = Request | None
else:
    _OptionalRequest = Request

_login_attempts: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
_ip_login_attempts: OrderedDict[str, deque[float]] = OrderedDict()
_login_attempts_lock = Lock()
_MAX_RATE_LIMIT_BUCKETS = 10_000
_MAX_IDENTIFIER_KEY_LEN = 256


def reset_login_rate_limiter() -> None:
    with _login_attempts_lock:
        _login_attempts.clear()
        _ip_login_attempts.clear()


def _limit_login(client_ip: str, email: str) -> None:
    norm_ip = (client_ip or "unknown")[:128]
    norm_id = email.strip().casefold()[:_MAX_IDENTIFIER_KEY_LEN]
    key = (norm_ip, norm_id)
    ip_limit = max(settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS * 5, 20)
    with _login_attempts_lock:
        now = monotonic()
        cutoff = now - settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS
        # Evict expired buckets from both maps
        while _login_attempts and next(iter(_login_attempts.values()))[-1] <= cutoff:
            _login_attempts.popitem(last=False)
        while _ip_login_attempts and next(iter(_ip_login_attempts.values()))[-1] <= cutoff:
            _ip_login_attempts.popitem(last=False)

        ip_attempts = _ip_login_attempts.get(norm_ip)
        if ip_attempts is not None:
            while ip_attempts and ip_attempts[0] <= cutoff:
                ip_attempts.popleft()
            if len(ip_attempts) >= ip_limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="登录尝试过于频繁，请稍后重试",
                    headers={"Retry-After": str(ceil(ip_attempts[0] - cutoff))},
                )

        attempts = _login_attempts.get(key)
        if attempts is not None:
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            if len(attempts) >= settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="登录尝试过于频繁，请稍后重试",
                    headers={"Retry-After": str(ceil(attempts[0] - cutoff))},
                )
        else:
            if len(_login_attempts) >= _MAX_RATE_LIMIT_BUCKETS:
                _login_attempts.popitem(last=False)
            attempts = deque()
            _login_attempts[key] = attempts

        if ip_attempts is None:
            if len(_ip_login_attempts) >= _MAX_RATE_LIMIT_BUCKETS:
                _ip_login_attempts.popitem(last=False)
            ip_attempts = deque()
            _ip_login_attempts[norm_ip] = ip_attempts

        attempts.append(now)
        _login_attempts.move_to_end(key)
        ip_attempts.append(now)
        _ip_login_attempts.move_to_end(norm_ip)


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    username: str | None = None

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str | None) -> str | None:
        return normalize_username(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password(value, minimum=6)


@router.post("/login", response_model=Token)
async def login(
    db: AsyncSession = Depends(get_db),
    form_data: OAuth2PasswordRequestForm = Depends(),
    request: _OptionalRequest = None,
) -> Any:
    """
    OAuth2 compatible token login, get an access token for future requests.
    Username field accepts an email address or username.
    """
    client_ip = request.client.host if request is not None and request.client else "unknown"
    audit_ip = None if client_ip == "unknown" else client_ip
    _limit_login(client_ip, form_data.username)
    identifier = form_data.username.strip().lower()
    result = await db.execute(
        select(User).where(
            or_(
                func.lower(User.email) == identifier,
                func.lower(User.username) == identifier,
            )
        )
    )
    user = result.scalars().first()

    if not user or not await asyncio.to_thread(
        security.verify_password, form_data.password, user.hashed_password
    ):
        await record_audit_event(
            db,
            action="auth.login",
            resource_type="user",
            resource_id=user.id if user else None,
            actor=user,
            actor_email=user.email if user else (identifier[:255] or None),
            status="failure",
            ip_address=audit_ip,
            summary="登录失败：账号或密码错误",
            details={"reason": "invalid_credentials"},
            commit=False,
        )
        await db.commit()
        raise HTTPException(status_code=400, detail="邮箱或密码错误")
    elif not user.is_active:
        await record_audit_event(
            db,
            action="auth.login",
            resource_type="user",
            resource_id=user.id,
            actor=user,
            actor_email=user.email,
            status="failure",
            ip_address=audit_ip,
            summary="登录失败：用户已被禁用",
            details={"reason": "account_disabled"},
            commit=False,
        )
        await db.commit()
        raise HTTPException(status_code=400, detail="用户已被禁用")

    await record_audit_event(
        db,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        actor=user,
        actor_email=user.email,
        status="success",
        ip_address=audit_ip,
        summary="用户登录成功",
        commit=False,
    )
    await db.commit()

    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return {
        "access_token": security.create_access_token(
            user.id, expires_delta=access_token_expires, token_version=user.token_version
        ),
        "token_type": "bearer",
    }


@router.post("/register", response_model=UserSchema)
async def register(
    *,
    db: AsyncSession = Depends(get_db),
    user_in: RegisterRequest,
) -> Any:
    """
    Register a new user.
    """
    if not settings.PUBLIC_REGISTRATION_ENABLED:
        raise HTTPException(status_code=403, detail="公开注册已关闭，请联系管理员创建账户")
    # Check if user already exists
    result = await db.execute(select(User).where(func.lower(User.email) == user_in.email.lower()))
    existing_user = result.scalars().first()
    if existing_user:
        raise HTTPException(
            status_code=400,
            detail="该邮箱已被注册",
        )
    if user_in.username is not None:
        username_result = await db.execute(
            select(User.id).where(func.lower(User.username) == user_in.username.lower())
        )
        if username_result.scalars().first():
            raise HTTPException(
                status_code=400,
                detail="该用户名已被使用",
            )

    # Create new user
    db_user = User(
        email=user_in.email,
        username=user_in.username,
        hashed_password=await asyncio.to_thread(security.get_password_hash, user_in.password),
        full_name=user_in.full_name,
        is_active=True,
        is_superuser=False,
        role="member",
    )
    db.add(db_user)
    try:
        await db.flush()
        await record_audit_event(
            db,
            action="auth.register",
            resource_type="user",
            resource_id=db_user.id,
            actor=db_user,
            actor_email=db_user.email,
            status="success",
            summary=f"新用户注册: {db_user.email}",
            details={"username": db_user.username} if db_user.username else None,
            commit=False,
        )
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=400, detail="该邮箱或用户名已被注册") from None
    await db.refresh(db_user)
    return db_user
