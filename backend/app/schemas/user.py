import re

from pydantic import BaseModel, ConfigDict, EmailStr, field_validator

from app.core.permissions import SystemRole

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def normalize_username(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if not USERNAME_PATTERN.match(cleaned):
        raise ValueError("用户名需为 3-32 位字母、数字、下划线、点或连字符")
    return cleaned


class _UserCommonBase(BaseModel):
    email: EmailStr | None = None
    username: str | None = None
    is_active: bool | None = True
    full_name: str | None = None
    phone: str | None = None
    avatar_url: str | None = None
    github_username: str | None = None
    gitlab_username: str | None = None


class UserBase(_UserCommonBase):
    is_superuser: bool = False
    role: SystemRole = "member"


def _validate_password(password: str, minimum: int) -> str:
    if len(password.strip()) < minimum or len(password.encode("utf-8")) > 72:
        raise ValueError(f"密码至少需要 {minimum} 个非空白字符，且不能超过 72 个 UTF-8 字节")
    return password


class UserCreate(_UserCommonBase):
    email: EmailStr
    password: str
    full_name: str
    role: SystemRole | None = None
    is_superuser: bool | None = None

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str | None) -> str | None:
        return normalize_username(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password(value, minimum=6)


class UserUpdate(_UserCommonBase):
    role: SystemRole | None = None
    is_superuser: bool | None = None
    is_active: bool | None = None
    password: str | None = None
    current_password: str | None = None

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str | None) -> str | None:
        return normalize_username(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str | None) -> str | None:
        return _validate_password(value, minimum=1) if value is not None else None


class UserInDBBase(UserBase):
    model_config = ConfigDict(from_attributes=True)

    id: str
    created_at: object | None = None
    updated_at: object | None = None


class User(UserInDBBase):
    pass


class UserListResponse(BaseModel):
    users: list[User]
    total: int
    skip: int
    limit: int
