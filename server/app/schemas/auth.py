"""Authentication and user profile schemas."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.schemas.common import StrictBaseModel, normalize_single_line


class LoginRequest(StrictBaseModel):
    """Human user login payload."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("username", mode="before")
    @classmethod
    def _clean_username(cls, value: Any) -> Any:
        return normalize_single_line(value)


class TokenResponse(StrictBaseModel):
    """JWT access token response."""

    mfa_required: Literal[False] = False
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_at: str
    user: UserProfile


class UserProfile(StrictBaseModel):
    """Authenticated user profile."""

    id: UUID
    username: str
    email: str
    role: Literal["admin", "approver", "operator", "viewer"]
    is_active: bool
    mfa_enabled: bool = False


class MfaChallengeResponse(StrictBaseModel):
    """Pre-authentication MFA TOTP challenge returned on login when MFA is active."""

    mfa_required: Literal[True] = True
    challenge_token: str
    challenge_expires_at: str
    username: str


class MfaVerifyRequest(StrictBaseModel):
    """Pre-authentication MFA verification payload (TOTP 6-digit or recovery code)."""

    challenge_token: str = Field(min_length=16, max_length=256)
    code: str = Field(min_length=6, max_length=32)

    @field_validator("challenge_token", "code", mode="before")
    @classmethod
    def _clean_mfa_fields(cls, value: Any) -> Any:
        return normalize_single_line(value)


class MfaEnrollResponse(StrictBaseModel):
    """Pending TOTP enrollment provisioning bundle."""

    secret_b32: str
    otpauth_uri: str
    issuer: str = "HostGrid"
    digits: int = 6
    period_sec: int = 30


class MfaCodeRequest(StrictBaseModel):
    """Single 6-digit TOTP confirmation code."""

    code: str = Field(min_length=6, max_length=12)

    @field_validator("code", mode="before")
    @classmethod
    def _clean_code(cls, value: Any) -> Any:
        return normalize_single_line(value)


class MfaConfirmResponse(StrictBaseModel):
    """Outcome of activating MFA TOTP with one-time recovery codes."""

    mfa_enabled: Literal[True] = True
    recovery_codes: list[str]
    session: TokenResponse


class MfaDisableRequest(StrictBaseModel):
    """Step-up request to disable own MFA TOTP requiring password and valid code."""

    current_password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=32)

    @field_validator("code", mode="before")
    @classmethod
    def _clean_disable_code(cls, value: Any) -> Any:
        return normalize_single_line(value)


def _validate_stig_password(value: str) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Password cannot contain ASCII control characters.")
    return value


class UserCreateRequest(StrictBaseModel):
    """Admin-only user provisioning payload (SPEC.md 1.2, STIG V6R5 >= 15 chars)."""

    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(min_length=5, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=15, max_length=256)
    role: Literal["admin", "approver", "operator", "viewer"] = "viewer"

    @field_validator("username", "email", mode="before")
    @classmethod
    def _clean_user_fields(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("password")
    @classmethod
    def _check_password(cls, value: str) -> str:
        return _validate_stig_password(value)


class UserUpdateRequest(StrictBaseModel):
    """Admin-only user role, status, or lockout reset update payload."""

    role: Literal["admin", "approver", "operator", "viewer"] | None = None
    is_active: bool | None = None
    unlock: bool = False


class LogoutResponse(StrictBaseModel):
    """Session revocation confirmation payload."""

    status: Literal["logged_out"] = "logged_out"
    revoked_at: str


class ChangePasswordRequest(StrictBaseModel):
    """Authenticated user self-service password rotation payload (STIG V6R5 >= 15 chars)."""

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=15, max_length=256)

    @field_validator("new_password")
    @classmethod
    def _check_new_password(cls, value: str) -> str:
        return _validate_stig_password(value)


class AdminResetPasswordRequest(StrictBaseModel):
    """Admin-only password reset payload (STIG V6R5 >= 15 chars)."""

    new_password: str = Field(min_length=15, max_length=256)

    @field_validator("new_password")
    @classmethod
    def _check_reset_password(cls, value: str) -> str:
        return _validate_stig_password(value)
