import secrets
import time
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import select, delete
from sqlalchemy.orm import Session

from app.config import settings
from app.core.security import (
    request_token, session_digest,
    get_client_ip,
    get_current_admin,
    hash_password,
    login_rate_limiter,
    verify_password,
)
from app.db.database import get_db
from app.db.models import AdminUser, AdminSession, SystemSetting, utcnow
from app.services.audit_service import record_audit

router = APIRouter(prefix="/api/auth", tags=["认证"])


class LoginRequest(BaseModel):
    username: str = "admin"
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str
    confirm_password: str


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> Dict[str, Any]:
    ip = get_client_ip(request)
    login_rate_limiter.check(ip)

    username = (payload.username or "admin").strip()
    user = db.scalar(select(AdminUser).where(AdminUser.username == username))
    if not user or not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(ip)
        record_audit("auth", "管理员登录失败", status="failed", actor=username, ip_address=ip, db=db)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

    login_rate_limiter.reset(ip)
    token = secrets.token_urlsafe(40)
    now = int(time.time())
    # Recheck under SQLite's write lock in case a password reset raced this login.
    verified_hash = user.password_hash
    db.execute(delete(AdminSession).where(AdminSession.expires <= now))
    db.refresh(user)
    if user.password_hash != verified_hash:
        raise HTTPException(401, "密码已更新，请重新登录")
    db.add(AdminSession(digest=session_digest(token), username=user.username, expires=now+settings.session_ttl_hours*3600))
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    record_audit("auth", "管理员登录成功", status="success", actor=user.username, ip_address=ip, db=db)
    return {
        "username": user.username,
        "is_default_password": bool(user.is_default_password),
        "timezone": (db.get(SystemSetting, "timezone") or SystemSetting(value=settings.timezone)).value,
        "version": settings.app_version,
        **({"token": token} if request.headers.get("x-api-client") == "bearer" else {}),
    }


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> Dict[str, Any]:
    db.execute(delete(AdminSession).where(AdminSession.digest == session_digest(request_token(request))))
    db.commit()
    response.delete_cookie(key=settings.cookie_name, path="/")
    return {"ok": True}


@router.get("/me")
def me(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> Dict[str, Any]:
    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="账号不存在")
    tz_row = db.get(SystemSetting, "timezone")
    effective_tz = (tz_row.value.strip() if tz_row and tz_row.value else "") or settings.timezone
    return {
        "username": user.username,
        "is_default_password": bool(user.is_default_password),
        "timezone": effective_tz,
        "version": settings.app_version,
    }


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not payload.new_password or len(payload.new_password.strip()) < 5:
        raise HTTPException(status_code=400, detail="新密码长度至少为 5 位")
    if payload.new_password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="两次输入的新密码不一致")

    user = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not user or not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="当前密码不正确")

    if payload.current_password == payload.new_password:
        raise HTTPException(400, "请使用不同的新密码")
    user.password_hash = hash_password(payload.new_password)
    db.execute(delete(AdminSession).where(AdminSession.username == user.username))
    user.is_default_password = payload.new_password == "admin"
    user.updated_at = utcnow()
    db.commit()

    record_audit(
        "auth",
        "修改管理员密码",
        status="success",
        actor=admin,
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True, "is_default_password": bool(user.is_default_password)}
