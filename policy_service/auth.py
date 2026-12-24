import hashlib
from typing import Optional, Dict

def _hash_password(password: str) -> str:
    """تبدیل رمز عبور به هش SHA-256 برای نگهداری امن"""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

# دیتابیس سبک کاربران با دو نقش اصلی (Admin و Viewer)
USERS_DB: Dict[str, Dict[str, str]] = {
    "admin": {
        "password_hash": _hash_password("admin123"),
        "role": "ADMIN"
    },
    "auditor": {
        "password_hash": _hash_password("viewer123"),
        "role": "VIEWER"
    }
}

def authenticate(username: str, password: str) -> Optional[Dict[str, str]]:
    """بررسی نام کاربری و رمز عبور و برگرداندن نقش کاربر"""
    user = USERS_DB.get(username)
    if user and user["password_hash"] == _hash_password(password):
        return {"username": username, "role": user["role"]}
    return None

def has_permission(role: str, action: str) -> bool:
    """کنترل دسترسی بر اساس نقش (RBAC)"""
    permissions = {
        "ADMIN": {"READ", "WRITE_POLICY", "RUN_ENGINE"},
        "VIEWER": {"READ"}
    }
    return action in permissions.get(role, set())