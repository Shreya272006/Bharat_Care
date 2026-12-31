"""HMAC-SHA256 role token issuance and RBAC enforcement for Bharat Trust Log."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional
from fastapi import Header, HTTPException

VALID_ROLES = {"MAKER", "CHECKER", "ADMIN", "CITIZEN", "AUDITOR"}
_DEV_SECRET = os.getenv("BTL_AUTH_SECRET") or secrets.token_hex(32)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def issue_role_token(actor_id: str, role: str, ttl_seconds: int = 86400) -> str:
    """Issue a signed HMAC-SHA256 role token."""
    role_up = role.upper()
    if role_up not in VALID_ROLES:
        raise ValueError(f"Invalid role: {role}")
    payload = {
        "sub": actor_id,
        "role": role_up,
        "exp": int(time.time()) + ttl_seconds,
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(_DEV_SECRET.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64url_encode(sig)}"


def verify_role_token(token: str) -> Dict[str, Any]:
    """Verify HMAC-SHA256 signature and expiration; raises HTTPException 401 on failure."""
    try:
        body, sig_b64 = token.split(".", 1)
        expected = hmac.new(_DEV_SECRET.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
        provided = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected, provided):
            raise ValueError("Signature mismatch")
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired X-BTL-Token")


def require_roles(*allowed_roles: str):
    """FastAPI dependency enforcing allowed roles when X-BTL-Token is sent (or always when BTL_STRICT_AUTH=1)."""

    def _checker(x_btl_token: Optional[str] = Header(default=None, alias="X-BTL-Token")):
        if not x_btl_token:
            if os.getenv("BTL_STRICT_AUTH") == "1":
                raise HTTPException(status_code=401, detail="Missing X-BTL-Token")
            return None
        claims = verify_role_token(x_btl_token)
        if claims.get("role") not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{claims.get('role')}' is not authorized; requires {list(allowed_roles)}",
            )
        return claims

    return _checker
