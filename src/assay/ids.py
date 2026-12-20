"""ID 与 API Key 生成。"""

from __future__ import annotations

import hashlib
import secrets

KEY_PREFIX_LEN = 11  # "ak_" + 8 hex


def new_id(prefix: str, nbytes: int = 8) -> str:
    return f"{prefix}_{secrets.token_hex(nbytes)}"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str]:
    """返回 (key_id, plaintext_token)，token 形如 ``ak_<8hex>.<32hex>``。"""
    kid = secrets.token_hex(4)
    secret = secrets.token_hex(16)
    return f"k_{kid}", f"ak_{kid}.{secret}"


def generate_admin_token() -> str:
    return "ak_admin." + secrets.token_hex(20)
