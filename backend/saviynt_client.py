"""Read-only Saviynt API client. Authenticates and fetches user/account/entitlement data."""

from __future__ import annotations
import os
import httpx
import time
import logging

log = logging.getLogger(__name__)

SAVIYNT_BASE = os.environ.get("SAVIYNT_BASE_URL", "")
SAVIYNT_USER = os.environ.get("SAVIYNT_USERNAME", "")
SAVIYNT_PASS = os.environ.get("SAVIYNT_PASSWORD", "")

# Token cache
_token: str | None = None
_token_expiry: float = 0


async def _get_token(client: httpx.AsyncClient) -> str:
    """Login to Saviynt and cache the bearer token."""
    global _token, _token_expiry

    if _token and time.time() < _token_expiry:
        return _token

    resp = await client.post(
        f"{SAVIYNT_BASE}/ECM/api/login",
        json={"username": SAVIYNT_USER, "password": SAVIYNT_PASS},
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    _token = data.get("access_token") or data.get("token")
    # Refresh 5 min before expiry (default 60 min token)
    _token_expiry = time.time() + 3300
    log.info("Saviynt token obtained successfully")
    return _token


async def _headers(client: httpx.AsyncClient) -> dict:
    token = await _get_token(client)
    return {"Authorization": f"Bearer {token}"}


def _extract_user(data: dict) -> dict | None:
    """Extract user from Saviynt getUser response (handles both dict and list formats)."""
    ud = data.get("userdetails") or data.get("Users") or data.get("users")
    if ud is None:
        return None
    # Single user query returns a flat dict with user fields directly
    if isinstance(ud, dict) and "username" in ud:
        return ud
    # Multiple user query returns a list
    if isinstance(ud, list) and ud:
        return ud[0]
    # Dict keyed by something else
    if isinstance(ud, dict):
        for val in ud.values():
            if isinstance(val, dict):
                return val
    return None


async def search_user(username: str) -> dict | None:
    """Search for a Saviynt user by username. Returns first match or None."""
    async with httpx.AsyncClient(verify=False) as client:
        headers = await _headers(client)
        resp = await client.post(
            f"{SAVIYNT_BASE}/ECM/api/v5/getUser",
            headers=headers,
            json={"username": username, "max": 1},
            timeout=30,
        )
        if resp.status_code != 200:
            log.warning(f"Saviynt getUser failed: {resp.status_code} {resp.text[:200]}")
            return None
        return _extract_user(resp.json())


async def get_user_accounts(username: str) -> list[dict]:
    """Get accounts associated with a Saviynt user."""
    async with httpx.AsyncClient(verify=False) as client:
        headers = await _headers(client)
        # Use /getAccounts (not /getAccountDetails which returns 403)
        resp = await client.post(
            f"{SAVIYNT_BASE}/ECM/api/v5/getAccounts",
            headers=headers,
            json={"username": username, "max": 50},
            timeout=30,
        )
        if resp.status_code != 200:
            log.warning(f"Saviynt getAccounts failed: {resp.status_code}")
            return []
        data = resp.json()
        return (
            data.get("Accountdetails")
            or data.get("accountdetails")
            or data.get("Accounts")
            or data.get("accounts")
            or []
        )


async def get_user_entitlements(username: str) -> list[dict]:
    """Get entitlements for a Saviynt user."""
    async with httpx.AsyncClient(verify=False) as client:
        headers = await _headers(client)
        # Use /getEntitlements (not /getUserEntitlements which returns 403)
        resp = await client.post(
            f"{SAVIYNT_BASE}/ECM/api/v5/getEntitlements",
            headers=headers,
            json={"username": username, "max": 100},
            timeout=30,
        )
        if resp.status_code != 200:
            log.warning(f"Saviynt getEntitlements failed: {resp.status_code}")
            return []
        data = resp.json()
        return (
            data.get("Entitlementdetails")
            or data.get("entitlementdetails")
            or data.get("Entitlements")
            or data.get("entitlements")
            or []
        )


async def get_user_roles(username: str) -> list[dict]:
    """Get SAV roles assigned to a user (embedded in user record)."""
    async with httpx.AsyncClient(verify=False) as client:
        headers = await _headers(client)
        resp = await client.post(
            f"{SAVIYNT_BASE}/ECM/api/v5/getUser",
            headers=headers,
            json={"username": username, "max": 1},
            timeout=30,
        )
        if resp.status_code != 200:
            return []
        user = _extract_user(resp.json())
        if user:
            return user.get("roles", [])
        return []


async def test_connection() -> dict:
    """Test Saviynt connectivity. Returns status info."""
    try:
        async with httpx.AsyncClient(verify=False) as client:
            token = await _get_token(client)
            return {"status": "connected", "token_preview": token[:20] + "..." if token else "none"}
    except Exception as e:
        return {"status": "error", "detail": str(e)}
