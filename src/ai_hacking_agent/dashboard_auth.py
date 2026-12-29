"""Optional password authentication and in-memory sessions for the local dashboard."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from http.cookies import SimpleCookie


class DashboardAuthManager:
    """Password-gated local sessions with CSRF protection and bounded login throttling."""

    def __init__(self, password: str | None = None, role: str = "viewer",
                 session_ttl: int = 8 * 60 * 60, clock=time.time):
        if role not in {"viewer", "operator"}:
            raise ValueError("Dashboard role must be viewer or operator.")
        if isinstance(session_ttl, bool) or not isinstance(session_ttl, int) or not 60 <= session_ttl <= 86400:
            raise ValueError("Session TTL must be between 60 and 86400 seconds.")
        if password is not None and (not isinstance(password, str) or len(password) < 12 or len(password) > 1024):
            raise ValueError("Dashboard password must contain 12 to 1024 characters.")
        self.enabled = password is not None
        self.role = role
        self.session_ttl = session_ttl
        self._clock = clock
        self._lock = threading.RLock()
        self._salt = secrets.token_bytes(16)
        self._password_hash = hashlib.scrypt(password.encode(), salt=self._salt, n=2**14, r=8, p=1) if password else None
        self._sessions: dict[str, dict] = {}
        self._failures: dict[str, list[float]] = {}
        self._blocked_until: dict[str, float] = {}

    @staticmethod
    def _cookie_token(cookie_header: str) -> str | None:
        try:
            cookie = SimpleCookie()
            cookie.load(cookie_header or "")
            morsel = cookie.get("aha_dashboard_session")
            return morsel.value if morsel else None
        except Exception:
            return None

    def login(self, client_id: str, password: str) -> dict | None:
        if not self.enabled or not isinstance(client_id, str) or not isinstance(password, str):
            return None
        now = self._clock()
        with self._lock:
            blocked = self._blocked_until.get(client_id, 0)
            if now < blocked:
                return None
            candidate = hashlib.scrypt(password.encode(), salt=self._salt, n=2**14, r=8, p=1)
            if not hmac.compare_digest(candidate, self._password_hash):
                attempts = [stamp for stamp in self._failures.get(client_id, []) if now - stamp < 60]
                attempts.append(now)
                self._failures[client_id] = attempts[-5:]
                if len(attempts) >= 5:
                    self._blocked_until[client_id] = now + 60
                return None
            self._failures.pop(client_id, None)
            self._blocked_until.pop(client_id, None)
            token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            key = hashlib.sha256(token.encode()).hexdigest()
            self._sessions[key] = {"role": self.role, "csrf_token": csrf, "expires_at": now + self.session_ttl}
            if len(self._sessions) > 256:
                expired = sorted(self._sessions.items(), key=lambda item: item[1]["expires_at"])
                for old_key, _ in expired[:len(self._sessions) - 256]:
                    self._sessions.pop(old_key, None)
            return {"session_id": token, "csrf_token": csrf, "role": self.role}

    def authenticate(self, cookie_header: str) -> dict | None:
        token = self._cookie_token(cookie_header)
        if not token:
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        now = self._clock()
        with self._lock:
            session = self._sessions.get(key)
            if not session:
                return None
            if now >= session["expires_at"]:
                self._sessions.pop(key, None)
                return None
            return {"role": session["role"], "csrf_token": session["csrf_token"],
                    "expires_at": session["expires_at"]}

    def logout(self, cookie_header: str, csrf_token: str) -> bool:
        token = self._cookie_token(cookie_header)
        if not token or not isinstance(csrf_token, str):
            return False
        key = hashlib.sha256(token.encode()).hexdigest()
        with self._lock:
            session = self._sessions.get(key)
            if not session or not hmac.compare_digest(session["csrf_token"], csrf_token):
                return False
            self._sessions.pop(key, None)
            return True

    @staticmethod
    def allows_role(session: dict | None, required: str) -> bool:
        rank = {"viewer": 1, "operator": 2}
        if required not in rank or not isinstance(session, dict):
            return False
        return rank.get(session.get("role"), 0) >= rank[required]
