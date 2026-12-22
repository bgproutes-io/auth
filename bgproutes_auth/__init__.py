"""Local OAuth login and per-service sessions for bgproutes.io."""

from ._credentials import RateLimits
from .oauth import DevicePrompt, LoginStatus, auto_login, login, logout, status, status_details
from .session import get_session
from .utils.errors import BGPAPIError, OAuthError

__all__ = [
    "BGPAPIError",
    "DevicePrompt",
    "LoginStatus",
    "OAuthError",
    "RateLimits",
    "auto_login",
    "get_session",
    "login",
    "logout",
    "status",
    "status_details",
]
