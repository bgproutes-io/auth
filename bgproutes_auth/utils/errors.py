"""Exceptions shared by the authentication client and Data API wrappers."""


class BGPAPIError(Exception):
    """Base class for bgproutes.io client errors."""


class OAuthError(BGPAPIError):
    """OAuth sign-in, storage or authorization failed."""
