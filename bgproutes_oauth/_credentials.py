"""One OAuth session per issuer and Data API origin in the OS credential store."""

import hashlib
import json
import re
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from functools import cached_property
from pathlib import Path

from .utils.config import config, origin
from .utils.errors import OAuthError


@dataclass(frozen=True)
class Credentials:
    client_id: str = field(repr=False)
    access_token: str = field(repr=False)
    refresh_token: str | None = field(repr=False)
    expires_at: int
    # Device logins share a public client ID. Distinguish account switches from refreshes.
    login_id: str | None = field(default=None, repr=False)
    service_tokens: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if not (
            isinstance(self.client_id, str)
            and self.client_id
            and isinstance(self.access_token, str)
            and re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", self.access_token)
            and (
                self.refresh_token is None
                or (isinstance(self.refresh_token, str) and self.refresh_token)
            )
            and type(self.expires_at) is int
            and isinstance(self.service_tokens, dict)
            and (self.login_id is None or isinstance(self.login_id, str))
        ):
            raise OAuthError("Invalid OAuth credentials. Run 'bgproutes login' again.")

        # Each authorized API has its own token. Never allow one bearer at two origins.
        seen = {self.access_token}
        for name, entry in self.service_tokens.items():
            if (
                name not in config.services
                or not isinstance(entry, dict)
                or set(entry) != {"resource", "access_token"}
                or not isinstance(entry["access_token"], str)
                or not re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", entry["access_token"])
                or entry["access_token"] in seen
                or origin(entry["resource"]) != entry["resource"]
            ):
                raise OAuthError("Invalid OAuth service credentials.")
            seen.add(entry["access_token"])

    @property
    def resources(self):
        return {name: entry["resource"] for name, entry in self.service_tokens.items()}

    @property
    def expiring(self):
        return self.expires_at <= time.time() + config.BGP_OAUTH_REFRESH_MARGIN


class _NoDesktopKeyring(OAuthError):
    pass


def _native_keyring():
    # A ChainerBackend can silently fall back to a third-party plaintext file.
    import keyring
    from keyring.backends.chainer import ChainerBackend

    selected = keyring.get_keyring()
    candidates = selected.backends if isinstance(selected, ChainerBackend) else [selected]
    for backend in candidates:
        if type(backend).__module__ in {
            "keyring.backends.macOS",
            "keyring.backends.Windows",
            "keyring.backends.SecretService",
            "keyring.backends.libsecret",
            "keyring.backends.kwallet",
        }:
            return backend
    raise _NoDesktopKeyring(
        "No supported OS keyring. Enable a credential store or use BGP_API_KEY."
    )


class CredentialStore:
    def __init__(self, issuer: str, resource: str):
        identity = hashlib.sha256(f"{issuer}\n{resource}".encode()).hexdigest()
        self.service = f"{config.OAUTH_KEYRING_SERVICE}-{identity}"

    @contextmanager
    def locked(self):
        """Serialize rotating refresh tokens across threads and Python processes."""
        from filelock import FileLock, Timeout
        from platformdirs import user_cache_dir

        try:
            directory = Path(user_cache_dir(config.OAUTH_KEYRING_SERVICE))
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            with FileLock(
                directory / (self.service + ".lock"), timeout=config.BGP_OAUTH_LOCK_TIMEOUT
            ):
                yield
        except Timeout:
            raise OAuthError("Another process is updating the login. Try again.") from None

    @cached_property
    def _backend(self):
        try:
            return _native_keyring()
        except _NoDesktopKeyring:
            if sys.platform != "linux":
                raise
        from ._linux_keyring import LinuxKeyring

        try:
            return LinuxKeyring()
        except (OSError, AttributeError):
            raise OAuthError(
                "The Linux kernel keyring is unavailable. Use an OS keyring or BGP_API_KEY."
            ) from None

    def _keyring(self, method, *args):
        try:
            return getattr(self._backend, method)(self.service, config.OAUTH_KEYRING_USER, *args)
        except OAuthError:
            raise
        except Exception:  # noqa: BLE001
            # Backends can include secrets in exception messages.
            raise OAuthError(
                "Cannot access the OS keyring. Unlock it or use BGP_API_KEY."
            ) from None

    def check_available(self):
        # A new login must be able to replace a damaged entry.
        self._keyring("get_password")

    def load(self) -> Credentials | None:
        value = self._keyring("get_password")
        if value is None:
            return None
        try:
            return Credentials(**json.loads(value))
        except (ValueError, TypeError):
            raise OAuthError("Invalid saved credentials. Run 'bgproutes login' again.") from None

    def save(self, credentials: Credentials):
        values = asdict(credentials)
        if not credentials.service_tokens:
            # Older versions of pybgproutesapi can still read a Data-only login.
            del values["service_tokens"]
        self._keyring("set_password", json.dumps(values))

    def delete(self):
        self._keyring("delete_password")
