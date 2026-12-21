"""Configuration for the local client. Never look for credentials in the working directory."""

import json
import re
import sys
from functools import cache
from pathlib import Path
from urllib.parse import urlsplit

from pybgproutes_utils.config import Config

from .errors import OAuthError


def origin(value: str) -> str:
    """Require one HTTPS origin. Only literal loopback can use plaintext HTTP."""
    if isinstance(value, str):
        value = value.rstrip("/")
        if re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", value):
            url = urlsplit(value)
            try:
                if url.port != 0 and (url.scheme == "https" or url.hostname == "127.0.0.1"):
                    return value
            except ValueError:
                pass
    raise OAuthError("OAuth requires an HTTPS origin without a path, or HTTP on 127.0.0.1.")


@cache
def _installation_defaults():
    """Only trusted, interpreter-local OAuth profiles can change the default origins."""
    for directory in ("bgproutes_oauth", "pybgproutesapi"):
        path = Path(sys.prefix) / "etc" / directory / "oauth.json"
        try:
            settings = json.loads(path.read_text(encoding="utf-8"))
            return {
                "BGP_OAUTH_ISSUER": origin(settings["issuer"]),
                "BGP_API_BASE_URL": origin(settings["api_base_url"]),
                **{
                    name: origin(settings[field])
                    for name, field in (
                        ("BGP_AS_EXPLORER_API_URL", "as_explorer_api_url"),
                        ("BGP_EVENTS_API_URL", "events_api_url"),
                    )
                    if field in settings
                },
            }
        except FileNotFoundError:
            continue
        except (OSError, ValueError, KeyError, TypeError):
            raise OAuthError(f"Cannot read OAuth settings in {path}.") from None
    return {}


class MyConfig(Config):
    """Shared pyutils defaults, installation profile, explicit file, then environment."""

    def __init__(self, config_file=None, *, use_profile=True):
        super().__init__()
        self.BGP_OAUTH_ISSUER = "https://oauth.bgproutes.io"
        self.BGP_API_BASE_URL = "https://api.bgproutes.io"
        self.BGP_AS_EXPLORER_API_URL = "https://as-explorer-api.bgproutes.io"
        self.BGP_EVENTS_API_URL = "https://anomaly-api.bgproutes.io"

        self.BGP_OAUTH_CONNECT_TIMEOUT = 5
        self.BGP_OAUTH_READ_TIMEOUT = 15
        self.BGP_OAUTH_LOGIN_TIMEOUT = 300
        self.BGP_OAUTH_REFRESH_MARGIN = 30
        self.BGP_OAUTH_LOCK_TIMEOUT = 45
        self.BGP_API_TIMEOUT = 300

        if use_profile:
            vars(self).update(_installation_defaults())
        if config_file:
            self._CONFIG_FILE_PATH = config_file
            self._load_from_file(config_file)
        self._load_env_overrides()

        # Stable wire identifiers and storage names preserve existing device grants.
        self.OAUTH_SCOPE = "bgp:read"
        self.OAUTH_DEVICE_CLIENT = "pybgproutesapi"
        self.OAUTH_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
        self.OAUTH_CLIENT_NAME = "bgproutes.io Python client"
        self.OAUTH_DISCOVERY_PATH = "/.well-known/oauth-authorization-server"
        self.OAUTH_DEVICE_PATH = "/device"
        self.OAUTH_POLL_INTERVAL = 5
        self.OAUTH_KEYRING_SERVICE = "pybgproutesapi"
        self.OAUTH_KEYRING_USER = "oauth"
        self.OAUTH_CALLBACK_HOST = "127.0.0.1"
        self.OAUTH_CALLBACK_PATH = "/callback"
        self.OAUTH_CALLBACK_TIMEOUT = 2
        self.OAUTH_RANDOM_BYTES = 32
        self.OAUTH_VERIFIER_BYTES = 48
        self.OAUTH_LOGIN_ID_BYTES = 16

    @property
    def services(self):
        return {"as-explorer": self.BGP_AS_EXPLORER_API_URL, "events": self.BGP_EVENTS_API_URL}


# Protocol constants and timeouts are process-wide. Resolve origins when opening each session.
config = MyConfig(use_profile=False)
