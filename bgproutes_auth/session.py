"""Local HTTP sessions with a fixed service, origin and authentication policy."""

import os
from urllib.parse import urlsplit

import requests

from .oauth import _Client, api_url
from .utils.config import config, origin
from .utils.errors import BGPAPIError, OAuthError


class APISession:
    """Issue read queries relative to one API origin. Reuse connections within a context."""

    def __init__(self, service, *, base_url=None, api_key=None, require_auth=False):
        if service != "data" and service not in config.services:
            raise ValueError(f"Unknown bgproutes.io service: {service!r}")
        if service != "data" and api_key is not None:
            raise ValueError("An explicit API key is supported only for the Data API.")
        if api_key == "":
            raise OSError("An explicit API key must not be empty.")

        self._service = service
        self._key = (
            (api_key if api_key is not None else os.getenv("BGP_API_KEY"))
            if service == "data"
            else None
        )
        self._require_auth = require_auth or service == "data"
        if self._key:
            self._client = None
            self._origin = api_url(base_url, api_key=True)
        else:
            self._client = _Client(base_url if service == "data" else None)
            if service == "data":
                self._origin = self._client.resource
            else:
                target = self._client.settings.services[service] if base_url is None else base_url
                self._origin = origin(target)
                if self._origin == self._client.resource:
                    raise OAuthError("Each API needs its own origin.")

        self._http = requests.Session()
        self._http.trust_env = False  # Ignore credentials from .netrc.

    @property
    def base_url(self):
        return self._origin

    def close(self):
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _send(self, method, path, credentials, **kwargs):
        headers = {}
        if self._key:
            headers["x-api-key"] = self._key
        elif credentials:
            token = (
                credentials.access_token
                if self._service == "data"
                else credentials.service_tokens[self._service]["access_token"]
            )
            headers["Authorization"] = f"Bearer {token}"
        elif self._require_auth:
            raise OAuthError(
                f"No authorization for {self._service}. Run 'bgproutes login --device'."
            )

        # Prepared requests are reachable from both responses and exceptions.
        # Remove credentials before handing either back to the caller.
        request = requests.Request(
            method,
            self._origin + path,
            headers=headers,
            params=kwargs["params"],
            json=kwargs["json"],
        )
        prepared = self._http.prepare_request(request)
        try:
            response = self._http.send(prepared, allow_redirects=False, timeout=kwargs["timeout"])
        finally:
            prepared.headers.pop("Authorization", None)
            prepared.headers.pop("x-api-key", None)
        if 300 <= response.status_code < 400:
            response.close()
            raise BGPAPIError("The API returned a redirect. Check the configured base URL.")
        return response

    def request(self, method, path, *, params=None, json=None, timeout=None):
        """Return a requests.Response. Never send a credential across redirects or origins."""
        method = method.upper()
        if method not in ("GET", "POST"):
            raise ValueError("Only GET and POST queries are supported.")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path.startswith("//")
            or "\\" in path
            or "#" in path
            or urlsplit(path).netloc
        ):
            raise ValueError("Provide an API path starting with a single slash.")
        target = {"service": self._service, "resource": self._origin}
        credentials = self._client.request_credentials(**target) if self._client else None
        options = {
            "params": params,
            "json": json,
            "timeout": config.BGP_API_TIMEOUT if timeout is None else timeout,
        }
        response = self._send(method, path, credentials, **options)
        if credentials and response.status_code == 401:
            response.close()
            fresh = self._client.credentials(rejected=credentials, **target)
            response = self._send(method, path, fresh, **options)
        if credentials and response.status_code in (401, 403):
            response.close()
            raise OAuthError(
                "API access denied. Check the selected key and run 'bgproutes login --device'."
            )
        return response

    def get(self, path, *, params=None, timeout=None):
        return self.request("GET", path, params=params, timeout=timeout)

    def post(self, path, *, json=None, params=None, timeout=None):
        return self.request("POST", path, params=params, json=json, timeout=timeout)


def get_session(service="data", *, base_url=None, api_key=None, require_auth=False) -> APISession:
    """Open a local session for data, as-explorer or events. Use auto_login to allow prompts."""
    return APISession(service, base_url=base_url, api_key=api_key, require_auth=require_auth)
