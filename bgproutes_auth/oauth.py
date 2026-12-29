"""Local device authorization with an optional loopback PKCE flow."""

import base64
import hashlib
import os
import re
import secrets
import sys
import time
import webbrowser
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from urllib.parse import urlencode

import requests

from ._callback import CallbackServer
from ._credentials import Credentials, CredentialStore, RateLimits
from .utils.config import MyConfig, config, origin
from .utils.errors import OAuthError


def api_url(base_url=None, *, api_key=False):
    """API keys never inherit a test installation's OAuth profile."""
    if base_url is None:
        base_url = MyConfig(use_profile=not api_key).BGP_API_BASE_URL
    return origin(base_url)


class _LoginRequired(OAuthError):
    """No usable local login remains. Only preflight checks may start a new one."""


class _InvalidGrant(_LoginRequired):
    pass


class _PollAgain(OAuthError):
    """Only the device token exchange may retry these conditions."""


@dataclass(frozen=True, slots=True)
class DevicePrompt:
    """The public part of a device challenge, suitable for display to the initiating user."""

    verification_uri: str
    verification_uri_complete: str | None
    user_code: str
    expires_in: int

    @property
    def url(self) -> str:
        return self.verification_uri_complete or self.verification_uri


def _show_prompt(prompt: DevicePrompt) -> None:
    if prompt.verification_uri_complete:
        message = (
            f"Connect to bgproutes.io\n{prompt.url}\n\n"
            f"Confirm the code {prompt.user_code} and choose your historical API key.\n"
            f"You can also enter this code at {prompt.verification_uri}."
        )
    else:
        message = (
            f"Open {prompt.verification_uri} on your phone or computer.\n\n"
            f"Enter the code  {prompt.user_code}  and choose your historical API key."
        )
    print(message + "\nKeep this code private. Waiting for approval…", flush=True)


def _show_and_open_prompt(prompt: DevicePrompt) -> None:
    # Print first so a failed launch never strands the user or hides the code.
    _show_prompt(prompt)
    if any(os.getenv(name) for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        return
    if sys.platform not in ("darwin", "win32") and not (
        os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY") or os.getenv("BROWSER")
    ):
        return
    try:
        webbrowser.open(prompt.url)
    except (webbrowser.Error, OSError):
        # The same challenge can still be approved on another device.
        pass


_PromptHandler = Callable[[DevicePrompt], None]
_automatic: ContextVar[tuple[_PromptHandler, float | None] | None] = ContextVar(
    "bgproutes_auto_login", default=None
)


@contextmanager
def auto_login(
    *, on_prompt: _PromptHandler = _show_prompt, timeout: float | None = None
) -> Iterator[None]:
    """Allow a local query to pause for browser approval when no usable login exists.

    The default handler prints the link and matching code immediately. A custom
    handler can display them privately in the calling application. Only requests
    in this execution context can prompt, and only before contacting an API.
    """
    token = _automatic.set((on_prompt, timeout))
    try:
        yield
    finally:
        _automatic.reset(token)


def _request(url, *, data=None, payload=None, revoke=False):
    """Do not forward credentials on redirects or include response bodies in errors."""
    try:
        with requests.Session() as session:
            session.trust_env = False  # Ignore implicit .netrc credentials.
            response = session.request(
                "POST" if data is not None or payload is not None else "GET",
                url,
                data=data,
                json=payload,
                allow_redirects=False,
                timeout=(config.BGP_OAUTH_CONNECT_TIMEOUT, config.BGP_OAUTH_READ_TIMEOUT),
            )
            if revoke and response.status_code in (200, 204):
                return
            result = response.json()
    except requests.Timeout:
        if data and data.get("grant_type") == config.OAUTH_DEVICE_GRANT:
            raise _PollAgain("timeout") from None
        raise OAuthError("The OAuth service timed out.") from None
    except (requests.RequestException, ValueError):
        raise OAuthError("Could not reach the OAuth service or read its response.") from None
    if not isinstance(result, dict):
        raise OAuthError("Invalid OAuth response.")
    if response.status_code not in (200, 201) or "error" in result:
        if (
            data
            and data.get("grant_type") == config.OAUTH_DEVICE_GRANT
            and response.status_code == 400
        ):
            error = result.get("error")
            if error in ("authorization_pending", "slow_down"):
                raise _PollAgain(error)
            if error == "access_denied":
                raise OAuthError("Device authorization was denied.")
            if error == "expired_token":
                raise OAuthError("Device code expired. Run 'bgproutes login' again.")
        if result.get("error") == "invalid_grant":
            raise _InvalidGrant(
                "The authorization has expired or was revoked. Run 'bgproutes login'."
            )
        if result.get("error") == "invalid_target":
            raise OAuthError("This issuer does not authorize the requested Data API resource.")
        raise OAuthError(f"OAuth request failed (HTTP {response.status_code}).")
    return result


def _revoke(metadata, credentials: Credentials) -> None:
    """Revoke the entire grant using the endpoint validated during discovery."""
    _request(
        metadata["revocation_endpoint"],
        data={
            "client_id": credentials.client_id,
            "token": credentials.refresh_token or credentials.access_token,
        },
        revoke=True,
    )


@contextmanager
def _revoke_if_unsaved(metadata, credentials: Credentials) -> Iterator[None]:
    """Clean up only the newly issued grant, without rereading or deleting local state."""
    try:
        yield
    except (OAuthError, OSError) as exc:
        message = str(exc) if isinstance(exc, OAuthError) else "Cannot store the OAuth login."
        try:
            _revoke(metadata, credentials)
        except OAuthError:
            raise OAuthError(f"{message} Could not confirm revocation on the server.") from None
        if isinstance(exc, OAuthError):
            raise
        raise OAuthError(message) from None


def _for_service(saved: Credentials, service: str, resource: str | None) -> Credentials | None:
    if service == "data":
        return saved
    if service not in saved.service_tokens:
        return None
    if saved.resources[service] != resource:
        raise OAuthError("The API origin changed. Run 'bgproutes login' again.")
    return saved


class _Client:
    def __init__(self, base_url=None):
        self.settings = MyConfig()
        self.issuer = origin(self.settings.BGP_OAUTH_ISSUER)
        self.resource = origin(self.settings.BGP_API_BASE_URL if base_url is None else base_url)
        self.store = CredentialStore(self.issuer, self.resource)

    def requested_services(self, metadata):
        # Discovery can advertise capabilities, but cannot choose our destinations.
        offered = metadata.get("bgproutes_services", {})
        if not isinstance(offered, dict):
            raise OAuthError("Invalid service metadata.")
        services = {}
        for name, url in self.settings.services.items():
            if name in offered:
                target = origin(url)
                if offered[name] != target or target in (self.resource, *services.values()):
                    raise OAuthError(f"Unexpected OAuth resource for {name}.")
                services[name] = target
        return services

    def discover(self, *, device=False):
        metadata = _request(self.issuer + config.OAUTH_DISCOVERY_PATH)
        if metadata.get("issuer") != self.issuer:
            raise OAuthError("The OAuth discovery issuer did not match the configured issuer.")
        endpoints = ["token_endpoint", "revocation_endpoint"]
        if device:
            if not metadata.get("device_authorization_endpoint"):
                raise OAuthError("This issuer does not support device login.")
            endpoints.append("device_authorization_endpoint")
        else:
            endpoints.extend(["authorization_endpoint", "registration_endpoint"])
        for name in endpoints:
            endpoint = metadata.get(name)
            if (
                not isinstance(endpoint, str)
                or not endpoint.startswith(self.issuer + "/")
                or any(char in endpoint for char in "?#\\")
            ):
                raise OAuthError(f"Missing or untrusted {name} in OAuth discovery.")
        return metadata

    def exchange(self, endpoint, client_id, *, login_id=None, services=None, **grant):
        started = int(time.time())
        result = _request(
            endpoint, data={"client_id": client_id, "resource": self.resource, **grant}
        )
        lifetime = result.get("expires_in")
        if (
            str(result.get("token_type")).lower() != "bearer"
            or result.get("scope", config.OAUTH_SCOPE) != config.OAUTH_SCOPE
            or result.get("resource", self.resource) != self.resource
            or type(lifetime) is not int
            or lifetime <= 0
        ):
            raise OAuthError(
                "The authorization server returned an invalid Data API token response."
            )
        credentials = Credentials(
            client_id=client_id,
            access_token=result.get("access_token"),
            refresh_token=result.get("refresh_token", grant.get("refresh_token")),
            expires_at=started + lifetime,
            login_id=login_id,
            service_tokens=result.get("service_tokens", {}),
            api_key_excerpt=result.get("api_key_excerpt"),
            grant_expires_at=result.get("grant_expires_at"),
            account_email=result.get("account_email"),
            rate_limits=RateLimits.from_dict(result.get("rate_limits")),
        )
        if credentials.resources != (services or {}):
            raise OAuthError("The token response did not match the approved services.")
        return credentials

    def request_credentials(self, *, service, resource) -> Credentials | None:
        """Resolve credentials before sending a query. Never replay a query after a new login."""
        try:
            return self.credentials(service=service, resource=resource)
        except _LoginRequired:
            policy = _automatic.get()
            if policy is None:
                raise

        # Do not keep the keyring lock while waiting for the user. A second
        # sign-in should never be overwritten by a late browser approval.
        with self.store.locked():
            previous = self.store.load()
        if previous is not None and (not previous.expiring or previous.refresh_token):
            raise OAuthError("The active login changed. Retry the query.")
        on_prompt, timeout = policy
        metadata = self.discover(device=True)
        approved = _device_login(self, metadata, timeout, on_prompt)
        with _revoke_if_unsaved(metadata, approved), self.store.locked():
            if self.store.load() != previous:
                raise OAuthError("The active login changed during approval. Retry the query.")
            self.store.save(approved)
        return _for_service(approved, service, resource)

    def credentials(
        self, rejected: Credentials | None = None, *, service="data", resource=None, force_refresh=False
    ) -> Credentials | None:
        """Check the local login. Return None only for a public service after sign-in."""
        # The issuer rotates refresh tokens. Reload under the lock in case another
        # process already replaced the token that just received HTTP 401.
        with self.store.locked():
            saved = self.store.load()
            if saved is None:
                raise _LoginRequired("No local login. Run 'bgproutes login'.")
            current = _for_service(saved, service, resource)
            if current is None and rejected:
                raise OAuthError("The active login changed during this request.")
            if rejected and (saved.client_id, saved.login_id) != (
                rejected.client_id,
                rejected.login_id,
            ):
                raise OAuthError("The active login changed during this request. Retry explicitly.")
            if not force_refresh and not saved.expiring and (
                not rejected or saved.access_token != rejected.access_token
            ):
                return current
            if not saved.refresh_token:
                if force_refresh:
                    raise OAuthError("This login has no refresh token. Sign in again to update it.")
                raise _LoginRequired("Session expired. Run 'bgproutes login' again.")
            metadata = self.discover(device=saved.client_id == config.OAUTH_DEVICE_CLIENT)
            try:
                new = self.exchange(
                    metadata["token_endpoint"],
                    saved.client_id,
                    login_id=saved.login_id,
                    services=saved.resources,
                    grant_type="refresh_token",
                    refresh_token=saved.refresh_token,
                )
            except _InvalidGrant:
                self.store.delete()
                raise
            with _revoke_if_unsaved(metadata, new):
                self.store.save(new)
            return _for_service(new, service, resource)


def _device_login(client, metadata, timeout, on_prompt):
    started = time.monotonic()
    services = client.requested_services(metadata)
    form = {
        "client_id": config.OAUTH_DEVICE_CLIENT,
        "scope": config.OAUTH_SCOPE,
        "resource": client.resource,
    }
    if services:
        form["services"] = " ".join(sorted(services))
    challenge = _request(metadata["device_authorization_endpoint"], data=form)
    url = challenge.get("verification_uri")
    complete = challenge.get("verification_uri_complete")
    code = challenge.get("user_code")
    device = challenge.get("device_code")
    lifetime = challenge.get("expires_in")
    interval = challenge.get("interval", config.OAUTH_POLL_INTERVAL)
    if (
        url != client.issuer + config.OAUTH_DEVICE_PATH
        or not isinstance(code, str)
        or not re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}", code)
        or ("verification_uri_complete" in challenge and complete != f"{url}?user_code={code}")
        or not isinstance(device, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", device)
        or type(lifetime) is not int
        or not 1 <= lifetime <= config.OAUTH_MAX_DEVICE_LIFETIME
        or type(interval) is not int
        or not 1 <= interval <= lifetime
    ):
        raise OAuthError("Invalid device authorization response.")
    deadline = started + (min(timeout, lifetime) if timeout is not None else lifetime)
    # Keep the polling secret and the token response inside this process.
    on_prompt(DevicePrompt(url, complete, code, lifetime))
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(interval, remaining))
        if time.monotonic() >= deadline:
            break
        try:
            return client.exchange(
                metadata["token_endpoint"],
                config.OAUTH_DEVICE_CLIENT,
                login_id=secrets.token_urlsafe(config.OAUTH_LOGIN_ID_BYTES),
                services=services,
                grant_type=config.OAUTH_DEVICE_GRANT,
                device_code=device,
            )
        except _PollAgain as retry:
            if str(retry) == "slow_down":
                interval += config.OAUTH_POLL_INTERVAL
            elif str(retry) == "timeout":
                interval *= 2
    raise OAuthError("Device code expired. Run 'bgproutes login' again.")


def login(*, open_browser=None, port=0, timeout=None, device=None, on_prompt=None):
    """Sign in by device code, opening the approval page on a local desktop.

    An explicit device=True retains the manual prompt by default. A custom
    on_prompt controls the UI entirely. Use device=False or a nonzero port
    for an issuer that supports authorization codes with a loopback callback.
    """
    if open_browser is None:
        open_browser = device is not True
    if device is None:
        device = not port
    client = _Client()
    # Check keyring availability before asking the user for consent.
    with client.store.locked():
        client.store.check_available()
    if device and port:
        raise OAuthError("Device login does not use a callback port.")
    if on_prompt is not None and not device:
        raise OAuthError("on_prompt requires device login.")
    metadata = client.discover(device=device)
    if device:
        if on_prompt is None:
            on_prompt = _show_and_open_prompt if open_browser else _show_prompt
        credentials = _device_login(client, metadata, timeout, on_prompt)
    else:
        credentials = _browser_login(
            client,
            metadata,
            open_browser,
            port,
            config.BGP_OAUTH_LOGIN_TIMEOUT if timeout is None else timeout,
        )
    with _revoke_if_unsaved(metadata, credentials), client.store.locked():
        client.store.save(credentials)


def _browser_login(client, metadata, open_browser, port, timeout):
    methods = metadata.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        raise OAuthError("The authorization server must support S256 PKCE.")
    verifier = secrets.token_urlsafe(config.OAUTH_VERIFIER_BYTES)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    with CallbackServer(port) as callback:
        registration = _request(
            metadata["registration_endpoint"],
            payload={
                "client_name": config.OAUTH_CLIENT_NAME,
                "redirect_uris": [callback.redirect_uri],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": config.OAUTH_SCOPE,
            },
        )
        client_id = registration.get("client_id")
        if (
            not isinstance(client_id, str)
            or not client_id
            or registration.get("token_endpoint_auth_method", "none") != "none"
        ):
            raise OAuthError("The issuer did not register a public OAuth client.")
        query = urlencode(
            {
                "client_id": client_id,
                "response_type": "code",
                "redirect_uri": callback.redirect_uri,
                "state": callback.state,
                "scope": config.OAUTH_SCOPE,
                "resource": client.resource,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        code = callback.receive(
            metadata["authorization_endpoint"] + "?" + query,
            client.issuer,
            open_browser=open_browser,
            timeout=timeout,
        )
    return client.exchange(
        metadata["token_endpoint"],
        client_id,
        grant_type="authorization_code",
        code=code,
        code_verifier=verifier,
        redirect_uri=callback.redirect_uri,
    )


@dataclass(frozen=True, slots=True)
class LoginStatus:
    """Local OAuth metadata safe to display. Expiration times are Unix seconds."""

    state: str
    issuer: str
    data_api: str
    method: str | None = None
    api_key_excerpt: str | None = None
    access_expires_at: int | None = None
    grant_expires_at: int | None = None
    has_refresh_token: bool = False
    services: tuple[str, ...] = ()
    account_email: str | None = field(default=None, repr=False)
    rate_limits: RateLimits | None = None


def status_details(*, refresh: bool = False) -> LoginStatus:
    """Read the selected login. Only an explicit refresh contacts the issuer."""
    client = _Client()
    if refresh:
        saved = client.credentials(force_refresh=True)
    else:
        with client.store.locked():
            saved = client.store.load()
    if saved is None:
        return LoginStatus("Signed out", client.issuer, client.resource)
    state = "Signed in"
    if saved.grant_expires_at is not None and saved.grant_expires_at <= time.time():
        state = "Login expired"
    elif saved.expiring:
        state = "Refresh required" if saved.refresh_token else "Login expired"
    return LoginStatus(
        state=state,
        issuer=client.issuer,
        data_api=client.resource,
        method="device" if saved.client_id == config.OAUTH_DEVICE_CLIENT else "browser",
        api_key_excerpt=saved.api_key_excerpt,
        access_expires_at=saved.expires_at,
        grant_expires_at=saved.grant_expires_at,
        has_refresh_token=bool(saved.refresh_token),
        services=("data", *sorted(saved.resources)),
        account_email=saved.account_email,
        rate_limits=saved.rate_limits,
    )


def status() -> str:
    """Report local state without refreshing or contacting the issuer."""
    return status_details().state


def logout():
    """Revoke this client's grant and remove the saved credentials even when offline."""
    client = _Client()
    with client.store.locked():
        saved = client.store.load()
        if saved is None:
            return
        try:
            metadata = client.discover(device=saved.client_id == config.OAUTH_DEVICE_CLIENT)
            _revoke(metadata, saved)
        except OAuthError:
            raise OAuthError(
                "Local login cleared. Could not confirm revocation on the server."
            ) from None
        finally:
            client.store.delete()
