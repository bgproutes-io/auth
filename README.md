# bgproutes_oauth

Use one local device login to select a historical key for bgproutes.io.
Python runs on your workstation or SSH host. The dashboard handles sign-in
and key selection. The Python process never needs the original key.

## Install

Use Python 3.10 or later. From the directory containing the `pyutils` and
`auth` checkouts, install both packages into your Python environment.

```bash
python -m pip install ./pyutils ./auth
```

If `pybgproutes_utils` is already installed, `python -m pip install ./auth`
is enough. For the six Data API wrappers, also install the `oauth` checkout
of `pybgproutesapi` in the same environment. The auth package works independently.

## Sign in

On the computer that will run your script, enter the following command.

```bash
bgproutes login --device
```

Open the displayed URL on your laptop or phone. Verify the domain, enter the
code from your own terminal, sign in, review the listed API origins, and
approve one historical key. Keep the terminal open until it confirms sign-in.
No inbound port, SSH tunnel or browser on the server is needed.

- `bgproutes status` checks the local login without printing tokens.
- `bgproutes logout` revokes the grant and clears the local credentials for
  all services in that login. If revocation cannot be confirmed the CLI says so.
- `python -m bgproutes_oauth` works in place of `bgproutes`.
- Python equivalents are `login(device=True)`, `status()` and `logout()`.
- `bgproutes login` uses a local browser callback with PKCE. Use this only
  with an issuer that supports authorization codes for the Data API. The
  bgproutes.io test deployment uses device login.

## Make local queries

```python
from bgproutes_oauth import get_session
from pybgproutesapi import vantage_points

print(len(vantage_points(vp_asns=[16276])))

with get_session("as-explorer") as explorer:
    response = explorer.get("/asn_info_fast", params={"asns": "16276"})
    response.raise_for_status()
    print(response.json())

with get_session("events") as events:
    response = events.get("/route_leak_summary", params={"asns": "16276"})
    response.raise_for_status()
    print(len(response.json()))
```

`get_session(service)` supports `get(path, params=...)` and
`post(path, json=...)`, with optional `timeout=` in seconds. Use a relative
API path starting with one slash. The result is a `requests.Response`.
For raw Data API requests, use `get_session("data")` and include `/v1` in the
path. The Data API wrappers already add that prefix.

The shared client requires a local login for AS Explorer and Events.
Both APIs currently accept public requests. Until the issuer enables a
service, the client checks the local login and sends the request without
credentials. Pass `require_auth=True` to require a dedicated service token.
A rejected token never causes a retry with another identity or an anonymous request.

Only Data API calls accept an explicit `api_key=` or `BGP_API_KEY`. These take
precedence over the saved OAuth login, in that order. Unset `BGP_API_KEY` to
use your selected key. The documentation MCP server is public.
No code or credentials are sent to MCP.

## Configuration

Defaults and environment overrides are defined in
[bgproutes_oauth/utils/config.py](bgproutes_oauth/utils/config.py) using
`pybgproutes_utils.config.Config`. Configure only trusted origins before login
and keep the same configuration for scripts and logout.

| Environment variable | Default origin |
| --- | --- |
| `BGP_OAUTH_ISSUER` | `https://oauth.bgproutes.io` |
| `BGP_API_BASE_URL` | `https://api.bgproutes.io` |
| `BGP_AS_EXPLORER_API_URL` | `https://as-explorer-api.bgproutes.io` |
| `BGP_EVENTS_API_URL` | `https://anomaly-api.bgproutes.io` |

A per-call `base_url=` overrides the service URL. An OAuth credential is
usable only for its approved origin. Use HTTPS except for local tests on
literal `127.0.0.1`. Omit paths and trailing slashes.

An administrator can set OAuth defaults in
`<sys.prefix>/etc/bgproutes_oauth/oauth.json`. The client also recognizes the
previous `etc/pybgproutesapi/oauth.json` location if the new file is absent.
A test environment with the Data API on the same host can use this file.

```json
{
  "issuer": "https://test.bgproutes.io",
  "api_base_url": "http://127.0.0.1:10506"
}
```

Optional `as_explorer_api_url` and `events_api_url` override the other origins.
Environment variables override the file. The file is ignored for API-key
requests. The package never reads a working-directory configuration implicitly.

## Credentials and service authorization

Existing Data API device logins remain usable. A new approval is required to
add protected services. The authorization server advertises the optional
`bgproutes_services` mapping. During device login the client requests only
known services whose advertised origin matches the local configuration.
The dashboard lists the requested origins. One approval produces a different
access token for each service. All tokens rotate together under an interprocess
lock. Each session sends only its own token. Cross-origin redirects are refused.

Tokens are stored in macOS Keychain, Windows Credential Manager, Secret Service
or KWallet. Headless Linux can use the per-user persistent kernel keyring through
`libkeyutils.so.1`. Sign in again after a reboot or kernel keyring expiry.
The client never falls back to plaintext token files. Only run trusted programs
as the same OS user. A local login belongs to the configured issuer and Data API
origin. Changing either selects a different login.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests use local HTTP servers and fake credentials. One Linux test creates
and removes a randomly named kernel keyring entry. No live account is required.
