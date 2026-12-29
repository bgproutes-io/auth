# bgproutes-auth

Use one local device login to select a historical key for bgproutes.io.
Python runs on your workstation or SSH host. The dashboard handles sign-in
and key selection. The Python process never needs the original key.

## Install

Use Python 3.10 or later. From the root of this checkout, install the package
in the Python environment where you run your scripts.

```bash
python -m pip install .
bgproutes --help
```

The `bgproutes-auth` distribution provides the `bgproutes` command and the
`bgproutes_auth` Python module. It works independently.

The Data API examples use the
[`oauth` branch of `pybgproutesapi`](https://github.com/bgproutes-io/pybgproutesapi/tree/oauth).
That branch uses `bgproutes-auth` to send requests with either an API key or
an OAuth token. Setting `BGP_API_KEY` skips OAuth login and keyring access.

To install both packages together, run this from the directory containing
the `auth` and `pybgproutesapi` checkouts.

```bash
python -m pip install ./auth ./pybgproutesapi
```

## Sign in during a local query

Use `auto_login()` around queries in a local Python application that can show
the user a link while the request waits. An existing login is reused or
refreshed. If sign-in is needed, the first query pauses before contacting the
API. The application displays a temporary link and matching code.

```python
from bgproutes_auth import auto_login
from pybgproutesapi import vantage_points

with auto_login():
    points = vantage_points(vp_asns=[16276])
print(len(points))
```

Open the link on a laptop or phone. Confirm that the code matches the one
in the application, sign in, review the API origins and approve one historical
key. Python stores the credentials in the local OS keyring and continues the
waiting query. The same context works with `get_session()` for AS Explorer
and Events. Declining or timing out stops the query with `OAuthError`.

The default handler prints the link and code immediately and flushes stdout.
For a custom UI, use `auto_login(on_prompt=show_login)`. The callback receives
a `DevicePrompt` with `url`, `user_code`, `expires_in`, `verification_uri` and
an optional `verification_uri_complete`. Present the link and code privately
to the initiating user, then return so polling can proceed. Older issuers
may require manual code entry at `verification_uri`. The polling secret and
tokens stay in the local process and credential store.

Keep the process running during approval. A runner that buffers output until
exit needs a way to deliver the prompt while Python is running. The optional
`timeout=` limits how long the client waits. The test issuer expires links
after ten minutes. Outside the context, queries continue to fail immediately
when credentials are missing. A denied API request never starts a new login
or replays the query under another account.

## Sign in from a terminal

On the computer that will run your script, enter the following command.

```bash
bgproutes login
```

The command prints an approval link and a short code. On a desktop it also
opens the link in your browser. Over SSH or if the browser doesn't open,
follow the printed link on a laptop or phone. Verify the domain, confirm the
code from your own terminal, sign in, review the listed API origins and
approve one historical key. Keep the terminal open until it confirms sign-in.
Device login needs no inbound port or SSH tunnel.

Use `bgproutes login --no-browser` or `bgproutes login --device` to print the
link and code without opening a browser. In Python, `login()` follows the
default desktop and SSH behavior. Use `login(open_browser=False)` or
`login(device=True)` for a manual prompt.

For issuers that support Data API authorization codes with a local callback,
use `bgproutes login --pkce` or `login(device=False)`. Passing `--port` also
selects this flow. The bgproutes.io test deployment uses device login.

## Check or end your session

- `bgproutes status` shows the local login and the selected API key's
  **Excerpt** from the dashboard, when available.
- `bgproutes status -v` also shows the account email and the selected OAuth
  key's hourly limits for requests, data transfer (MB) and execution time (seconds).
  It lists the sign-in method, issuer, Data API, authorized APIs and expiration
  times in UTC. If `BGP_API_KEY` overrides the OAuth login for Data API queries,
  the CLI identifies the override and hides its value. The limits still describe
  the selected OAuth key.
- `bgproutes status --refresh` contacts the issuer, rotates the tokens and
  prints the updated details. Use it to update an older login or to see changed
  limits immediately. Automatic token refreshes also pick up these details.
- `bgproutes logout` revokes the grant and clears the local credentials for
  all services in that login. If revocation cannot be confirmed the CLI says so.
- `python -m bgproutes_auth` works in place of `bgproutes`.
- Python equivalents are `status()` and `logout()`.

Both plain and verbose status work offline. They describe the saved login
and cannot detect a server-side revocation until the next refresh or request.
The hourly limits are configured maximums. Remaining quota depends on usage.
The access token expires sooner than the underlying grant. After the grant
expires, sign in again. Status never prints the full API key or token values.

In Python, `status()` still returns the short status string. Use
`status_details()` for a summary without credentials, or
`status_details(refresh=True)` to renew the tokens first.

```python
from bgproutes_auth import status_details

info = status_details()
print(info.state, info.account_email, info.api_key_excerpt, info.services)
if info.rate_limits:
    print(info.rate_limits.max_request_per_hour)
```

## Make local queries

```python
from bgproutes_auth import get_session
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
[bgproutes_auth/utils/config.py](bgproutes_auth/utils/config.py).
Configure only trusted origins before login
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
`<sys.prefix>/etc/bgproutes_auth/oauth.json`. If that file is absent, the
client checks `etc/bgproutes_oauth/oauth.json` and then
`etc/pybgproutesapi/oauth.json` under the same Python environment.
For example, the test deployment uses these settings.

```json
{
  "issuer": "https://test.bgproutes.io",
  "api_base_url": "https://test.bgproutes.io:10506"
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

On macOS, `bgproutes login` checks for a supported Keychain backend without
reading your previous login. Keychain may still ask for permission when saving
the new login. If secure storage fails after login or refresh, the client tries
to revoke the grant and reports any unconfirmed revocation. Unlock your
credential store and run `bgproutes login` again.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests use local HTTP servers and fake credentials. One Linux test creates
and removes a randomly named kernel keyring entry. No live account is required.
