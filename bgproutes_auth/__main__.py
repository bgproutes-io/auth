"""The bgproutes command is also available as python -m bgproutes_auth."""

import argparse
import os
import sys
from datetime import datetime, timezone

from . import oauth
from .utils.errors import OAuthError


def _utc(timestamp):
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, OverflowError, ValueError):
        return "Unknown"


def _show_status(*, verbose: bool, refresh: bool):
    info = oauth.status_details(refresh=refresh)
    if not (verbose or refresh):
        print(f"{info.state} ({info.data_api})")
        if info.api_key_excerpt:
            print(f"OAuth key excerpt  {info.api_key_excerpt}")
        if os.getenv("BGP_API_KEY"):
            print("BGP_API_KEY takes precedence for Data API queries.", file=sys.stderr)
        return

    def row(label, value):
        print(f"{label:<20}{value}")

    row("OAuth status", info.state)
    row("Issuer", info.issuer)
    row("OAuth Data API", info.data_api)
    if os.getenv("BGP_API_KEY"):
        row("Data API override", f"BGP_API_KEY (value hidden) at {oauth.api_url(api_key=True)}")
    if info.method is None:
        return
    row("Account email", info.account_email or "Unavailable")
    row("Sign-in method", "Device code" if info.method == "device" else "Browser")
    row("OAuth key excerpt", info.api_key_excerpt or "Unavailable")
    limits = info.rate_limits
    if limits is None:
        row("Key limits", "Unavailable")
    else:
        row("Requests/h", f"{limits.max_request_per_hour:,}")
        row("Data transfer/h", f"{limits.max_bytes_per_hour / 1_000_000:,g} MB")
        row("Execution time/h", f"{limits.max_execution_time_per_hour:,g} s")
    names = {"data": "Data API", "as-explorer": "AS Explorer", "events": "Events"}
    row("Authorized APIs", ", ".join(names[name] for name in info.services))
    row("Access expires", _utc(info.access_expires_at))
    row("Refresh token", "Stored" if info.has_refresh_token else "None")
    if info.grant_expires_at is not None:
        row("Grant expires", _utc(info.grant_expires_at))
    missing_details = not (info.api_key_excerpt and info.account_email and limits)
    if not refresh and info.method == "device" and info.has_refresh_token and missing_details:
        print("Run 'bgproutes status --refresh' to update the saved account and API key details.")


def main():
    parser = argparse.ArgumentParser(
        prog="bgproutes", description="Manage your local bgproutes.io login."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    login = commands.add_parser(
        "login",
        help="Sign in and select a historical API key",
        description=(
            "Sign in by device code. The CLI prints the link and code and opens "
            "the approval page when a local browser is available."
        ),
    )
    mode = login.add_mutually_exclusive_group()
    mode.add_argument(
        "--device", action="store_true", help="Print the link and code without opening a browser"
    )
    mode.add_argument(
        "--pkce", action="store_true", help="Use a local browser callback with a compatible issuer"
    )
    login.add_argument(
        "--no-browser", action="store_true", help="Skip automatic browser launch"
    )
    login.add_argument(
        "--port", type=int, help="Local callback port (implies --pkce, 0 selects a free port)"
    )
    status = commands.add_parser("status", help="Show the local OAuth login status and key excerpt")
    status.add_argument(
        "-v", "--verbose", action="store_true",
        help="Show account email, hourly key limits, authorized APIs and expiry times",
    )
    status.add_argument(
        "--refresh", action="store_true", help="Refresh tokens with the issuer and show details"
    )
    commands.add_parser("logout", help="Revoke the grant and clear the local OAuth login")
    args = parser.parse_args()
    try:
        if args.command == "login":
            if args.port is not None and not 0 <= args.port <= 65535:
                parser.error("--port must be between 0 and 65535")
            if args.device and args.port is not None:
                parser.error("--device does not use a callback port")
            oauth.login(
                open_browser=not (args.no_browser or args.device),
                port=args.port or 0,
                device=not args.pkce and args.port is None,
            )
            print("Signed in to", oauth.api_url())
        elif args.command == "logout":
            oauth.logout()
            print("Signed out of", oauth.api_url())
        else:
            _show_status(verbose=args.verbose, refresh=args.refresh)
            return 0
        if os.getenv("BGP_API_KEY"):
            print("BGP_API_KEY takes precedence for Data API queries.", file=sys.stderr)
    except OAuthError as error:
        print(error, file=sys.stderr)
        return 1
    except OSError:
        print("Cannot open the local callback or access the login lock.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
