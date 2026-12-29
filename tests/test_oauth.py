"""Local OAuth integration tests. No production service or system credentials are used."""

import base64
import hashlib
import io
import json
import os
import tempfile
import threading
import time
import unittest
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qsl, urlencode, urlsplit

import requests

import bgproutes_auth as api
from bgproutes_auth import _credentials, oauth
from bgproutes_auth.__main__ import main
from bgproutes_auth.utils import config as settings


def query(path="/v1/vantage_points", *, base_url=None, payload=None):
    with api.get_session("data", base_url=base_url) as session:
        if payload is not None:
            return session.post(path, json=payload)
        return session.get(path)


class MemoryKeyring:
    def __init__(self):
        self.items = {}

    def get_password(self, service, user):
        return self.items.get((service, user))

    def set_password(self, service, user, value):
        self.items[service, user] = value

    def delete_password(self, service, user):
        del self.items[service, user]


class KeyringPolicyTests(unittest.TestCase):
    def test_refuses_unrecognized_storage(self):
        unsafe = MemoryKeyring()
        with (
            patch("keyring.get_keyring", return_value=unsafe),
            self.assertRaisesRegex(api.OAuthError, "No supported OS keyring"),
        ):
            _credentials._native_keyring()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if status == 302:
            self.send_header("Location", "/unexpected")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/.well-known/oauth-authorization-server":
            self.reply(self.server.metadata)
        elif path.path == "/authorize":
            params = dict(parse_qsl(path.query))
            self.server.authorization = params
            self.send_response(302)
            self.send_header(
                "Location",
                params["redirect_uri"]
                + "?"
                + urlencode(
                    {
                        "code": "one-time-code",
                        "state": params["state"],
                        "iss": self.server.origin,
                        **self.server.callback,
                    }
                ),
            )
            self.end_headers()
        else:
            self.api_request(path.path, dict(parse_qsl(path.query)))

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/register":
            self.server.registration = json.loads(body)
            self.reply({"client_id": "native", "token_endpoint_auth_method": "none"}, 201)
        elif self.path == "/device-authorization":
            self.server.device_requests += 1
            self.server.device_form = dict(parse_qsl(body.decode()))
            self.reply(self.server.challenge)
        elif self.path == "/token":
            form = dict(parse_qsl(body.decode()))
            self.server.tokens.append(form)
            if self.server.poll_errors:
                self.reply({"error": self.server.poll_errors.pop(0)}, 400)
                return
            if self.server.token_error:
                self.reply({"error": self.server.token_error}, 400)
                return
            number = len(self.server.tokens)
            self.reply(
                {
                    "access_token": f"access-{number}",
                    "refresh_token": f"refresh-{number}",
                    "token_type": "Bearer",
                    "scope": "bgp:read",
                    "expires_in": 3600,
                    **self.server.token_fields,
                }
            )
        elif self.path == "/revoke":
            self.server.revoked = dict(parse_qsl(body.decode()))
            self.reply({}, self.server.revoke_status)
        else:
            self.api_request(self.path, json.loads(body))

    def api_request(self, path, params):
        self.server.calls.append((self.command, path, params, self.headers))
        status = self.server.statuses.pop(0) if self.server.statuses else 200
        data = {"bgp": [], "bmp": []}
        if path == "/v1/vantage_points":
            data["bgp"] = [{"id": 17, "ip": "192.0.2.1", "asn": 16276}]
        self.reply({"data": data, "seconds": 0.1, "bytes": 42}, status)


class OAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        for _ in range(4):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.origin = f"http://127.0.0.1:{server.server_port}"
            threading.Thread(target=server.serve_forever, daemon=True).start()
            cls.servers.append(server)
            cls.addClassCleanup(server.server_close)
            cls.addClassCleanup(server.shutdown)
        cls.issuer, cls.data, cls.explorer, cls.events = cls.servers

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.keyring = MemoryKeyring()
        for p in (
            patch.dict(
                os.environ,
                {
                    "BGP_API_BASE_URL": self.data.origin,
                    "BGP_OAUTH_ISSUER": self.issuer.origin,
                    "BGP_AS_EXPLORER_API_URL": self.explorer.origin,
                    "BGP_EVENTS_API_URL": self.events.origin,
                    "NO_PROXY": "127.0.0.1",
                },
            ),
            patch.object(_credentials, "_native_keyring", return_value=self.keyring),
            patch("platformdirs.user_cache_dir", return_value=temp.name),
        ):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("BGP_API_KEY", None)
        for name in (
            "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "DISPLAY", "WAYLAND_DISPLAY", "BROWSER"
        ):
            os.environ.pop(name, None)
        for server in (self.data, self.explorer, self.events):
            server.calls, server.statuses = [], []
        self.issuer.tokens, self.issuer.callback, self.issuer.token_fields = [], {}, {}
        self.issuer.token_error = None
        self.issuer.device_requests = 0
        self.issuer.poll_errors = []
        self.issuer.challenge = {
            "user_code": "ABCD-2345",
            "device_code": "x" * 43,
            "interval": 1,
            "expires_in": 600,
            "verification_uri": self.issuer.origin + "/device",
        }
        self.issuer.revoke_status = 200
        self.issuer.revoked = None
        origin = self.issuer.origin
        self.issuer.metadata = {
            "issuer": origin,
            "code_challenge_methods_supported": ["S256"],
            "authorization_endpoint": origin + "/authorize",
            "device_authorization_endpoint": origin + "/device-authorization",
            "registration_endpoint": origin + "/register",
            "token_endpoint": origin + "/token",
            "revocation_endpoint": origin + "/revoke",
            "authorization_response_iss_parameter_supported": True,
        }

    def browser(self, url):
        self.visit = self.executor.submit(requests.get, url, timeout=4)
        return True

    def login(self, cli=False):
        with (
            ThreadPoolExecutor(max_workers=1) as self.executor,
            patch("webbrowser.open", side_effect=self.browser),
        ):
            if cli:
                self.assertIn("Signed in", self.command("login", "--pkce"))
            else:
                api.login(device=False, timeout=4)
            self.assertEqual(self.visit.result().status_code, 200)

    def command(self, *args):
        output = io.StringIO()
        with (
            patch("sys.argv", ["bgproutes", *args]),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            self.assertEqual(main(), 0)
        for secret in ("access-1", "refresh-1", "one-time-code"):
            self.assertNotIn(secret, output.getvalue())
        return output.getvalue()

    def test_device_login_without_endpoint_environment_variables(self):
        del os.environ["BGP_OAUTH_ISSUER"], os.environ["BGP_API_BASE_URL"]
        defaults = {"BGP_OAUTH_ISSUER": self.issuer.origin, "BGP_API_BASE_URL": self.data.origin}
        with (
            patch.object(settings, "_installation_defaults", return_value=defaults),
            patch.object(oauth.time, "sleep"),
        ):
            self.assertIn(self.data.origin, self.command("login", "--device"))
            self.assertEqual(self.issuer.device_form["resource"], self.data.origin)
            self.assertIn("Signed in", self.command("status"))
            query()
            self.assertEqual(self.data.calls[-1][3]["Authorization"], "Bearer access-1")
            self.command("logout")
            self.assertFalse(self.keyring.items)

    def enable_services(self, number):
        offered = {"as-explorer": self.explorer.origin, "events": self.events.origin}
        self.issuer.metadata["bgproutes_services"] = offered
        self.issuer.token_fields["service_tokens"] = {
            name: {"resource": url, "access_token": f"{name}-{number}"}
            for name, url in offered.items()
        }

    def test_one_device_login_distinct_tokens_refresh_and_logout(self):
        self.enable_services(1)
        with patch.object(oauth.time, "sleep"):
            self.command("login", "--device")
        self.assertEqual(self.issuer.device_form["services"], "as-explorer events")
        query()
        self.assertEqual(self.data.calls[-1][3]["Authorization"], "Bearer access-1")
        with api.get_session("as-explorer") as explorer, api.get_session("events") as events:
            response = explorer.get("/asn_infos", params={"asn": 16276})
            self.assertNotIn("Authorization", response.request.headers)
            self.assertEqual(self.explorer.calls[-1][3]["Authorization"], "Bearer as-explorer-1")
            self.enable_services(2)
            self.events.statuses = [401, 200]
            events.post("/route_leak_summary", json={"asns": [16276]})
            self.assertEqual(
                [r[3]["Authorization"] for r in self.events.calls],
                ["Bearer events-1", "Bearer events-2"],
            )
            self.assertEqual(self.events.calls[0][2], self.events.calls[1][2])
            explorer.get("/asn_infos")
            self.assertEqual(self.explorer.calls[-1][3]["Authorization"], "Bearer as-explorer-2")
            query()
            self.assertEqual(self.data.calls[-1][3]["Authorization"], "Bearer access-2")
            self.assertEqual(len(self.issuer.tokens), 2)
            self.command("logout")
            self.assertFalse(self.keyring.items)
        with (
            api.get_session("events", require_auth=True) as events,
            self.assertRaises(api.OAuthError),
        ):
            events.get("/route_leak_summary")
        self.assertEqual(len(self.events.calls), 2)

    def test_without_login_no_api_request(self):
        for service in ("data", "as-explorer", "events"):
            with (
                self.subTest(service=service),
                api.get_session(service) as session,
                self.assertRaisesRegex(api.OAuthError, "bgproutes login"),
            ):
                session.get("/test")
        for server in (self.data, self.explorer, self.events):
            self.assertEqual(server.calls, [])
        self.assertEqual(self.issuer.device_requests, 0)

    def complete_link(self):
        challenge = self.issuer.challenge
        link = challenge["verification_uri"] + "?user_code=" + challenge["user_code"]
        challenge["verification_uri_complete"] = link
        return link

    def test_plain_login_opens_validated_link_and_polls_without_a_callback(self):
        link = self.complete_link()
        self.issuer.metadata.pop("registration_endpoint")
        self.issuer.metadata.pop("authorization_endpoint")
        self.issuer.poll_errors = ["authorization_pending"]
        with (
            patch("sys.platform", "darwin"),
            patch.object(self.keyring, "get_password") as read,
            patch.object(oauth, "CallbackServer", side_effect=AssertionError),
            patch("webbrowser.open", return_value=True) as browser,
            patch.object(oauth.time, "sleep"),
        ):
            output = self.command("login")
        read.assert_not_called()
        self.assertIsNone(self.issuer.revoked)
        browser.assert_called_once_with(link)
        self.assertIn(link, output)
        self.assertIn("Confirm the code ABCD-2345", output)
        self.assertNotIn(self.issuer.challenge["device_code"], output)
        self.assertEqual(self.issuer.device_requests, 1)
        self.assertEqual(self.issuer.device_form["resource"], self.data.origin)
        self.assertEqual(len(self.issuer.tokens), 2)
        self.assertEqual(self.issuer.tokens[-1]["grant_type"], settings.config.OAUTH_DEVICE_GRANT)
        self.assertEqual(api.status_details().method, "device")

    def test_macos_rejects_unsupported_storage_before_approval(self):
        with (
            patch("sys.platform", "darwin"),
            patch.object(
                _credentials, "_native_keyring",
                side_effect=_credentials._NoDesktopKeyring("No supported OS keyring"),
            ),
            self.assertRaisesRegex(api.OAuthError, "No supported OS keyring"),
        ):
            api.login()
        self.assertEqual(self.issuer.device_requests, 0)
        self.assertIsNone(self.issuer.revoked)

    def test_other_platforms_still_check_keyring_before_approval(self):
        for platform in ("linux", "win32"):
            with (
                self.subTest(platform=platform),
                patch("sys.platform", platform),
                patch.object(self.keyring, "get_password", side_effect=PermissionError),
                self.assertRaisesRegex(api.OAuthError, "Cannot access the OS keyring"),
            ):
                api.login()
        self.assertEqual(self.issuer.device_requests, 0)
        self.assertIsNone(self.issuer.revoked)

    def test_macos_failed_save_revokes_new_login_and_leaves_existing_item_alone(self):
        self.login()
        previous = self.keyring.items.copy()
        with (
            patch("sys.platform", "darwin"),
            patch.object(oauth.time, "sleep"),
            patch.object(self.keyring, "get_password") as read,
            patch.object(self.keyring, "set_password", side_effect=PermissionError("access-2")),
            self.assertRaisesRegex(api.OAuthError, "Cannot access the OS keyring") as error,
        ):
            api.login(on_prompt=lambda _: None)
        read.assert_not_called()
        self.assertNotIn("access-2", str(error.exception))
        self.assertEqual(self.keyring.items, previous)
        self.assertEqual(self.issuer.revoked, {"client_id": "pybgproutesapi", "token": "refresh-2"})

    def test_failed_browser_save_revokes_access_token_without_refresh_token(self):
        self.issuer.token_fields = {"refresh_token": None}
        with (
            patch.object(self.keyring, "set_password", side_effect=PermissionError),
            self.assertRaisesRegex(api.OAuthError, "Cannot access the OS keyring"),
        ):
            self.login()
        self.assertEqual(self.issuer.revoked, {"client_id": "native", "token": "access-1"})
        self.assertFalse(self.keyring.items)

    def test_failed_save_and_revocation_report_both_without_leaking_credentials(self):
        self.issuer.revoke_status = 503
        with (
            patch.object(oauth.time, "sleep"),
            patch.object(self.keyring, "set_password", side_effect=RuntimeError("refresh-1")),
            self.assertRaisesRegex(api.OAuthError, "keyring.*Could not confirm revocation") as error,
        ):
            api.login(on_prompt=lambda _: None)
        self.assertNotIn("refresh-1", str(error.exception))
        self.assertEqual(self.issuer.revoked["token"], "refresh-1")
        self.assertFalse(self.keyring.items)

    def test_failed_refresh_save_revokes_rotated_token(self):
        self.login()
        with (
            patch.object(self.keyring, "set_password", side_effect=PermissionError),
            self.assertRaisesRegex(api.OAuthError, "Cannot access the OS keyring"),
        ):
            api.status_details(refresh=True)
        self.assertEqual(self.issuer.revoked, {"client_id": "native", "token": "refresh-2"})

    def test_login_still_polls_if_the_desktop_browser_is_unavailable(self):
        with (
            patch.dict(os.environ, WAYLAND_DISPLAY="wayland-0"),
            patch("webbrowser.open", side_effect=[False, webbrowser.Error(), OSError()]) as browser,
            patch.object(oauth.time, "sleep"),
        ):
            for _ in range(3):
                output = self.command("login")
                browser.assert_called_with(self.issuer.challenge["verification_uri"])
                self.assertIn("ABCD-2345", output)
                self.assertIn("Signed in", output)
        self.assertEqual(self.issuer.device_requests, 3)
        self.assertEqual(len(self.issuer.tokens), 3)

    def test_remote_and_manual_logins_print_without_launching_a_browser(self):
        link = self.complete_link()
        with (
            patch("sys.platform", "linux"),
            patch("webbrowser.open", side_effect=AssertionError),
            patch.object(oauth, "CallbackServer", side_effect=AssertionError),
            patch.object(oauth.time, "sleep"),
        ):
            self.assertIn(link, self.command("login"))
            with patch.dict(os.environ, DISPLAY=":0"):
                with patch.dict(os.environ, SSH_CONNECTION="remote"):
                    self.assertIn(link, self.command("login"))
                self.assertIn(link, self.command("login", "--no-browser"))
                self.assertIn(link, self.command("login", "--device"))
                with redirect_stdout(io.StringIO()) as out:
                    api.login(device=True)
                self.assertIn(link, out.getvalue())

    def test_python_default_login_respects_custom_prompt_and_browser_preference(self):
        link = self.complete_link()
        prompts = []
        with (
            patch.dict(os.environ, DISPLAY=":0"),
            patch("webbrowser.open", return_value=True) as browser,
            patch.object(oauth.time, "sleep"),
            redirect_stdout(io.StringIO()) as out,
        ):
            api.login(on_prompt=prompts.append)
            self.assertEqual([prompt.url for prompt in prompts], [link])
            self.assertEqual(out.getvalue(), "")
            api.login(open_browser=False)
            browser.assert_not_called()
            api.login()
            browser.assert_called_once_with(link)

    def test_plain_login_never_opens_an_untrusted_device_link(self):
        self.issuer.challenge["verification_uri_complete"] = "https://other.invalid/device"
        with (
            patch.dict(os.environ, DISPLAY=":0"),
            patch("webbrowser.open", side_effect=AssertionError),
            patch.object(oauth, "CallbackServer", side_effect=AssertionError),
            self.assertRaisesRegex(api.OAuthError, "Invalid device"),
        ):
            api.login()
        self.assertFalse(self.issuer.tokens)

    def test_explicit_callback_port_and_conflicting_options(self):
        with (
            ThreadPoolExecutor(max_workers=1) as self.executor,
            patch("webbrowser.open", side_effect=self.browser),
        ):
            self.assertIn("Signed in", self.command("login", "--port", "0"))
            self.assertEqual(self.visit.result().status_code, 200)
        self.assertEqual(self.issuer.device_requests, 0)
        self.assertEqual(api.status_details().method, "browser")
        for flags in (("--device", "--port", "1234"), ("--device", "--pkce"), ("--port", "65536")):
            with self.subTest(flags=flags), self.assertRaises(SystemExit) as exc:
                self.command("login", *flags)
            self.assertEqual(exc.exception.code, 2)

    def test_auto_login_prompts_before_query_and_reuses_one_login(self):
        link = self.complete_link()
        self.enable_services(1)
        prompts = []

        def display(prompt):
            self.assertEqual(self.issuer.tokens, [])
            self.assertEqual(self.data.calls, [])
            self.assertEqual(self.keyring.items, {})
            self.assertNotIn(self.issuer.challenge["device_code"], repr(prompt))
            self.assertEqual(prompt.url, link)
            self.assertEqual(prompt.user_code, "ABCD-2345")
            prompts.append(prompt)

        with (
            patch.object(oauth.time, "sleep"),
            patch("webbrowser.open", side_effect=AssertionError),
            patch.object(oauth, "CallbackServer", side_effect=AssertionError),
            redirect_stdout(io.StringIO()) as out,
            api.auto_login(on_prompt=display),
        ):
            self.assertEqual(self.issuer.device_requests, 0)
            query("/v1/updates", payload={"vp_bgp_ids": "17"})
            with api.get_session("events") as events:
                events.get("/route_leak_summary")
        self.assertEqual(len(prompts), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(self.issuer.device_requests, 1)
        self.assertEqual(len(self.data.calls), 1)
        self.assertEqual(self.data.calls[0][2], {"vp_bgp_ids": "17"})
        self.assertEqual(self.data.calls[0][3]["Authorization"], "Bearer access-1")
        self.assertEqual(self.events.calls[0][3]["Authorization"], "Bearer events-1")
        self.assertEqual(api.status(), "Signed in")
        query()
        self.assertEqual(len(self.issuer.tokens), 1)

    def test_auto_login_prints_only_public_fields_before_polling(self):
        link = self.complete_link()
        with redirect_stdout(io.StringIO()) as out, api.auto_login():

            def at_poll(_delay):
                self.assertIn(link, out.getvalue())
                self.assertIn("Confirm the code ABCD-2345", out.getvalue())
                self.assertEqual(self.data.calls, [])

            with patch.object(oauth.time, "sleep", side_effect=at_poll):
                query()
        for secret in ("x" * 43, "access-1", "refresh-1", "device_code", "Bearer"):
            self.assertNotIn(secret, out.getvalue())
        with patch.object(oauth.time, "sleep"):
            self.assertIn(link, self.command("login", "--device"))

    def test_auto_login_never_prompts_for_a_key_or_existing_login(self):
        with api.auto_login(on_prompt=lambda _: self.fail("unexpected sign-in")):
            with patch.dict(os.environ, BGP_API_KEY="existing-key"):
                query()
            self.login()
            query()
            self.data.statuses = [403]
            with self.assertRaises(api.OAuthError):
                query()
            self.data.statuses = [401]
            self.issuer.token_error = "invalid_grant"
            with self.assertRaisesRegex(api.OAuthError, "revoked"):
                query()
        self.assertEqual(self.issuer.device_requests, 0)
        self.assertEqual(len(self.data.calls), 4)

    def test_auto_login_refreshes_or_reauthorizes_before_sending(self):
        self.login()
        prompts = []
        with (
            patch.object(oauth.time, "sleep"),
            patch("time.time", return_value=time.time() + 3700),
            api.auto_login(on_prompt=prompts.append),
        ):
            query()
            self.assertEqual(prompts, [])
            self.issuer.poll_errors = ["invalid_grant"]
            with patch("time.time", return_value=time.time() + 3700):
                query()
        self.assertEqual(len(prompts), 1)
        self.assertEqual(prompts[0].url, self.issuer.origin + "/device")
        self.assertEqual(self.issuer.device_requests, 1)
        self.assertEqual(len(self.data.calls), 2)

    def test_auto_login_denial_and_timeout_leave_no_credentials_or_query(self):
        self.complete_link()
        prompts = []
        self.issuer.poll_errors = ["access_denied"]
        with (
            patch.object(oauth.time, "sleep"),
            api.auto_login(on_prompt=prompts.append),
            self.assertRaisesRegex(api.OAuthError, "denied"),
        ):
            query()
        with (
            api.auto_login(on_prompt=prompts.append, timeout=0),
            self.assertRaisesRegex(api.OAuthError, "expired"),
        ):
            query()
        with self.assertRaisesRegex(api.OAuthError, "No local login"):
            query()
        self.assertEqual(self.issuer.device_requests, 2)
        self.assertEqual(self.data.calls, [])
        self.assertEqual(self.keyring.items, {})

    def test_auto_login_does_not_replace_a_concurrent_login(self):
        def change_login(_prompt):
            self.login()

        with (
            patch.object(oauth.time, "sleep"),
            api.auto_login(on_prompt=change_login),
            self.assertRaisesRegex(api.OAuthError, "active login changed"),
        ):
            query()
        self.assertEqual(self.data.calls, [])
        self.assertEqual(oauth._Client().store.load().client_id, "native")
        self.assertEqual(self.issuer.revoked, {"client_id": "pybgproutesapi", "token": "refresh-2"})

    def test_malformed_complete_links_never_reach_the_caller(self):
        good = self.complete_link()
        prompts = []
        for uri in (
            None,
            7,
            good + "#fragment",
            good + "&next=evil",
            good + "&user_code=ABCD-2345",
            good.replace("ABCD-2345", "ABCD-9999"),
            "https://evil.invalid/device?user_code=ABCD-2345",
            good.replace("/device?", "/elsewhere?"),
        ):
            self.issuer.challenge["verification_uri_complete"] = uri
            with (
                self.subTest(uri=uri),
                api.auto_login(on_prompt=prompts.append),
                self.assertRaisesRegex(api.OAuthError, "Invalid device"),
            ):
                query()
        self.assertEqual(prompts, [])
        self.assertEqual(self.data.calls, [])
        self.assertEqual(self.issuer.tokens, [])
        self.assertFalse(self.keyring.items)

    def test_public_api_checks_expired_login_before_sending(self):
        self.login()
        self.issuer.token_error = "invalid_grant"
        with (
            patch("time.time", return_value=time.time() + 3700),
            api.get_session("as-explorer") as explorer,
            self.assertRaisesRegex(api.OAuthError, "revoked"),
        ):
            explorer.get("/asn_info_fast")
        self.assertEqual(self.explorer.calls, [])
        self.assertEqual(api.status(), "Signed out")

    def test_public_services_never_receive_a_data_token_or_key(self):
        self.login()
        for key in ("", "existing-key"):
            with patch.dict(os.environ, BGP_API_KEY=key), api.get_session("events") as events:
                events.get("/route_leak_summary")
                headers = self.events.calls[-1][3]
                self.assertNotIn("Authorization", headers)
                self.assertNotIn("x-api-key", headers)
        with self.assertRaises(ValueError):
            api.get_session("events", api_key="data-only")
        with (
            api.get_session("events", require_auth=True) as events,
            self.assertRaises(api.OAuthError),
        ):
            events.get("/route_leak_summary")

    def test_sessions_refuse_cross_origin_credentials_and_redirects(self):
        self.enable_services(1)
        with patch.object(oauth.time, "sleep"):
            self.command("login", "--device")
        with self.assertRaises(ValueError):
            api.get_session("other")
        with (
            api.get_session("events", base_url=self.explorer.origin) as wrong,
            self.assertRaises(api.OAuthError),
        ):
            wrong.get("/path")
        self.assertEqual(self.explorer.calls, [])
        with api.get_session("events") as events:
            for path in (
                "//other.example",
                "https://other.example",
                "/\\other.example",
                "/path#extra",
            ):
                with self.assertRaises(ValueError):
                    events.get(path)
            self.events.statuses = [302]
            with self.assertRaises(api.BGPAPIError):
                events.get("/redirect")
        self.assertEqual(len(self.events.calls), 1)

    def test_untrusted_or_repeated_service_tokens_are_not_saved(self):
        self.enable_services(1)
        with patch.object(oauth.time, "sleep"), redirect_stdout(io.StringIO()):
            for field, value in (
                ("resource", self.data.origin),
                ("access_token", "access-2"),
                ("access_token", "events-1"),
            ):
                self.enable_services(1)
                self.issuer.token_fields["service_tokens"]["as-explorer"][field] = value
                with self.assertRaises(api.OAuthError):
                    api.login(device=True)
            self.issuer.metadata["bgproutes_services"]["events"] = "https://other.example"
            with self.assertRaises(api.OAuthError):
                api.login(device=True)
        self.assertFalse(self.keyring.items)

    def test_device_login_polling_and_refresh(self):
        self.issuer.poll_errors = ["authorization_pending", "slow_down", "authorization_pending"]
        with (
            patch.object(oauth, "CallbackServer", side_effect=AssertionError),
            patch("webbrowser.open", side_effect=AssertionError),
            patch.object(oauth.time, "sleep") as sleep,
        ):
            output = self.command("login", "--device")
        self.assertEqual([args[0][0] for args in sleep.call_args_list], [1, 1, 6, 6])
        self.assertIn(self.issuer.origin + "/device", output)
        self.assertIn("ABCD-2345", output)
        self.assertNotIn("x" * 43, output)
        self.assertEqual(
            self.issuer.device_form,
            {"resource": self.data.origin, "scope": "bgp:read", "client_id": "pybgproutesapi"},
        )
        self.assertEqual(
            self.issuer.tokens[-1],
            {
                "client_id": "pybgproutesapi",
                "grant_type": settings.config.OAUTH_DEVICE_GRANT,
                "device_code": "x" * 43,
                "resource": self.data.origin,
            },
        )
        old = oauth._Client().store.load()
        self.data.statuses = [401, 200]
        query()
        self.assertEqual(self.issuer.tokens[-1]["grant_type"], "refresh_token")
        self.assertEqual(old.login_id, oauth._Client().store.load().login_id)
        with patch.object(oauth.time, "sleep"):
            self.command("login", "--device")
        with self.assertRaisesRegex(api.OAuthError, "active login changed"):
            oauth._Client().credentials(rejected=old)
        self.command("logout")
        self.assertFalse(self.keyring.items)

    def test_device_rejects_bad_metadata_and_verification_uri(self):
        with patch.object(oauth.time, "sleep", side_effect=AssertionError):
            for url in ("https://other.invalid/device", self.issuer.origin + "/device?code=evil"):
                self.issuer.challenge["verification_uri"] = url
                with self.assertRaisesRegex(api.OAuthError, "Invalid device"):
                    api.login(device=True)
            self.issuer.metadata.pop("device_authorization_endpoint")
            with self.assertRaisesRegex(api.OAuthError, "does not support"):
                api.login(device=True)
        self.assertFalse(self.issuer.tokens)

    def test_device_denial_expiry_and_backoff(self):
        with redirect_stdout(io.StringIO()), patch.object(oauth.time, "sleep") as sleep:
            for error, message in (("access_denied", "denied"), ("expired_token", "expired")):
                self.issuer.poll_errors = [error]
                with self.assertRaisesRegex(api.OAuthError, message):
                    api.login(device=True)
            self.assertFalse(self.keyring.items)
            with self.assertRaisesRegex(api.OAuthError, "expired"):
                api.login(device=True, timeout=0)
            sleep.reset_mock()
            with (
                patch.object(
                    oauth._Client,
                    "exchange",
                    side_effect=[oauth._PollAgain("timeout"), api.OAuthError("denied")],
                ),
                self.assertRaisesRegex(api.OAuthError, "denied"),
            ):
                api.login(device=True)
            self.assertEqual([entry.args[0] for entry in sleep.call_args_list], [1, 2])

    def test_status_shows_only_display_metadata_and_never_uses_the_network(self):
        self.enable_services(1)
        grant_end = int(time.time()) + 7200
        self.issuer.token_fields.update(
            api_key_excerpt="Ab_9-Xyz",
            grant_expires_at=grant_end,
            account_email="alice@example.org",
            rate_limits={
                "max_request_per_hour": 2500,
                "max_bytes_per_hour": 125_000_000,
                "max_execution_time_per_hour": 45.5,
            },
        )
        with patch.object(oauth.time, "sleep"):
            self.command("login", "--device")
        with patch.object(oauth, "_request", side_effect=AssertionError):
            info = api.status_details()
            self.assertEqual(api.status(), "Signed in")
            self.assertEqual(info.api_key_excerpt, "Ab_9-Xyz")
            self.assertEqual(info.account_email, "alice@example.org")
            self.assertNotIn(info.account_email, repr(info))
            self.assertEqual(info.rate_limits, api.RateLimits(2500, 125_000_000, 45.5))
            self.assertEqual(info.grant_expires_at, grant_end)
            self.assertEqual(info.services, ("data", "as-explorer", "events"))
            self.assertTrue(info.has_refresh_token)
            compact = self.command("status")
            self.assertIn("Ab_9-Xyz", compact)
            self.assertNotIn(info.account_email, compact)
            self.assertNotIn("Requests/h", compact)
            output = self.command("status", "-v")
            self.assertNotIn("status --refresh", output)
            self.assertRegex(output, r"Account email\s+alice@example\.org")
            self.assertRegex(output, r"Requests/h\s+2,500")
            self.assertRegex(output, r"Data transfer/h\s+125 MB")
            self.assertRegex(output, r"Execution time/h\s+45\.5 s")
            for value in ("Ab_9-Xyz", "Device code", self.data.origin, self.issuer.origin,
                          "Data API, AS Explorer, Events", "UTC", "Grant expires"):
                self.assertIn(value, output)
            with patch.dict(os.environ, BGP_API_KEY="private-override"):
                override = self.command("status", "--verbose")
                self.assertIn("BGP_API_KEY", override)
            for value in ("private-override", "access-1", "refresh-1", "events-1", "as-explorer-1"):
                self.assertNotIn(value, output + override + repr(info))
            with patch.object(oauth.time, "time", return_value=grant_end + 1):
                self.assertEqual(api.status(), "Login expired")

    def test_status_refresh_upgrades_an_existing_device_login_without_a_data_query(self):
        signed_out = self.command("status", "-v")
        self.assertIn("Signed out", signed_out)
        self.assertNotIn("Account email", signed_out)
        with self.assertRaisesRegex(api.OAuthError, "No local login"):
            api.status_details(refresh=True)
        with patch.object(oauth.time, "sleep"):
            self.command("login", "--device")
        saved = json.loads(next(iter(self.keyring.items.values())))
        self.assertTrue({"api_key_excerpt", "account_email", "rate_limits"}.isdisjoint(saved))
        self.assertIn("status --refresh", self.command("status", "--verbose"))
        self.assertEqual(len(self.issuer.tokens), 1)
        self.issuer.token_fields["api_key_excerpt"] = "api-key"
        self.assertIn("api-key", self.command("status", "--refresh"))
        self.assertEqual(self.issuer.tokens[-1]["grant_type"], "refresh_token")
        self.assertEqual(self.issuer.device_requests, 1)
        self.assertEqual(api.status_details().api_key_excerpt, "api-key")
        self.assertEqual(len(self.issuer.tokens), 2)
        # A previous release saved the key excerpt without account or limit details.
        self.assertIn("status --refresh", self.command("status", "-v"))
        self.issuer.token_fields.update(
            account_email="alice@example.org",
            rate_limits={
                "max_request_per_hour": 0,
                "max_bytes_per_hour": 1_500_000,
                "max_execution_time_per_hour": 60,
            },
        )
        self.assertIn("alice@example.org", self.command("status", "--refresh"))
        cached = self.command("status", "-v")
        self.assertRegex(cached, r"Requests/h\s+0")
        self.assertRegex(cached, r"Data transfer/h\s+1\.5 MB")
        self.assertRegex(cached, r"Execution time/h\s+60 s")
        self.assertEqual(len(self.issuer.tokens), 3)
        self.assertEqual(self.data.calls, [])
        self.command("logout")
        self.assertIsNone(api.status_details().api_key_excerpt)
        self.assertIsNone(api.status_details().account_email)
        self.assertIsNone(api.status_details().rate_limits)

    def test_status_rejects_malformed_display_metadata(self):
        limits = dict(max_request_per_hour=10, max_bytes_per_hour=100, max_execution_time_per_hour=1)
        for field, value in (
            ("api_key_excerpt", "entire-api-key"),
            ("api_key_excerpt", "abc\nxyz"),
            ("api_key_excerpt", 12),
            ("grant_expires_at", "unsafe"),
            ("account_email", "al\x1b[2Jice@example.org"),
            ("account_email", "alice@example.org\nOther text"),
            ("account_email", 12),
            ("rate_limits", "unsafe"),
            ("rate_limits", {}),
            ("rate_limits", dict(limits, max_request_per_hour=True)),
            ("rate_limits", dict(limits, max_bytes_per_hour=-1)),
            ("rate_limits", dict(limits, max_execution_time_per_hour=float("inf"))),
        ):
            with self.subTest(field=field, value=value):
                self.issuer.token_fields = {field: value}
                with patch.object(oauth.time, "sleep"), redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(api.OAuthError, "Invalid OAuth credentials"):
                        api.login(device=True)
                self.assertEqual(api.status(), "Signed out")

    def test_browser_signin_pkce_and_cli_logout(self):
        self.assertIn("Signed out", self.command("status"))
        self.login(cli=True)
        self.assertIn("Signed in", self.command("status"))
        self.assertIn("Browser", self.command("status", "--verbose"))
        self.assertIsNone(api.status_details().api_key_excerpt)
        registration = self.issuer.registration
        params = self.issuer.authorization
        (form,) = self.issuer.tokens
        self.assertEqual(registration["token_endpoint_auth_method"], "none")
        self.assertIn("refresh_token", registration["grant_types"])
        self.assertEqual(registration["redirect_uris"], [params["redirect_uri"]])
        self.assertRegex(params["redirect_uri"], r"^http://127\.0\.0\.1:\d+/callback$")
        self.assertEqual(params["resource"], self.data.origin)
        self.assertEqual(params["scope"], "bgp:read")
        self.assertEqual(form["resource"], self.data.origin)
        self.assertEqual(form["redirect_uri"], params["redirect_uri"])
        self.assertEqual(form["code"], "one-time-code")
        self.assertEqual(form["client_id"], "native")
        self.assertNotIn("client_secret", form)
        self.assertEqual(params["code_challenge_method"], "S256")
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        self.assertEqual(
            params["code_challenge"], base64.urlsafe_b64encode(digest).decode().rstrip("=")
        )
        self.assertIn("Signed out", self.command("logout"))
        self.assertEqual(self.issuer.revoked, {"client_id": "native", "token": "refresh-1"})
        self.assertFalse(self.keyring.items)
        with self.assertRaisesRegex(api.OAuthError, "bgproutes login"):
            query()

    def test_parallel_refresh_rotates_once_and_retries_only_one_401(self):
        self.login()
        with patch("time.time", return_value=time.time() + 3700), ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda _: query("/v1/routers"), range(4)))
        self.assertEqual(len(self.issuer.tokens), 2)
        self.assertEqual(
            self.issuer.tokens[-1],
            {
                "grant_type": "refresh_token",
                "resource": self.data.origin,
                "refresh_token": "refresh-1",
                "client_id": "native",
            },
        )
        self.data.statuses = [401, 200]
        query("/v1/updates", payload={"vp_bgp_ids": "17"})
        self.assertEqual(self.issuer.tokens[-1]["refresh_token"], "refresh-2")
        self.assertEqual(self.data.calls[-1][3]["Authorization"], "Bearer access-3")
        self.assertEqual(self.data.calls[-1][2], self.data.calls[-2][2])
        self.data.statuses = [401, 401]
        with self.assertRaises(api.OAuthError):
            query("/v1/routers")
        self.assertEqual(len(self.issuer.tokens), 4)

    def test_revoked_refresh_discards_local_session(self):
        self.login()
        self.issuer.token_error = "invalid_grant"
        self.data.statuses = [401]
        with self.assertRaisesRegex(api.OAuthError, "revoked"):
            query("/v1/routers")
        self.assertEqual(api.status(), "Signed out")
        self.assertEqual(len(self.data.calls), 1)

    def test_retry_cannot_use_another_login(self):
        self.login()
        client = oauth._Client()
        previous = client.credentials()
        client.store.save(
            _credentials.Credentials("other-client", "other-token", None, int(time.time()) + 600)
        )
        with self.assertRaisesRegex(api.OAuthError, "login changed"):
            client.credentials(rejected=previous)
        self.assertEqual(len(self.issuer.tokens), 1)

    def test_login_can_replace_corrupted_credentials(self):
        self.login()
        (key,) = self.keyring.items.keys()
        self.keyring.items[key] = "invalid"
        with self.assertRaises(api.OAuthError):
            api.status()
        self.login()
        self.assertEqual(api.status(), "Signed in")

    def test_refresh_without_replacement_keeps_previous_refresh_token(self):
        self.login()
        original_exchange = oauth._request

        def omit_refresh(url, **kwargs):
            result = original_exchange(url, **kwargs)
            if url.endswith("/token"):
                result.pop("refresh_token")
            return result

        self.data.statuses = [401]
        with patch.object(oauth, "_request", side_effect=omit_refresh):
            query("/v1/routers")
        self.assertEqual(oauth._Client().store.load().refresh_token, "refresh-1")

    def test_data_calls_never_open_a_browser(self):
        with patch("webbrowser.open") as browser, self.assertRaises(api.OAuthError):
            query()
        browser.assert_not_called()
        self.assertEqual(self.data.calls, [])

    def test_forbidden_rate_limit_and_redirect_are_never_retried(self):
        self.login()
        self.data.statuses = [403, 429, 302]
        with self.assertRaises(api.OAuthError):
            query()
        self.assertEqual(query().status_code, 429)
        with self.assertRaises(api.BGPAPIError):
            query()
        self.assertEqual(len(self.data.calls), 3)
        self.assertEqual(len(self.issuer.tokens), 1)

    def test_logout_clears_credentials_on_revocation_failure(self):
        self.login()
        self.issuer.revoke_status = 503
        with self.assertRaisesRegex(api.OAuthError, "revocation"):
            api.logout()
        self.assertFalse(self.keyring.items)

    def test_session_is_bound_to_both_issuer_and_resource(self):
        self.login()
        with self.assertRaises(api.OAuthError):
            query(base_url="https://other.example")
        with (
            patch.dict(os.environ, BGP_OAUTH_ISSUER="https://other.example"),
            self.assertRaises(api.OAuthError),
        ):
            query("/v1/routers")
        for origin in (
            "http://other.example",
            "https://u@other.example",
            "https://bgproutes.io/mcp",
        ):
            with self.assertRaises(api.OAuthError):
                query(base_url=origin)
        self.assertEqual(self.data.calls, [])

    def test_rejects_mismatched_metadata_or_unsafe_endpoint(self):
        for key, value in (
            ("issuer", "https://other.example"),
            ("token_endpoint", self.issuer.origin + ".other.example/token"),
            ("code_challenge_methods_supported", ["plain"]),
        ):
            with patch.dict(self.issuer.metadata, {key: value}), self.assertRaises(api.OAuthError):
                api.login(device=False)
        self.assertFalse(self.issuer.tokens)

    def test_callback_issuer_and_denial(self):
        for params in (
            {"iss": "https://other.example"},
            {"error": "access_denied"},
            {"error": "invalid_target"},
        ):
            self.issuer.callback = params
            with self.assertRaises(api.OAuthError):
                self.login()
        self.assertFalse(self.issuer.tokens)
        self.assertFalse(self.keyring.items)

    def test_bad_callback_does_not_consume_the_login(self):
        def browser(url):
            params = dict(parse_qsl(urlsplit(url).query))
            redirect = params["redirect_uri"]

            def visit():
                invalid = {"code": "fake-code", "state": "wrong", "iss": self.issuer.origin}
                wrong = requests.get(redirect, params=invalid, timeout=4)
                self.assertEqual(wrong.status_code, 400)
                duplicate = requests.get(
                    redirect, params=list(invalid.items()) + [("state", params["state"])], timeout=4
                )
                self.assertEqual(duplicate.status_code, 400)
                return requests.get(url, timeout=4)

            self.visit = self.executor.submit(visit)
            return True

        with patch.object(self, "browser", browser):
            self.login()
        self.assertEqual(self.issuer.tokens[0]["code"], "one-time-code")

    def test_timeout_and_invalid_token(self):
        with (
            patch("webbrowser.open", return_value=True),
            self.assertRaisesRegex(api.OAuthError, "timed out"),
        ):
            api.login(device=False, timeout=0.01)
        self.issuer.token_fields = {"resource": "https://bgproutes.io/mcp"}
        with self.assertRaises(api.OAuthError):
            self.login()
        self.assertFalse(self.keyring.items)

    def test_stored_values_and_keyring_errors_are_redacted(self):
        self.login()
        self.assertNotIn("access-1", repr(oauth._Client().store.load()))
        with patch.object(self.keyring, "get_password", side_effect=RuntimeError("refresh-1")):
            with self.assertRaises(api.OAuthError) as error:
                api.status()
            self.assertNotIn("refresh-1", str(error.exception))
