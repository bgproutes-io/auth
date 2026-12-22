"""Headless logins and installation-specific OAuth defaults."""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bgproutes_auth import _credentials, oauth
from bgproutes_auth._linux_keyring import LinuxKeyring
from bgproutes_auth.utils.config import MyConfig, _installation_defaults
from bgproutes_auth.utils.errors import OAuthError


class KeyringTests(unittest.TestCase):
    def setUp(self):
        self.store = _credentials.CredentialStore("https://id.invalid", "https://api.invalid")

    def test_locked_desktop_store_does_not_switch_backends(self):
        with (
            patch("bgproutes_auth._credentials._native_keyring") as native,
            patch("bgproutes_auth._linux_keyring.LinuxKeyring") as kernel,
        ):
            native.return_value.get_password.side_effect = RuntimeError("private message")
            with self.assertRaisesRegex(OAuthError, "Cannot access the OS keyring"):
                self.store.load()
            kernel.assert_not_called()

    def test_unrecognized_backend_uses_linux_keyring(self):
        with (
            patch("keyring.get_keyring", return_value=object()),
            patch.object(sys, "platform", "linux"),
            patch("bgproutes_auth._linux_keyring.LinuxKeyring") as kernel,
        ):
            kernel.return_value.get_password.return_value = None
            self.assertIsNone(self.store.load())
            self.store.delete()
            kernel.assert_called_once_with()
            kernel.return_value.delete_password.assert_called_once_with(self.store.service, "oauth")

    def test_blocked_kernel_keyring_does_not_write_a_file(self):
        with (
            patch("keyring.get_keyring", return_value=object()),
            patch.object(sys, "platform", "linux"),
            patch("bgproutes_auth._linux_keyring.LinuxKeyring", side_effect=PermissionError),
            self.assertRaisesRegex(OAuthError, "kernel keyring is unavailable"),
        ):
            self.store.check_available()

    @unittest.skipUnless(sys.platform == "linux", "Requires Linux")
    def test_linux_keyring_shared_with_an_independent_process(self):
        try:
            ring = LinuxKeyring()
        except (OSError, AttributeError):
            self.skipTest("Linux persistent keyrings are unavailable")
        # Never read or replace a real login.
        service = "bgproutes_auth-test-" + secrets.token_hex(16)
        program = (
            "import sys; from bgproutes_auth._linux_keyring import LinuxKeyring; "
            "print(LinuxKeyring().get_password(sys.argv[1], 'oauth'))"
        )

        def read():
            return subprocess.check_output(
                [sys.executable, "-B", "-c", program, service], text=True, timeout=10
            ).strip()

        self.assertIsNone(ring.get_password(service, "oauth"))
        try:
            for value in ("first", "replacement"):
                ring.set_password(service, "oauth", value)
                self.assertEqual(read(), value)
        finally:
            ring.delete_password(service, "oauth")
        self.assertEqual(read(), "None")


class InstallationDefaultsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for context in (patch.dict(os.environ), patch.object(sys, "prefix", temp.name)):
            context.start()
            self.addCleanup(context.stop)
        for name in ("BGP_OAUTH_ISSUER", "BGP_API_BASE_URL", "BGP_API_KEY", "BGP_API_TIMEOUT"):
            os.environ.pop(name, None)
        _installation_defaults.cache_clear()
        self.addCleanup(_installation_defaults.cache_clear)
        self.path = Path(temp.name) / "etc" / "bgproutes_auth" / "oauth.json"
        self.path.parent.mkdir(parents=True)

    def test_new_profile_takes_precedence_over_previous_auth_directory(self):
        old = self.path.parents[1] / "bgproutes_oauth" / "oauth.json"
        old.parent.mkdir()
        profile = {"issuer": "https://id.example", "api_base_url": "https://old.example"}
        old.write_text(json.dumps(profile))
        self.assertEqual(oauth._Client().resource, "https://old.example")
        self.path.write_text(json.dumps({**profile, "api_base_url": "https://new.example"}))
        _installation_defaults.cache_clear()
        self.assertEqual(oauth._Client().resource, "https://new.example")

    def test_legacy_profile_and_explicit_configuration(self):
        old = self.path.parents[1] / "pybgproutesapi" / "oauth.json"
        old.parent.mkdir()
        old.write_text(
            json.dumps({"issuer": "https://id.example", "api_base_url": "https://old.example"})
        )
        self.assertEqual(oauth._Client().resource, "https://old.example")
        custom = self.path.parent / "settings.conf"
        custom.write_text("BGP_API_BASE_URL=https://new.example\nBGP_API_TIMEOUT=55\n")
        self.assertEqual(MyConfig(custom).BGP_API_BASE_URL, "https://new.example")
        os.environ["BGP_API_BASE_URL"] = "https://env.example"
        self.assertEqual(MyConfig(custom).BGP_API_BASE_URL, "https://env.example")
        self.assertEqual(MyConfig(custom).BGP_API_TIMEOUT, 55)

    def test_only_client_options_can_be_overridden(self):
        custom = self.path.parent / "settings.conf"
        custom.write_text(
            "# Overrides\n\n BGP_API_TIMEOUT = 2.5\nBGP_API_KEY=ignored\n"
            "OAUTH_KEYRING_SERVICE=other\n"
        )
        settings = MyConfig(custom)
        self.assertEqual(settings.BGP_API_TIMEOUT, 2.5)
        self.assertFalse(hasattr(settings, "BGP_API_KEY"))
        self.assertEqual(settings.OAUTH_KEYRING_SERVICE, "pybgproutesapi")
        os.environ["BGP_API_TIMEOUT"] = "10"
        self.assertEqual(MyConfig(custom).BGP_API_TIMEOUT, 10)
        os.environ["BGP_API_TIMEOUT"] = "invalid"
        with self.assertRaisesRegex(OAuthError, "BGP_API_TIMEOUT"):
            MyConfig(custom)

    def test_default_and_custom_remote_servers(self):
        default = oauth._Client()
        self.assertEqual(default.resource, "https://api.bgproutes.io")
        self.assertEqual(default.issuer, "https://oauth.bgproutes.io")
        os.environ["BGP_API_BASE_URL"] = "https://api.example.org/"
        custom = oauth._Client()
        self.assertEqual(custom.resource, "https://api.example.org")
        self.assertEqual(custom.issuer, default.issuer)
        self.assertNotEqual(custom.store.service, default.store.service)

    def test_profile_only_affects_oauth_and_allows_overrides(self):
        settings = {"issuer": "https://issuer.example.org", "api_base_url": "http://127.0.0.1:8080"}
        self.path.write_text(json.dumps(settings))
        client = oauth._Client()
        self.assertEqual(client.issuer, settings["issuer"])
        self.assertEqual(client.resource, settings["api_base_url"])
        self.assertEqual(oauth.api_url(api_key=True), "https://api.bgproutes.io")
        os.environ["BGP_OAUTH_ISSUER"] = "https://another.example.org/"
        os.environ["BGP_API_BASE_URL"] = "https://api.example.org/"
        self.assertEqual(oauth._Client().issuer, "https://another.example.org")
        self.assertEqual(oauth.api_url(api_key=True), "https://api.example.org")
        self.assertEqual(oauth.api_url(), "https://api.example.org")
        self.assertEqual(
            oauth._Client("https://explicit.example.org").resource, "https://explicit.example.org"
        )

    def test_invalid_profiles_do_not_silently_select_production(self):
        for value in (
            "bad json",
            "{}",
            '{"issuer":"https://id.example","api_base_url":"http://api.example"}',
        ):
            with self.subTest(value=value), self.assertRaises(OAuthError):
                self.path.write_text(value)
                oauth._Client()
        self.assertEqual(oauth.api_url(api_key=True), "https://api.bgproutes.io")
