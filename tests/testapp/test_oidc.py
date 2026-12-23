import base64
import hashlib
import json
import time
from unittest.mock import patch
from urllib.parse import parse_qs, parse_qsl, urlparse

import requests_mock
from django.contrib.sessions.backends.db import SessionStore
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase

from authlib.google import GoogleOAuth2Client
from authlib.little_auth.models import User
from authlib.oidc import OIDC_OAUTH_STATE_SESSION_KEY
from testapp.urls import ExampleOIDCClient


ISSUER = "https://idp.example.com/realms/test"
CONFIGURATION = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
    "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
}


def id_token(**claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
    return f"header.{payload.decode()}.signature"


def valid_claims(expected_nonce, **claims):
    return {
        "iss": ISSUER,
        "aud": "test-client",
        "exp": time.time() + 300,
        "nonce": expected_nonce,
        "email": "oidc@example.com",
        "email_verified": True,
        "name": "OIDC User",
    } | claims


class OIDCTest(TestCase):
    def setUp(self):
        cache.clear()
        self.mocker = requests_mock.Mocker()
        self.mocker.start()
        self.addCleanup(self.mocker.stop)
        self.discovery = self.mocker.get(
            f"{ISSUER}/.well-known/openid-configuration", json=CONFIGURATION
        )

    def start(self, client):
        response = client.get("/oauth/oidc/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response["Location"].startswith(CONFIGURATION["authorization_endpoint"])
        )
        return dict(parse_qsl(urlparse(response["Location"]).query))

    def mock_token(self, **response):
        return self.mocker.post(
            CONFIGURATION["token_endpoint"],
            json={"access_token": "123", "token_type": "Bearer"} | response,
        )

    def callback(self, client, params):
        response = client.get(f"/oauth/oidc/?code=bla&state={params['state']}")
        return response, [str(m) for m in response.wsgi_request._messages]

    def test_authorization_request(self):
        params = self.start(Client())
        self.assertEqual(params["client_id"], "test-client")
        self.assertEqual(params["response_type"], "code")
        self.assertEqual(params["redirect_uri"], "http://testserver/oauth/oidc/")
        self.assertEqual(params["scope"], "openid email profile")
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertTrue(params["nonce"])

    def test_success(self):
        client = Client()
        params = self.start(client)
        token = self.mock_token(id_token=id_token(**valid_claims(params["nonce"])))

        response, messages = self.callback(client, params)
        self.assertEqual(messages, [])
        self.assertRedirects(response, "/?login=1", fetch_redirect_response=False)
        self.assertEqual(User.objects.get().email, "oidc@example.com")

        # The verifier sent to the token endpoint matches the challenge sent
        # to the authorization endpoint.
        verifier = parse_qs(token.last_request.text)["code_verifier"][0]
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        self.assertEqual(challenge, params["code_challenge"])

        # The discovery document was fetched once and cached.
        self.assertEqual(self.discovery.call_count, 1)

        # Neither request can hang forever.
        self.assertEqual(self.discovery.last_request.timeout, 10)
        self.assertEqual(token.last_request.timeout, 10)

    def test_rejected_claims(self):
        cases = [
            ({"iss": "https://evil.example.com"}, "unexpected issuer"),
            ({"aud": "other-client"}, "different client"),
            ({"aud": ["test-client", "other-client"]}, "different client"),
            ({"azp": "other-client"}, "different client"),
            ({"exp": time.time() - 3600}, "expired"),
            ({"exp": None}, "expired"),
            ({"nonce": "forged"}, "different login"),
        ]
        for claims, error in cases:
            with self.subTest(claims=claims):
                client = Client()
                params = self.start(client)
                self.mock_token(
                    id_token=id_token(**valid_claims(params["nonce"], **claims))
                )
                response, messages = self.callback(client, params)
                self.assertRedirects(response, "/login/", fetch_redirect_response=False)
                self.assertIn(error, messages[0])
                self.assertFalse(User.objects.exists())

    def test_missing_nonce(self):
        client = Client()
        params = self.start(client)
        claims = valid_claims(params["nonce"])
        del claims["nonce"]
        self.mock_token(id_token=id_token(**claims))
        _response, messages = self.callback(client, params)
        self.assertIn("different login", messages[0])

    def test_multiple_audiences_with_azp(self):
        client = Client()
        params = self.start(client)
        self.mock_token(
            id_token=id_token(
                **valid_claims(
                    params["nonce"], aud=["test-client", "api"], azp="test-client"
                )
            )
        )
        _response, messages = self.callback(client, params)
        self.assertEqual(messages, [])
        self.assertTrue(User.objects.exists())

    def test_unverified_email(self):
        client = Client()
        params = self.start(client)
        self.mock_token(
            id_token=id_token(**valid_claims(params["nonce"], email_verified=False))
        )
        _response, messages = self.callback(client, params)
        self.assertEqual(messages, ["Did not get an email address. Please try again."])

    def test_no_id_token(self):
        client = Client()
        params = self.start(client)
        self.mock_token()
        _response, messages = self.callback(client, params)
        self.assertIn("no ID token", messages[0])

    def test_callback_is_single_use(self):
        client = Client()
        params = self.start(client)
        self.mock_token(id_token=id_token(**valid_claims(params["nonce"])))
        self.callback(client, params)
        client.logout()

        _response, messages = self.callback(client, params)
        self.assertIn("No pending OAuth2 authorization request", messages[0])

    def test_parallel_logins(self):
        """Every tab finishes the login it started, in any order"""
        client = Client()
        first = self.start(client)
        second = self.start(client)
        self.assertNotEqual(first["state"], second["state"])

        for params in (first, second):
            token = self.mock_token(id_token=id_token(**valid_claims(params["nonce"])))
            response, messages = self.callback(client, params)
            self.assertEqual(messages, [])
            self.assertEqual(response.status_code, 302)
            verifier = parse_qs(token.last_request.text)["code_verifier"][0]
            digest = hashlib.sha256(verifier.encode()).digest()
            self.assertEqual(
                base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
                params["code_challenge"],
            )

    def test_state_of_another_browser(self):
        params = self.start(Client())
        client = Client()
        self.start(client)
        _response, messages = self.callback(client, params)
        self.assertIn("No pending OAuth2 authorization request", messages[0])

    def test_abandoned_logins_are_dropped(self):
        client = Client()
        states = [self.start(client)["state"] for _ in range(12)]
        self.assertEqual(
            list(client.session[OIDC_OAUTH_STATE_SESSION_KEY]), states[-10:]
        )

    def test_pending_request_from_older_release(self):
        for pending in (
            # Before PKCE and nonce: the bare state.
            "abc",
            # Before parallel logins: the values of the only login.
            {"state": "abc", "code_verifier": "v", "nonce": "n"},
        ):
            for state in ("abc", "nonce"):
                with self.subTest(pending=pending, state=state):
                    request = RequestFactory().get(
                        f"/oauth/oidc/?code=bla&state={state}"
                    )
                    request.session = SessionStore()
                    request.session[OIDC_OAUTH_STATE_SESSION_KEY] = pending
                    with self.assertRaisesRegex(ValueError, "No pending"):
                        ExampleOIDCClient(request).get_user_data()

    def test_discovery_issuer_mismatch(self):
        self.discovery = self.mocker.get(
            f"{ISSUER}/.well-known/openid-configuration",
            json=CONFIGURATION | {"issuer": "https://evil.example.com"},
        )
        request = RequestFactory().get("/oauth/oidc/")
        request.session = SessionStore()
        with self.assertRaisesRegex(ValueError, "discovery document"):
            ExampleOIDCClient(request).get_authentication_url()

    def test_parse_id_token(self):
        request = RequestFactory().get("/oauth/oidc/")
        request.session = SessionStore()
        client = ExampleOIDCClient(request)
        self.assertEqual(client._parse_id_token("invalid"), {})
        self.assertEqual(client._parse_id_token("a.b"), {})
        self.assertEqual(client._parse_id_token(id_token()[:-10] + "."), {})
        self.assertEqual(client._parse_id_token("a.WzFd.c"), {})  # [1]
        self.assertEqual(client._parse_id_token(id_token(a=1)), {"a": 1})

    def test_discovery_failure_in_view(self):
        self.mocker.get(f"{ISSUER}/.well-known/openid-configuration", status_code=503)
        with self.assertLogs("authlib", "ERROR") as logs:
            response = Client().get("/oauth/oidc/")
        self.assertRedirects(response, "/login/", fetch_redirect_response=False)
        self.assertEqual(
            [str(m) for m in response.wsgi_request._messages],
            ["Could not start the login with the provider. Please try again later."],
        )
        self.assertIn("503", logs.output[0])

    def test_start_failure_in_admin_view(self):
        with (
            patch.object(
                GoogleOAuth2Client,
                "get_authentication_url",
                side_effect=ConnectionError("internal.example.com unreachable"),
            ),
            self.assertLogs("authlib.admin_oauth", "ERROR"),
        ):
            response = Client().get("/admin/__oauth__/")
        self.assertRedirects(response, "/admin/login/", fetch_redirect_response=False)
        messages = [str(m) for m in response.wsgi_request._messages]
        self.assertEqual(
            messages,
            ["Could not start the login with the provider. Please try again later."],
        )

    def test_token(self):
        request = RequestFactory().get("/oauth/oidc/")
        request.session = SessionStore()
        start = ExampleOIDCClient(request)
        params = dict(parse_qsl(urlparse(start.get_authentication_url()).query))
        self.assertIsNone(start.token)
        pending = request.session[OIDC_OAUTH_STATE_SESSION_KEY]

        def callback():
            # A fresh callback for the same pending login each time.
            callback_request = RequestFactory().get(
                f"/oauth/oidc/?code=bla&state={params['state']}"
            )
            callback_request.session = request.session
            request.session[OIDC_OAUTH_STATE_SESSION_KEY] = dict(pending)
            return ExampleOIDCClient(callback_request)

        # Not exposed when the ID token is rejected.
        self.mock_token(id_token=id_token(**valid_claims("forged")), refresh_token="r")
        client = callback()
        with self.assertRaisesRegex(ValueError, "different login"):
            client.get_user_data()
        self.assertIsNone(client.token)

        token = id_token(**valid_claims(params["nonce"]))
        self.mock_token(id_token=token, refresh_token="r")
        client = callback()
        client.get_user_data()
        self.assertEqual(client.token["access_token"], "123")
        self.assertEqual(client.token["refresh_token"], "r")
        self.assertEqual(client.token["id_token"], token)
