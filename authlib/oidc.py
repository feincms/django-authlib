import base64
import hashlib
import json
import os
import secrets
import time

import requests
from django.conf import settings
from django.core.cache import cache
from requests_oauthlib import OAuth2Session


OIDC_OAUTH_STATE_SESSION_KEY = "oidc-oauth-state"


def _pkce_pair():
    """Return an RFC 7636 ``(verifier, challenge)`` pair for ``S256``."""
    # 32 random bytes, as recommended by RFC 7636, section 4.1
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class OIDCClient:
    """OpenID Connect client using the authorization code flow

    Configured with the ``OIDC_ISSUER``, ``OIDC_CLIENT_ID`` and
    ``OIDC_CLIENT_SECRET`` settings, or by subclassing and setting the
    attributes of the same name (lowercased). The endpoints are fetched from
    the issuer's ``.well-known/openid-configuration`` unless
    ``authorization_base_url`` and ``token_url`` are set.

    Every login is bound to the request which started it three times over:
    the ``state`` parameter (CSRF), PKCE (a leaked or injected authorization
    code cannot be redeemed without the verifier which never left the
    session) and the ``nonce`` echoed in the ID token.

    The ID token's signature isn't verified: it is received directly from
    the token endpoint over TLS, which OpenID Connect Core 3.1.3.7 accepts
    in place of the signature. Its claims are checked. Never store the token
    and use it later; that would require verifying the signature.

    Several logins may be pending at the same time, e.g. when a browser
    restores multiple tabs; each is stored under its own ``state``.
    """

    issuer = getattr(settings, "OIDC_ISSUER", None)
    client_id = getattr(settings, "OIDC_CLIENT_ID", None)
    client_secret = getattr(settings, "OIDC_CLIENT_SECRET", None)
    scope = ["openid", "email", "profile"]
    # Used by authlib.admin_oauth when the visitor has to (re-)authenticate.
    prompt = "login"

    # Leave unset to use the discovery document.
    authorization_base_url = None
    token_url = None

    session_key = OIDC_OAUTH_STATE_SESSION_KEY
    # The oldest pending logins are dropped so that abandoned ones don't pile
    # up in the session. Sessions may be stored in a cookie, which browsers
    # limit to about 4 KB.
    max_pending_logins = 5
    discovery_timeout = 3600
    # Seconds to wait for the provider, for the discovery document and the
    # token exchange alike. Without one, a provider which accepts connections
    # but never answers would keep the request (and its thread) forever.
    timeout = 10
    # Allowed clock skew in seconds when checking the ID token's expiry.
    leeway = 60

    def __init__(self, request, *, login_hint=None, authorization_params=None):
        # Providers don't always return the scope which was requested, e.g.
        # Google adds the full URL of the userinfo scopes.
        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"

        self._request = request
        # Popped (not just read) so that the values of an authorization
        # request can only ever be used to validate a single callback.
        state = request.GET.get("state")
        self._pending = self.pop_pending_login(state) if state else None
        self._session = OAuth2Session(
            self.client_id,
            scope=self.scope,
            redirect_uri=request.build_absolute_uri("."),
            state=state if self._pending else None,
        )
        self._login_hint = login_hint
        self._authorization_params = dict(authorization_params or {})
        # The token response, once get_user_data() validated it.
        self.token = None

    def generate_state(self):
        """Return a new, unguessable ``state`` for an authorization request"""
        return secrets.token_urlsafe(32)

    def store_pending_login(self, state, pending):
        """Remember the values which the callback for ``state`` needs

        Requests which run at the same time may overwrite each other's session
        data. Override this method and ``pop_pending_login()`` to store the
        values elsewhere, e.g. in a cache shared by all processes. They have to
        stay bound to the visitor's browser: a ``state`` which is accepted from
        any browser doesn't protect against CSRF.
        """
        logins = self._get_pending_logins()
        logins[state] = pending
        self._request.session[self.session_key] = dict(
            list(logins.items())[-self.max_pending_logins :]
        )

    def pop_pending_login(self, state):
        """Return and forget the values for ``state``, ``None`` if unknown"""
        logins = self._get_pending_logins()
        if (pending := logins.pop(state, None)) is not None:
            self._request.session[self.session_key] = logins
        return pending

    def _get_pending_logins(self):
        logins = self._request.session.get(self.session_key)
        if not isinstance(logins, dict):
            return {}
        # Earlier releases stored a single login's values (strings) directly.
        return {
            state: pending
            for state, pending in logins.items()
            if isinstance(pending, dict)
        }

    def get_configuration(self):
        """Return the provider's discovery document, cached"""
        cache_key = f"authlib-oidc-configuration:{self.issuer}"
        if (configuration := cache.get(cache_key)) is None:
            response = requests.get(
                f"{self.issuer.rstrip('/')}/.well-known/openid-configuration",
                timeout=self.timeout,
            )
            response.raise_for_status()
            configuration = response.json()
            # OpenID Connect Discovery 1.0, section 4.3
            if configuration.get("issuer") != self.issuer:
                raise ValueError(
                    f"The discovery document is for the issuer"
                    f" {configuration.get('issuer')!r}, not {self.issuer!r}."
                )
            cache.set(cache_key, configuration, self.discovery_timeout)
        return configuration

    def get_authorization_base_url(self):
        return (
            self.authorization_base_url
            or self.get_configuration()["authorization_endpoint"]
        )

    def get_token_url(self):
        return self.token_url or self.get_configuration()["token_endpoint"]

    def get_authentication_url(self):
        code_verifier, code_challenge = _pkce_pair()
        nonce = secrets.token_urlsafe(32)
        self._authorization_params.setdefault("login_hint", self._login_hint)
        # Passed explicitly: OAuth2Session would reuse the state it knows.
        authorization_url, state = self._session.authorization_url(
            self.get_authorization_base_url(),
            state=self.generate_state(),
            code_challenge=code_challenge,
            code_challenge_method="S256",
            nonce=nonce,
            **self._authorization_params,
        )
        self.store_pending_login(
            state, {"code_verifier": code_verifier, "nonce": nonce}
        )
        return authorization_url

    def get_user_data(self):
        if not self._pending:
            # No (or an already consumed) authorization request is pending
            # for this state and session -- refuse to proceed instead of silently
            # skipping CSRF state validation.
            raise ValueError("No pending OAuth2 authorization request found.")

        token = self._session.fetch_token(
            self.get_token_url(),
            client_secret=self.client_secret,
            authorization_response=self._request.build_absolute_uri(
                self._request.get_full_path()
            ),
            code_verifier=self._pending["code_verifier"],
            timeout=self.timeout,
        )
        if not (id_token := token.get("id_token")):
            raise ValueError("The token response contains no ID token.")
        claims = self._parse_id_token(id_token)
        self.validate_claims(claims)
        # Only exposed once the ID token proved that the response belongs to
        # this login. It contains credentials: don't log it.
        self.token = token
        return self.get_user_data_from_claims(claims)

    def _parse_id_token(self, id_token):
        """Return the ID token's claims without verifying its signature"""
        try:
            payload = id_token.split(".")[1]
            payload += "=" * (-len(payload) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
        except (IndexError, ValueError):
            return {}
        return claims if isinstance(claims, dict) else {}

    def is_valid_issuer(self, claims):
        return claims.get("iss") == self.issuer

    def validate_claims(self, claims):
        """Raise ``ValueError`` unless the ID token is meant for this login

        OpenID Connect Core 3.1.3.7, minus the signature (see the class
        docstring).
        """
        if not self.is_valid_issuer(claims):
            raise ValueError("The ID token was issued by an unexpected issuer.")

        audience = claims.get("aud")
        audience = [audience] if isinstance(audience, str) else audience or []
        if self.client_id not in audience:
            raise ValueError("The ID token was issued to a different client.")
        if (len(audience) > 1 or "azp" in claims) and claims.get(
            "azp"
        ) != self.client_id:
            raise ValueError("The ID token was issued to a different client.")

        expires = claims.get("exp")
        if not isinstance(expires, (int, float)) or expires + self.leeway < time.time():
            raise ValueError("The ID token has expired.")

        if not secrets.compare_digest(
            str(claims.get("nonce", "")), self._pending["nonce"]
        ):
            raise ValueError("The ID token belongs to a different login.")

    def get_user_data_from_claims(self, claims):
        """Return the data for ``email_login``; override for other claims"""
        if claims.get("email_verified") in {True, "true"}:
            return {"email": claims.get("email"), "full_name": claims.get("name")}
        return {}
