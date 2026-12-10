from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_email

from authlib.oidc import OIDCClient


MICROSOFT_OAUTH_STATE_SESSION_KEY = "microsoft-oauth-state"


class MicrosoftOAuth2Client(OIDCClient):
    """Microsoft OAuth2 client for django-authlib."""

    # "common" accepts work, school and personal accounts from any tenant;
    # set MICROSOFT_TENANT_ID to a tenant ID (or domain) to only accept
    # accounts of that organization.
    tenant = getattr(settings, "MICROSOFT_TENANT_ID", None) or "common"
    scope = ["openid", "profile", "email"]
    client_id = getattr(settings, "MICROSOFT_CLIENT_ID", None)
    client_secret = getattr(settings, "MICROSOFT_CLIENT_SECRET", None)
    prompt = "select_account"
    session_key = MICROSOFT_OAUTH_STATE_SESSION_KEY

    @property
    def authorization_base_url(self):
        return f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/authorize"

    @property
    def token_url(self):
        return f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token"

    def is_valid_issuer(self, claims):
        # The issuer contains the ID of the user's tenant, which with the
        # "common" endpoints can be any tenant; this is how Microsoft says
        # to validate it for multi-tenant applications.
        tid = claims.get("tid")
        return bool(tid) and (
            claims.get("iss") == f"https://login.microsoftonline.com/{tid}/v2.0"
        )

    def _is_valid_email(self, value):
        if not value:
            return False
        try:
            validate_email(value)
            return True
        except ValidationError:
            return False

    def get_user_data_from_claims(self, claims):
        preferred_username = claims.get("preferred_username")
        # Entra ID doesn't verify the email claim: an administrator of *any*
        # tenant can put any address there, which with the "common" endpoints
        # means logging in as anyone ("nOAuth"). Only use it when Microsoft
        # says that the domain's owner verified it, which requires adding the
        # xms_edov optional claim to the app registration.
        email = (
            claims.get("email") if claims.get("xms_edov") in {True, "true"} else None
        )
        user_email = (
            preferred_username if self._is_valid_email(preferred_username) else email
        )

        return {
            "email": user_email,
            "full_name": claims.get("name"),
        }
