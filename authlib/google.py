from django.conf import settings

from authlib.oidc import OIDCClient


GOOGLE_OAUTH_STATE_SESSION_KEY = "google-oauth-state"


class GoogleOAuth2Client(OIDCClient):
    issuer = "https://accounts.google.com"
    # Known, so no discovery request is necessary.
    authorization_base_url = "https://accounts.google.com/o/oauth2/v2/auth"
    token_url = "https://www.googleapis.com/oauth2/v4/token"
    client_id = getattr(settings, "GOOGLE_CLIENT_ID", None)
    client_secret = getattr(settings, "GOOGLE_CLIENT_SECRET", None)
    prompt = "consent select_account"
    session_key = GOOGLE_OAUTH_STATE_SESSION_KEY

    def is_valid_issuer(self, claims):
        # Google documents both forms.
        return claims.get("iss") in {self.issuer, "accounts.google.com"}
