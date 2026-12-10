import logging
import re
import warnings

from django.conf import settings
from django.contrib import auth, messages
from django.core.exceptions import MultipleObjectsReturned
from django.shortcuts import redirect
from django.utils.module_loading import import_string
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache

from authlib.admin_oauth.checks import accepts_user_data
from authlib.views import LOGIN_START_FAILED, retrieve_next, set_next_cookie


logger = logging.getLogger("authlib.admin_oauth")

ADMIN_OAUTH_PATTERNS = settings.ADMIN_OAUTH_PATTERNS
ADMIN_OAUTH_LOGIN_HINT = "admin-oauth-login-hint"
ADMIN_OAUTH_CREATE_USER_CALLBACK = getattr(
    settings,
    "ADMIN_OAUTH_CREATE_USER_CALLBACK",
    None,
)
ADMIN_OAUTH_PROMPT = "admin_oauth_prompt"


@never_cache
@set_next_cookie
def admin_oauth(request, client_class=None):
    if not client_class:
        messages.error(request, _("No client provided."))
        return redirect("admin:login")

    # Check if client has valid credentials
    if not getattr(client_class, "client_id", None) or not getattr(
        client_class, "client_secret", None
    ):
        messages.error(request, _("OAuth client not properly configured."))
        return redirect("admin:login")

    authorization_params = {
        "login_hint": request.COOKIES.get(ADMIN_OAUTH_LOGIN_HINT, ""),
        "prompt": client_class.prompt
        if request.session.pop(ADMIN_OAUTH_PROMPT, False)
        else "",
    }
    client = client_class(request, authorization_params=authorization_params)

    if all(key not in request.GET for key in ("code", "oauth_token")):
        try:
            return redirect(client.get_authentication_url())
        except Exception:
            # E.g. the OpenID Connect discovery document couldn't be fetched.
            # Not shown to the visitor, the message may contain internals.
            logger.exception("Starting the OAuth login failed")
            messages.error(request, LOGIN_START_FAILED)
            return redirect("admin:login")

    try:
        user_data = client.get_user_data()
    except Exception as exc:
        messages.error(request, exc)
        messages.error(request, _("Error while fetching user data. Please try again."))
        return redirect("admin:login")

    email = user_data.get("email")
    if email:
        tried = []
        for pattern, user_mail in ADMIN_OAUTH_PATTERNS:
            match = re.search(pattern, email)
            if match:
                if callable(user_mail):
                    user_mail = user_mail(match)  # noqa: PLW2901
                tried.append(user_mail)
                try:
                    user = auth.authenticate(email=user_mail)
                except MultipleObjectsReturned:
                    messages.warning(
                        request,
                        _(
                            "Skipping {} because multiple users exist with this address."
                        ).format(user_mail),
                    )
                    continue
                if not user and ADMIN_OAUTH_CREATE_USER_CALLBACK:
                    _create_user(request, user_mail, user_data)
                    user = auth.authenticate(email=user_mail)
                if user and user.is_staff:
                    auth.login(request, user)
                    messages.success(request, _("Welcome, {}!").format(user))
                    response = redirect(retrieve_next(request) or "admin:index")
                    response.set_cookie(
                        ADMIN_OAUTH_LOGIN_HINT, email, expires=30 * 86400
                    )
                    return response

        # The visitor only gets to know about their own address; the
        # addresses our patterns produced are for the site's operators, since
        # they would tell anyone with an OAuth account how ADMIN_OAUTH_PATTERNS
        # is configured. They are the interesting part when debugging a failing
        # login: a pattern which doesn't match the whole address makes
        # match[0]-style callables return e.g. "@example.com".
        logger.warning(
            "No active staff user for %r (patterns produced %s)",
            email,
            ", ".join(map(repr, tried)) if tried else "no addresses",
        )
        messages.error(
            request, _("No matching staff users for email address '%s'") % email
        )
        request.session[ADMIN_OAUTH_PROMPT] = True
    else:
        messages.error(request, _("Could not determine your email address."))
    response = redirect("admin:login")
    response.delete_cookie(ADMIN_OAUTH_LOGIN_HINT)
    return response


def _create_user(request, email, user_data):
    fn = import_string(ADMIN_OAUTH_CREATE_USER_CALLBACK)
    if accepts_user_data(fn):
        fn(request, email, user_data=user_data)
    else:
        warnings.warn(
            f"ADMIN_OAUTH_CREATE_USER_CALLBACK ({ADMIN_OAUTH_CREATE_USER_CALLBACK!r})"
            " doesn't accept a user_data keyword argument. Calling it without"
            " user_data is deprecated.",
            DeprecationWarning,
            stacklevel=2,
        )
        fn(request, email)


def create_superuser(request, email, **kwargs):
    user_model = auth.get_user_model()
    if user_model.objects.filter(email=email).exists() is False:
        user = user_model(email=email, is_active=True, is_staff=True, is_superuser=True)
        if user.USERNAME_FIELD != "email":
            setattr(user, user.USERNAME_FIELD, email)
        user.save()
