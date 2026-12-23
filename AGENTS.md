# django-authlib

Authentication utilities for Django: a minimal custom user app
(`little_auth`), OAuth2/OAuth1 login clients (Google, Microsoft, Facebook,
Twitter), magic-link ("passwordless") email login, an `admin_oauth` app for
SSO-gating the Django admin login page, and a small role-based permissions
backend (`authlib.roles` / `authlib.backends.RolePermissionsBackend`).

Published to PyPI as `django-authlib`. Repo: feincms/django-authlib.

## Dev workflow

- Run tests: `cd tests && python manage.py test` (uses `tests/testapp/settings.py`,
  sqlite in-memory DB, no external network calls — OAuth providers are mocked
  with `requests_mock`). That needs a prepared virtualenv; `tox` always works
  and is the way to go without one, e.g. `tox -e py314-dj61` for a single
  environment (see `tox.ini` for the matrix).
- Lint: `ruff check authlib/` (ruff config lives in `pyproject.toml`).
- Pre-commit hooks (ruff, ruff-format, django-upgrade, biome, etc.) run on
  commit; don't bypass them with `--no-verify`.
- Install for local dev: `pip install -e ".[tests]"`.
- Commit feature by feature: one self-contained change per commit,
  together with its tests and its documentation (`CHANGELOG.rst`, `README.rst`,
  this file). Don't lump unrelated changes together.
- Commit messages carry no attribution: no `Co-Authored-By` trailers, no
  "generated with" footers.

## Layout

- `authlib/base_user.py`, `authlib/little_auth/` — abstract `BaseUser` +
  concrete `little_auth.User` (email-as-username, obfuscated `__str__`/
  `get_full_name` via `_obfuscate()` in `little_auth/models.py`).
- `authlib/backends.py` — `EmailBackend` (auth by email, no password) and
  `RolePermissionsBackend` (delegates `has_perm` to a per-role callback via
  `RoleField._role_has_perm`, enumerates all permissions by testing every
  known `Permission` against that callback).
- `authlib/checks.py` — system check for the `PermissionsBackend` →
  `RolePermissionsBackend` rename, registered from every one of authlib's
  `AppConfig.ready()` methods (`authlib`, `little_auth`, `admin_oauth`),
  since `authlib` itself is an optional `INSTALLED_APPS` entry. Registering
  the same function repeatedly is a no-op.
- `authlib/roles.py` — `RoleField` (a `CharField` with choices sourced from
  `settings.AUTHLIB_ROLES`) and `allow_deny_globs`, a ready-made callback for
  allow/deny fnmatch-style permission rules.
- `authlib/views.py` — generic `login`, `oauth2`, `email_registration`,
  `logout` views usable in any project's urlconf.
- `authlib/email.py` — magic-link signing (`django.core.signing.TimestampSigner`)
  and mail rendering (`render_to_mail`, subject = first non-empty line of the
  `.txt` template, body = the rest).
- `authlib/google.py`, `authlib/microsoft.py`, `authlib/facebook.py`,
  `authlib/twitter.py` — one OAuth client class per provider. Google is an
  `OIDCClient` subclass (see below) with fixed endpoints, so no discovery
  request; it accepts both issuer forms Google documents. Microsoft is one
  too: endpoints derived from `tenant`, the issuer validated against the
  token's own `tid` (with `common` any tenant can sign in, so there's no
  fixed issuer), and the `xms_edov` email logic in
  `get_user_data_from_claims()`. Facebook and
  Twitter aren't OpenID Connect and stay self-contained.
- `authlib/oidc.py` — `OIDCClient`, a generic OpenID Connect client
  (discovery, PKCE, `nonce`, ID token claim checks). Configured by settings
  (`OIDC_ISSUER`, ...) or subclass attributes; the values of
  each pending login live under their own `state` in the dict at
  `session_key`, popped on the callback (`store_pending_login()` /
  `pop_pending_login()`; 002.lmvz.ch overrides them to use its cache).
  Always pass a new `state` to `OAuth2Session.authorization_url()`, it reuses
  the one from its constructor otherwise. `client.token`
  exposes the token response, but only after `validate_claims()` passed —
  for projects like 002.lmvz.ch which need the refresh/access token, not
  just `get_user_data()`'s email. The ID token's
  signature is deliberately not verified (no JWKS, no crypto dependency):
  it comes straight from the token endpoint over TLS, which OIDC Core
  3.1.3.7 accepts. Both outgoing requests use `timeout` (10 s): a
  hanging provider must only cost the one login request its thread (each
  ASGI request gets its own via `ThreadSensitiveContext`), never forever. Refresh tokens, RP-initiated and back-channel logout
  (the rest of issue #48) are out of scope: authlib doesn't keep tokens or a
  `sid` → session mapping after the login.
- `authlib/admin_oauth/passwords.py` — `disable_passwords(admin.site)` for
  SSO-only admin sites (login form without inputs, password change page
  replaced by an explanation), plus the two forms it installs.
- `authlib/admin_oauth/` — separate SSO flow for the Django admin login page,
  with regex-pattern-based email→admin-username mapping
  (`ADMIN_OAUTH_PATTERNS`) and optional auto-provisioning
  (`ADMIN_OAUTH_CREATE_USER_CALLBACK`). `checks.py` holds the system checks
  for that setting (registered from `apps.py`'s `ready()`; the app label
  stays `admin_oauth`), including a tiny example-string generator over the
  parsed regex, the checks for `disable_passwords()`
  (`authlib.E011`/`E012`/`W003`), and `authlib.W004` for an
  `ADMIN_OAUTH_CREATE_USER_CALLBACK` without a `user_data` argument (the
  deprecated signature). `accepts_user_data()` is shared with the view, which
  emits a `DeprecationWarning` for the same callbacks; an unimportable
  callback path is left to the view's `ImportError`.

## Known nuances / open items (as of 2026-09-07)

- **`RolePermissionsBackend` used to be `PermissionsBackend` and used to
  authenticate passwords.** It extended `ModelBackend` while the docs
  (rightly, for deny-pattern reasons) tell you to list it _first_, so
  `authenticate(username=…, password=…)` was served by this class in every
  project -- verified by `user.backend` pointing at it after a password
  login. Nobody could see that from the name or the docs. It's a
  `BaseBackend` now: renaming it is what forces projects to notice on
  upgrade (a stale dotted path can't resolve), and `authlib/checks.py` turns
  the resulting lazy `ImproperlyConfigured` into an `authlib.E010` system
  check error with migration instructions. Two consequences worth
  remembering: projects which followed the README's roles example without
  adding `ModelBackend` lose password logins (that's the point, but it needs
  saying), and everyone is logged out once because sessions store the
  authenticating backend's path. Don't add a `PermissionsBackend` alias --
  the whole mechanism depends on the old name being gone.
- **`ADMIN_OAUTH_PATTERNS` callables receive the match, not the address**, so
  `match[0]` is only the _matched part_ of the address. The natural-looking
  `(r"@example\.com$", lambda match: match[0])` therefore resolves to
  `"@example.com"` and can never authenticate anyone — silently, because the
  visitor just gets "No matching staff users for email address ..." naming
  _their_ address, which looks perfectly fine. Seen in the wild on
  bernergesundheit.ch (2026-09-07): SSO was dead for a whole domain and
  everyone quietly kept using passwords. Two mitigations, both deliberately
  shaped:
  - `checks.py` cannot reason about a callable, so it _runs_ it: generate an
    example address from the pattern's own parse tree (`re._parser`, falling
    back to `sre_parse` before 3.11), pass the match in, and validate what
    comes back (`authlib.E004`). The generator is only a probe factory and is
    self-verifying — a candidate must be a valid email address _and_ actually
    match the pattern before it's used, and unsupported nodes (lookarounds,
    backreferences, ...) raise `_UnsupportedError` so the pattern is skipped
    silently. Failure mode is "says nothing", never a false alarm; keep it
    that way if you extend it, and don't grow it into a general regex
    inverter. Callables which raise or return `None` for the probe are only
    warnings (`authlib.W001`/`W002`) — a probe address is not representative
    for a callable doing per-user dict lookups. Note the check reads
    `settings.ADMIN_OAUTH_PATTERNS` while the view keeps a module-level
    snapshot from import time, so the existing tests patching
    `views.ADMIN_OAUTH_PATTERNS` are invisible to it (intentional — a
    deployment gets checked on the setting).
  - the view logs a warning to the `authlib.admin_oauth` logger listing
    _every_ address the patterns produced (`tried`), which is the piece that
    actually explains a failed login. It deliberately does **not** go into the
    `messages.error()` shown in the browser: anyone with an account at the
    OAuth provider can reach that view, and the resolved addresses would leak
    how `ADMIN_OAUTH_PATTERNS` is configured, internal alias accounts
    included. Logging all of them also sidesteps the "which pattern do we
    report?" question when several match.
- **OAuth2 `state` (CSRF) is now validated** for Google/Microsoft/Facebook
  logins (Twitter/OAuth1 was already fine — it independently binds
  `oauth_token` to the Django session server-side). Previously each request
  instantiated a fresh `OAuth2Session`, so the `state` generated in
  `get_authentication_url()` was never persisted, and
  `requests_oauthlib`/`oauthlib` silently skip state validation when
  `state=None` (`if state and params.get('state') != state`) — meaning the
  OAuth2 callback had no CSRF protection at all (an attacker could complete
  their own OAuth dance and hand a victim's browser the resulting
  `code`/`state`, logging the victim into the attacker's linked account).
  Fixed by persisting `state` in `request.session` across the redirect and
  rejecting callbacks with no matching pending state (raises `ValueError`
  in `get_user_data()`, caught by the existing generic error handling in
  `views.oauth2` / `admin_oauth.views.admin_oauth`). This means the two
  legs of the OAuth2 dance (start redirect, then callback) must now happen
  within the same session — true for every real browser, but the test
  suite previously skipped the start leg in ~10 places and had to be
  updated to do the real round-trip (see `start_oauth()` /
  `_authorized_client()` helpers in `tests/testapp/test_authlib.py`).
  Caveat: the one-time-use part (`session.pop()`) only really holds with a
  server-side `SESSION_ENGINE` (db/cache/file). With `signed_cookies`
  sessions there's no server-side record to delete — popping just tells the
  client to move on via a new `Set-Cookie`, but an old copy of the cookie
  (leaked via XSS, a proxy log, browser history, etc.) still carries a
  live, unconsumed `state` and stays validly signed for up to
  `SESSION_COOKIE_AGE` (2 weeks by default). The core forgery protection
  (attacker can't predict/plant a `state` without ever having had a copy of
  a real cookie) is unaffected either way. Prefer a server-side session
  backend if the one-time-use property matters to you.
- **Microsoft's `email` claim is only trusted together with `xms_edov`.**
  Entra ID doesn't verify the `email` claim (an admin of _any_ tenant can set
  it, the "nOAuth" problem), and the default `common` endpoints accept every
  tenant. `preferred_username` is used first: for Entra accounts it is the
  UPN, whose domain must be verified in the user's tenant, and Microsoft
  accounts verify their sign-in addresses. The `email` claim is only the
  fallback for a `preferred_username` which isn't an email address, and only
  when `xms_edov` (an optional claim the app registration has to request) is
  true. Microsoft's own docs say not to authorize on `email` or `upn` at all
  and to use `oid`; this library maps logins to users by email by design, so
  this is the closest safe reading of that advice.
- **Magic links (`authlib/email.py`) are intentionally reusable until
  expiry**, not single-use — left that way on purpose, not just because it
  was already tested. `tests/testapp/test_registration.py::test_registration`
  explicitly re-clicks the same link multiple times (including from a fresh
  `Client()`, simulating another device/session) and expects it to keep
  working until the max_age (or until the user is deactivated).
  Considered making links single-use (cache-backed, consumed on first
  successful login), but corporate email gateways and antivirus products
  routinely GET-prefetch every link in an email before the recipient ever
  opens it ("link preflighting" / Safe Links-style scanning) — naive
  single-use would burn the link before the real user clicks it. The
  correct fix (validate on GET, only consume on a subsequent POST/click)
  would change the view's contract for every downstream project using
  `authlib.views.email_registration` or hand-rolling their own view around
  `authlib.email.decode()`, and since this library ships no default
  templates, it'd also require every consumer to add a new confirmation
  template. Decided to hold off rather than ship a partial/breaking fix;
  document the tradeoff (reusable-until-expiry, replayable if the link
  leaks within the expiry window) instead. If this gets revisited, the
  GET-validates/POST-consumes split is the right shape.
- **`disable_passwords()` (`admin_oauth/passwords.py`) can only be half a
  form-level feature.** The login half is a form (`AdminSite.login_form`), and
  that's the right place: `AdminSite` is its only consumer, and
  `AuthenticationForm.clean()` is where `authenticate()` happens, so refusing
  there means no password reaches a backend. An authentication
  backend cannot do this job — `authenticate()` is global and a backend has no
  way to know it is serving the admin login form. The password change half
  _cannot_ work that way: `AdminSite.password_change_form` only exists in
  Django 6.0 and better, so on 3.2--5.2 setting it does nothing at all. Hence
  the instance-level replacement of `AdminSite.password_change`, and hence its
  one weakness: `get_urls()` captures the bound method, so a call which arrives
  after `site.urls` was built silently leaves the page open. `authlib.E012`
  detects exactly that by comparing `callback.__wrapped__` (set by
  `functools.update_wrapper` inside `AdminSite.get_urls`'s `wrap()`) against
  `site.password_change`; `password_change_form` is set as well, which is what
  still refuses in that situation on Django 6.0+.
- **The checks for `disable_passwords()` have to load the URLconf themselves**
  (`_url_patterns()`): projects call it in their ROOT_URLCONF, and
  `CheckRegistry.run_checks()` snapshots the list of checks before running any
  of them, so registering a check from `disable_passwords()` would be too late
  to ever run. Registering unconditionally and loading the URLconf from inside
  the check inverts that ordering. A URLconf which cannot be loaded produces no
  messages at all — Django's own checks report it.
- `authlib.W003` deliberately does _not_ look for `LoginView`. A frontend login
  view with passwords is common and legitimate, and warning about it would be
  noise which gets the whole check silenced — which would take the password
  reset warning down with it. The views it does look for are found by walking
  the URLconf for `view_class` subclasses, not by `reverse()`ing names, so
  namespaced and renamed URLs are caught too (and
  `password_reset_confirm`, which cannot be reversed without arguments).
- `RolePermissionsBackend.get_user_permissions()` must never cache results when
  `obj is not None` — role callbacks can decide differently per object, so
  caching on the user instance without keying on `obj` leaks stale results
  across objects (fixed 2026-09-07; mirrors how Django's own `ModelBackend`
  bypasses its cache whenever `obj is not None`).
- `_all_perms()` in `backends.py` is a process-lifetime `functools.cache` of
  every `Permission` in the DB — fine in practice since permissions rarely
  change at runtime, but worth remembering if a long-running process needs
  newly-migrated permissions without a restart.
