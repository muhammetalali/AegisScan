from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send
from django.middleware.csrf import (
    CSRF_SECRET_LENGTH,
    InvalidTokenFormat,
    _check_token_format,
    _does_token_match,
)


class CookieCSRFMiddleware:
    """Fail closed on unsafe cookie-authenticated requests.

    Bearer authentication is not ambient browser authority and is left alone.
    Cookie authentication requires Django's ``csrftoken`` double-submit value
    in ``X-CSRFToken``. When a browser supplies Origin, it must also be the
    request's own origin or an explicitly configured CORS origin.
    """

    SAFE_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS', 'TRACE'})

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_origins: Iterable[str] = (),
        auth_cookie_name: str = 'aegis_access',
        csrf_cookie_name: str = 'csrftoken',
        csrf_header_name: str = 'X-CSRFToken',
    ) -> None:
        self.app = app
        self.allowed_origins = {origin.rstrip('/') for origin in allowed_origins if origin}
        self.auth_cookie_name = auth_cookie_name
        self.csrf_cookie_name = csrf_cookie_name
        self.csrf_header_name = csrf_header_name

    @staticmethod
    def _bearer_authenticated(request: Request) -> bool:
        scheme, separator, credentials = request.headers.get('authorization', '').partition(' ')
        return bool(separator and credentials.strip() and scheme.lower() == 'bearer')

    @staticmethod
    def _same_origin(request: Request, origin: str) -> bool:
        host = request.headers.get('host', '')
        if not host:
            return False
        default_port = {'http': '80', 'https': '443'}.get(request.url.scheme)
        origin_without_default_port = origin
        if default_port and origin.endswith(f':{default_port}'):
            origin_without_default_port = origin[:-(len(default_port) + 1)]
        return origin_without_default_port == f'{request.url.scheme}://{host}'

    def _origin_allowed(self, request: Request) -> bool:
        origin = request.headers.get('origin')
        if origin is None:
            return True
        normalized = origin.rstrip('/')
        return normalized in self.allowed_origins or self._same_origin(request, normalized)

    def _double_submit_valid(self, request: Request) -> bool:
        cookie_token = request.cookies.get(self.csrf_cookie_name, '')
        header_token = request.headers.get(self.csrf_header_name, '')
        if not cookie_token or len(cookie_token) != CSRF_SECRET_LENGTH:
            return False
        try:
            _check_token_format(cookie_token)
            _check_token_format(header_token)
        except InvalidTokenFormat:
            return False
        # Django's /auth/csrf/ endpoint returns a masked token while the cookie
        # retains the raw secret. Use Django's own compatible comparison so a
        # valid browser token is unmasked before the constant-time comparison.
        return _does_token_match(header_token, cookie_token)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] != 'http' or scope.get('method', 'GET').upper() in self.SAFE_METHODS:
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        cookie_authenticated = (
            bool(request.cookies.get(self.auth_cookie_name))
            and not self._bearer_authenticated(request)
        )
        if cookie_authenticated and (
            not self._origin_allowed(request) or not self._double_submit_valid(request)
        ):
            response: Any = JSONResponse(
                status_code=403,
                content={'detail': 'CSRF verification failed'},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
