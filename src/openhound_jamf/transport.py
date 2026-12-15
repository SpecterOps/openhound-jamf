import re
from threading import local
from urllib.parse import urlsplit

from dlt.sources.helpers.requests.retry import Client
from dlt.sources.helpers.rest_client.client import RESTClient
from dlt.sources.helpers.rest_client.paginators import SinglePagePaginator
from requests import PreparedRequest, Request, Response
from requests.adapters import BaseAdapter
from requests.utils import parse_dict_header, parse_list_header

from .auth import JamfAuth, JamfCredentials, TokenSnapshot


_AUTH_CHALLENGE = re.compile(r"([a-zA-Z][\w-]*)(?:[ \t]+(?![ \t]*=)(.+))?")
_DIRECTORY_SEARCH = re.compile(r"/api/v1/cloud-idp/[^/]+/test-(?:user|group)/?")
_DEFAULT_PORT = {"http": 80, "https": 443}


def _bearer_error(header: str) -> str | None:
    is_bearer = False
    for part in parse_list_header(header):
        challenge = _AUTH_CHALLENGE.fullmatch(part)
        if challenge:
            scheme, part = challenge.groups()
            is_bearer = scheme.lower() == "bearer"
        if is_bearer and part:
            for name, value in parse_dict_header(part).items():
                if name.strip().lower() == "error":
                    return value
    return None


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parsed = urlsplit(url)
    port = parsed.port if parsed.port is not None else _DEFAULT_PORT.get(parsed.scheme)
    return parsed.scheme, parsed.hostname, port


class JamfTokenAdapter(BaseAdapter):
    """Apply Jamf bearer authentication before Requests dispatches response hooks."""

    def __init__(self, delegate: BaseAdapter, auth: JamfAuth, base_url: str):
        self._delegate = delegate
        self._auth = auth
        self._origin = _origin(base_url)
        self._base_path = urlsplit(base_url).path.rstrip("/")

    def send(self, request: PreparedRequest, *args, **kwargs) -> Response:
        url = request.url
        if not url or _origin(url) != self._origin:
            return self._delegate.send(request, *args, **kwargs)
        path = urlsplit(url).path
        if not path.startswith(f"{self._base_path}/"):
            return self._delegate.send(request, *args, **kwargs)
        path = path.removeprefix(self._base_path)
        if path.startswith(("/api/v1/auth/", "/api/v1/oauth/")):
            return self._delegate.send(request, *args, **kwargs)

        token = self._auth.get_token()
        response = self._send_with_token(request, token, *args, **kwargs)
        if (
            response.status_code != 401
            or getattr(request, "_jamf_auth_replayed", False)
            or not self._can_replay(request, path)
        ):
            return response

        error = _bearer_error(response.headers.get("WWW-Authenticate", ""))
        if error == "insufficient_scope":
            return response

        try:
            replacement = self._auth.refresh_after_401(
                token, invalid_token=error == "invalid_token"
            )
        except BaseException:
            response.close()
            raise
        if replacement is None:
            return response

        response.close()
        # DLT can resend this PreparedRequest after a transient transport error.
        setattr(request, "_jamf_auth_replayed", True)
        return self._send_with_token(request, replacement, *args, **kwargs)

    @staticmethod
    def _can_replay(request: PreparedRequest, path: str) -> bool:
        if request.body is not None and not isinstance(request.body, (str, bytes)):
            return False
        return request.method in {"GET", "HEAD"} or (
            request.method == "POST" and _DIRECTORY_SEARCH.fullmatch(path) is not None
        )

    def _send_with_token(
        self, request: PreparedRequest, token: TokenSnapshot, *args, **kwargs
    ) -> Response:
        # Session keeps the original request for redirects. Only the copy sent
        # to the matching Jamf origin carries our bearer header.
        authenticated = request.copy()
        authenticated.headers["Authorization"] = f"Bearer {token.value}"
        return self._delegate.send(authenticated, *args, **kwargs)

    def close(self) -> None:
        self._delegate.close()


class JamfTransport:
    """Give each worker a DLT REST client with the collection's shared auth."""

    def __init__(self, credentials: JamfCredentials):
        self._auth = JamfAuth(credentials)
        self._base_url = credentials.host
        self._http_client = Client(raise_for_status=False)
        self._local = local()

    @property
    def client(self) -> RESTClient:
        client = getattr(self._local, "client", None)
        if client is None:
            session = self._http_client.session
            base_url = Request("GET", self._base_url).prepare().url
            assert base_url is not None
            scheme = urlsplit(base_url).scheme
            delegate = session.get_adapter(base_url)
            session.mount(
                f"{scheme}://", JamfTokenAdapter(delegate, self._auth, base_url)
            )
            client = self._local.client = RESTClient(
                base_url=self._base_url,
                headers={"accept": "application/json"},
                paginator=SinglePagePaginator(),
                session=session,
            )
        return client
