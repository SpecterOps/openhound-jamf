from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Event
from unittest.mock import Mock

import pytest
from requests import Request, Response, Session

from openhound_jamf import auth as auth_module
from openhound_jamf.auth import IssuedToken, JamfAuth, TokenRenewalError
from openhound_jamf.transport import JamfTokenAdapter


def _start_waiting_request(pool, auth):
    started = Event()

    def get_token():
        started.set()
        return auth.get_token()

    request = pool.submit(get_token)
    assert started.wait(timeout=5)
    with pytest.raises(TimeoutError):
        request.result(timeout=0.05)
    return request


@pytest.mark.parametrize(
    ("credentials", "payload", "endpoint"),
    [
        (
            auth_module.JamfPasswordCredentials(
                host="https://jamf.test", username="user", password="password"
            ),
            {"token": "issued", "expires": "2030-01-01T00:02:00Z"},
            "/api/v1/auth/token",
        ),
        (
            auth_module.JamfClientCredentials(
                host="https://jamf.test", client_id="id", client_secret="secret"
            ),
            {"access_token": "issued", "expires_in": 120},
            "/api/v1/oauth/token",
        ),
    ],
)
def test_jamf_credential_expiry_is_converted_to_monotonic_time(
    monkeypatch, credentials, payload, endpoint
):
    wall_clock = Mock(wraps=datetime)
    wall_clock.now.return_value = datetime(2030, 1, 1, tzinfo=UTC)
    monkeypatch.setattr(auth_module, "datetime", wall_clock)
    monkeypatch.setattr(auth_module, "monotonic", lambda: 20.0)
    post = Mock()
    post.return_value.json.return_value = payload
    monkeypatch.setattr(auth_module.requests, "post", post)

    assert credentials.issue_token() == IssuedToken("issued", 140.0)
    assert post.call_args.args == (f"https://jamf.test{endpoint}",)


def test_initial_token_is_lazy_and_shared():
    issuing = Event()
    release = Event()

    def issue_token():
        issuing.set()
        assert release.wait(timeout=5)
        return IssuedToken(value="initial", expires_at=100)

    credentials = Mock()
    credentials.issue_token.side_effect = issue_token
    auth = JamfAuth(credentials, clock=lambda: 0)
    credentials.issue_token.assert_not_called()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(auth.get_token)
        try:
            assert issuing.wait(timeout=5)
            second = _start_waiting_request(pool, auth)
        finally:
            release.set()
        initial = first.result(timeout=5)
        shared = second.result(timeout=5)

    assert initial.value == shared.value == "initial"
    assert initial.expires_at == shared.expires_at == 100
    assert initial.generation == shared.generation
    credentials.issue_token.assert_called_once_with()


def test_proactive_renewal_blocks_new_requests_at_five_seconds():
    now = 0.0
    renewing = Event()
    release = Event()

    def issue_token():
        if credentials.issue_token.call_count == 1:
            return IssuedToken(value="initial", expires_at=100)
        renewing.set()
        assert release.wait(timeout=5)
        return IssuedToken(value="renewed", expires_at=200)

    credentials = Mock()
    credentials.issue_token.side_effect = issue_token
    auth = JamfAuth(credentials, clock=lambda: now)
    initial = auth.get_token()

    now = 94.999
    assert auth.get_token().generation == initial.generation
    credentials.issue_token.assert_called_once_with()

    now = 95.0
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(auth.get_token)
        try:
            assert renewing.wait(timeout=5)
            second = _start_waiting_request(pool, auth)
        finally:
            release.set()
        renewed = first.result(timeout=5)
        shared = second.result(timeout=5)

    assert renewed.value == shared.value == "renewed"
    assert renewed.expires_at == shared.expires_at == 200
    assert renewed.generation == shared.generation != initial.generation
    assert credentials.issue_token.call_count == 2


def test_failed_proactive_renewal_keeps_only_a_still_valid_token():
    now = 0.0
    credentials = Mock()
    credentials.issue_token.side_effect = [
        IssuedToken(value="initial", expires_at=100),
        RuntimeError("token service unavailable"),
        RuntimeError("token service unavailable"),
    ]
    auth = JamfAuth(credentials, clock=lambda: now)
    initial = auth.get_token()

    now = 95.0
    fallback = auth.get_token()
    assert fallback.value == "initial"
    assert fallback.generation == initial.generation
    assert credentials.issue_token.call_count == 2

    now = 100.0
    with pytest.raises(RuntimeError, match="token service unavailable"):
        auth.get_token()


def test_initial_auth_failure_is_shared_with_existing_waiters():
    now = 0.0
    issuing = Event()
    release = Event()

    def issue_token():
        if credentials.issue_token.call_count > 1:
            return IssuedToken(value="recovered", expires_at=100)
        issuing.set()
        assert release.wait(timeout=5)
        raise RuntimeError("token service unavailable")

    credentials = Mock()
    credentials.issue_token.side_effect = issue_token
    auth = JamfAuth(credentials, clock=lambda: now)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(auth.get_token)
        try:
            assert issuing.wait(timeout=5)
            second = _start_waiting_request(pool, auth)
        finally:
            release.set()
        with pytest.raises(RuntimeError, match="token service unavailable"):
            first.result(timeout=5)
        with pytest.raises(TokenRenewalError) as error:
            second.result(timeout=5)
        assert str(error.value.__cause__) == "token service unavailable"

    credentials.issue_token.assert_called_once_with()
    now = 5.0
    assert auth.get_token().value == "recovered"
    assert credentials.issue_token.call_count == 2


def test_concurrent_401s_share_one_replacement_and_never_renew_the_old_generation():
    renewing = Event()
    release = Event()

    def issue_token():
        if credentials.issue_token.call_count == 1:
            return IssuedToken(value="initial", expires_at=None)
        renewing.set()
        assert release.wait(timeout=5)
        return IssuedToken(value="renewed", expires_at=None)

    credentials = Mock()
    credentials.issue_token.side_effect = issue_token
    auth = JamfAuth(credentials, clock=lambda: 0)
    rejected = auth.get_token()

    with ThreadPoolExecutor(max_workers=3) as pool:
        first = pool.submit(auth.refresh_after_401, rejected, invalid_token=False)
        try:
            assert renewing.wait(timeout=5)
            waiting = _start_waiting_request(pool, auth)
            late = pool.submit(auth.refresh_after_401, rejected, invalid_token=True)
        finally:
            release.set()
        replacement = first.result(timeout=5)
        assert replacement.value == "renewed"
        assert late.result(timeout=5) is waiting.result(timeout=5) is replacement

    assert auth.refresh_after_401(rejected, invalid_token=True) is replacement
    assert auth.refresh_after_401(replacement, invalid_token=False) is None
    assert credentials.issue_token.call_count == 2


def _response(request, status, **headers):
    response = Response()
    response.request = request
    response.url = request.url
    response.status_code = status
    response.headers.update(headers)
    response._content = b""
    response._content_consumed = True
    return response


def test_redirect_to_a_different_origin_does_not_send_the_bearer():
    credentials = Mock()
    credentials.issue_token.return_value = IssuedToken("initial", None)
    delegate = Mock()
    auth = JamfAuth(credentials)
    with Session() as session:
        redirect_target = "https://jamf.test:8443/elsewhere"

        def send(request, **kwargs):
            if request.url == redirect_target:
                return _response(request, 200)
            return _response(request, 302, Location=redirect_target)

        delegate.send.side_effect = send
        session.mount("https://", JamfTokenAdapter(delegate, auth, "https://jamf.test"))
        assert session.get("https://jamf.test/JSSResource/users").status_code == 200

    original, redirect = [call.args[0] for call in delegate.send.call_args_list]
    assert original.headers["Authorization"] == "Bearer initial"
    assert "Authorization" not in redirect.headers
    credentials.issue_token.assert_called_once_with()


def test_transport_retry_does_not_repeat_token_recovery_for_same_request():
    credentials = Mock()
    credentials.issue_token.side_effect = [
        IssuedToken("initial", None),
        IssuedToken("renewed", None),
    ]
    status = iter([401, 503, 401])

    def send(request, **kwargs):
        return _response(
            request,
            next(status),
            **{"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    delegate = Mock()
    delegate.send.side_effect = send
    adapter = JamfTokenAdapter(delegate, JamfAuth(credentials), "https://jamf.test")
    request = Request("GET", "https://jamf.test/JSSResource/users").prepare()

    assert adapter.send(request).status_code == 503
    assert adapter.send(request).status_code == 401
    assert [
        call.args[0].headers["Authorization"] for call in delegate.send.call_args_list
    ] == [
        "Bearer initial",
        "Bearer renewed",
        "Bearer renewed",
    ]
    assert credentials.issue_token.call_count == 2


@pytest.mark.parametrize(
    "expiry",
    [None, True, "-1", "nan", "inf", "invalid"],
    ids=["missing", "boolean", "negative", "nan", "infinity", "malformed"],
)
def test_client_credentials_keep_token_when_expiry_is_unknown(monkeypatch, expiry):
    credentials = auth_module.JamfClientCredentials(
        host="https://jamf.test/", client_id="test-id", client_secret="test-secret"
    )
    post = Mock()
    payload = {"access_token": "issued"}
    if expiry is not None:
        payload["expires_in"] = expiry
    post.return_value.json.return_value = payload
    monkeypatch.setattr(auth_module.requests, "post", post)

    assert credentials.issue_token() == IssuedToken("issued", None)
    post.assert_called_once_with(
        "https://jamf.test/api/v1/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "test-id",
            "client_secret": "test-secret",
        },
        timeout=(5, 10),
    )


@pytest.mark.parametrize("expiry", [None, "not-a-date", "2030-01-01T00:02:00"])
def test_password_credentials_require_timezone_to_infer_expiry(monkeypatch, expiry):
    credentials = auth_module.JamfPasswordCredentials(
        host="https://jamf.test/", username="test-user", password="test-password"
    )
    post = Mock()
    post.return_value.json.return_value = {"token": "issued", "expires": expiry}
    monkeypatch.setattr(auth_module.requests, "post", post)

    assert credentials.issue_token() == IssuedToken("issued", None)
    post.assert_called_once_with(
        "https://jamf.test/api/v1/auth/token",
        auth=("test-user", "test-password"),
        timeout=(5, 10),
    )


def test_short_lived_token_renews_at_half_its_lifetime():
    now = 0.0
    credentials = Mock()
    credentials.issue_token.side_effect = [
        IssuedToken("short-lived", 4.0),
        IssuedToken("replacement", 20.0),
    ]
    auth = JamfAuth(credentials, clock=lambda: now)
    initial = auth.get_token()

    now = 1.999
    assert auth.get_token() is initial
    credentials.issue_token.assert_called_once_with()

    now = 2.0
    assert auth.get_token().value == "replacement"
    assert credentials.issue_token.call_count == 2


@pytest.mark.parametrize(
    ("issued", "message"),
    [
        (IssuedToken("  ", None), "empty or invalid bearer token"),
        (IssuedToken("expired", 10.0), "expired bearer token"),
    ],
    ids=["blank", "expires-now"],
)
def test_initial_issuance_rejects_unusable_token(issued, message):
    credentials = Mock()
    credentials.issue_token.return_value = issued
    auth = JamfAuth(credentials, clock=lambda: 10.0)

    with pytest.raises(TokenRenewalError, match=message):
        auth.get_token()


def test_failed_401_renewal_does_not_reuse_rejected_token():
    now = 0.0
    failure = RuntimeError("token service unavailable")
    credentials = Mock()
    credentials.issue_token.side_effect = [
        IssuedToken("rejected", 100.0),
        failure,
        IssuedToken("recovered", 100.0),
    ]
    auth = JamfAuth(credentials, clock=lambda: now)
    rejected = auth.get_token()

    with pytest.raises(RuntimeError, match="token service unavailable"):
        auth.refresh_after_401(rejected, invalid_token=True)

    now = 4.999
    with pytest.raises(
        TokenRenewalError, match="Recent Jamf token issuance failed"
    ) as error:
        auth.get_token()
    assert error.value.__cause__ is failure
    assert credentials.issue_token.call_count == 2

    now = 5.0
    assert auth.get_token().value == "recovered"
    assert credentials.issue_token.call_count == 3


@pytest.mark.parametrize(
    ("method", "path", "stream"),
    [
        ("POST", "/api/v1/cloud-idp/1/test-user-extra", False),
        ("DELETE", "/JSSResource/users/id/1", False),
        ("POST", "/api/v1/cloud-idp/1/test-group", True),
    ],
    ids=["unrecognized-search", "write-method", "streamed-search"],
)
def test_401_does_not_replay_ineligible_requests(method, path, stream):
    credentials = Mock()
    credentials.issue_token.return_value = IssuedToken("initial", None)
    delegate = Mock()
    delegate.send.side_effect = lambda request: _response(
        request, 401, **{"WWW-Authenticate": 'Bearer error="invalid_token"'}
    )
    adapter = JamfTokenAdapter(delegate, JamfAuth(credentials), "https://jamf.test")
    request = Request(
        method, f"https://jamf.test{path}", data=iter([b"body"]) if stream else None
    ).prepare()

    response = adapter.send(request)

    assert response.status_code == 401
    assert response.request.headers["Authorization"] == "Bearer initial"
    assert delegate.send.call_count == 1
    credentials.issue_token.assert_called_once_with()


@pytest.mark.parametrize(
    "path", ["/jamf-other/users", "/jamf/api/v1/auth/token", "/jamf/api/v1/oauth/token"]
)
def test_adapter_leaves_requests_outside_collection_scope_untouched(path):
    credentials = Mock()
    delegate = Mock()
    rejected = Mock(status_code=401)
    delegate.send.return_value = rejected
    adapter = JamfTokenAdapter(
        delegate, JamfAuth(credentials), "https://jamf.test/jamf/"
    )
    request = Request("GET", f"https://jamf.test{path}").prepare()

    assert adapter.send(request) is rejected
    delegate.send.assert_called_once_with(request)
    assert "Authorization" not in request.headers
    credentials.issue_token.assert_not_called()


@pytest.mark.parametrize(
    ("challenge", "expected_tokens"),
    [
        (
            'Basic realm="legacy, internal", bEaReR realm="jamf", ERROR="insufficient_scope"',
            ["Bearer initial"],
        ),
        (
            'Bearer realm="jamf", Basic realm="legacy", error="insufficient_scope"',
            ["Bearer initial", "Bearer renewed"],
        ),
    ],
    ids=["bearer-scope-denied", "basic-error-does-not-apply-to-bearer"],
)
def test_transport_applies_scope_error_only_to_bearer_challenge(
    challenge, expected_tokens
):
    credentials = Mock()
    credentials.issue_token.side_effect = [
        IssuedToken("initial", None),
        IssuedToken("renewed", None),
    ]
    delegate = Mock()

    def send(request):
        if request.headers["Authorization"] == "Bearer initial":
            return _response(request, 401, **{"WWW-Authenticate": challenge})
        return _response(request, 200)

    delegate.send.side_effect = send
    adapter = JamfTokenAdapter(delegate, JamfAuth(credentials), "https://jamf.test")
    request = Request("HEAD", "https://jamf.test:443/JSSResource/users").prepare()

    response = adapter.send(request)

    assert response.status_code == (200 if len(expected_tokens) == 2 else 401)
    assert [
        call.args[0].headers["Authorization"] for call in delegate.send.call_args_list
    ] == expected_tokens
    assert credentials.issue_token.call_count == len(expected_tokens)
