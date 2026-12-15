from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
from requests import HTTPError, Response
from requests.adapters import HTTPAdapter

from openhound_jamf.auth import IssuedToken
from openhound_jamf.source import SourceContext
from openhound_jamf.transport import JamfTransport


def test_source_context_reuses_client_per_worker_and_shares_token(monkeypatch):
    credentials = Mock(host="https://jamf.test")
    credentials.issue_token.return_value = IssuedToken("shared", None)
    ctx = SourceContext(JamfTransport(credentials))

    def send(self, request, **kwargs):
        assert request.headers["Authorization"] == "Bearer shared"
        response = Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        response._content = b'{"users": []}'
        return response

    monkeypatch.setattr(HTTPAdapter, "send", send)

    def collect():
        client = ctx.client
        assert ctx.get_json("/JSSResource/users") == {"users": []}
        assert ctx.client is client
        return client

    main_client = collect()
    with ThreadPoolExecutor(max_workers=1) as pool:
        worker_client = pool.submit(collect).result(timeout=5)

    assert worker_client is not main_client
    assert worker_client.session is not main_client.session
    credentials.issue_token.assert_called_once_with()


@pytest.mark.parametrize("status", [401, 403, 500])
def test_source_context_raises_http_error_before_decoding_response(status):
    client = Mock()
    response = Response()
    response.status_code = status
    response.url = "https://jamf.test/JSSResource/users"
    response._content = b"<html>Request failed</html>"
    client.get.return_value = response

    with pytest.raises(HTTPError) as error:
        SourceContext(client).get_json("/JSSResource/users")

    assert error.value.response is response
    client.get.assert_called_once_with("/JSSResource/users")
