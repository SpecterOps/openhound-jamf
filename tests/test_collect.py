from __future__ import annotations

import json
from collections import Counter
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import Response

pytestmark = pytest.mark.usefixtures("mock_dlt_requests")

EXPECTED_RESOURCES = [
    "account_details",
    "account_group_details",
    "api_integrations",
    "api_roles",
    "cloud_integrations",
    "cloud_integration_details",
    "computerextensionattributes",
    "computers",
    "policy_details",
    "script_details",
    "sites",
    "saml_account_resolution_field",
    "saml_account_resolution_rule",
    "saml_assertion_consumer_service",
    "saml_issuer",
    "saml_service_provider",
    "sso",
    "tenant",
    "user_details",
]


BASE_EXPECTED_CALLS = Counter(
    {
        "users": 1,
        "user_details": 1,
        "accounts": 2,
        "account_details": 1,
        "account_group_details": 1,
        "policies": 1,
        "policy_details": 1,
        "scripts": 1,
        "script_details": 1,
        "computerextensionattributes": 1,
        "sites": 1,
        "computers": 2,
        "api_integrations": 1,
        "api_roles": 1,
        "sso": 1,
        "jamf_sp_metadata": 1,
        "cloud_integrations": 1,
        "cloud_azure_details": 2,
    }
)


def _run_collect_and_assert(tmp_path, mock_jamf_api, credentials, expected_calls):
    import os

    os.environ["DLT_DATA_DIR"] = str(tmp_path / "dlt")
    os.environ["RUNTIME__LOG_PATH"] = str(tmp_path / "logs")

    from openhound.core.collect import Collector

    from openhound_jamf.source import source as source_module

    collector = Collector(name="jamf", output_path=tmp_path / "output")
    load_info = collector.run(source_module(credentials=credentials))

    assert load_info.loads_ids
    assert not load_info.has_failed_jobs

    output_root = tmp_path / "output" / "jamf"
    for resource in EXPECTED_RESOURCES:
        resource_dir = output_root / resource
        assert resource_dir.exists()
        assert any(resource_dir.glob("*.jsonl*"))

    actual_calls = Counter(mock_jamf_api.app.state.calls)
    assert actual_calls == expected_calls, (
        "Jamf API calls did not match expectations. "
        f"actual={actual_calls}, expected={expected_calls}, "
        f"call_order={mock_jamf_api.app.state.calls}"
    )


def test_collect_pipeline_runs_successfully(tmp_path, mock_jamf_api):
    from openhound_jamf.auth import JamfPasswordCredentials

    credentials = JamfPasswordCredentials(
        host="https://jamf.test",
        username="jamf-user",
        password="jamf-pass",
    )
    assert credentials.auth == "password"

    expected_calls = BASE_EXPECTED_CALLS + Counter({"auth_token": 1})

    _run_collect_and_assert(tmp_path, mock_jamf_api, credentials, expected_calls)


def test_collect_pipeline_runs_successfully_with_client_credentials_auth(
    tmp_path, mock_jamf_api
):
    from openhound_jamf.auth import JamfClientCredentials

    credentials = JamfClientCredentials(
        host="https://jamf.test",
        client_id="jamf-client-id",
        client_secret="jamf-client-secret",
    )
    assert credentials.auth == "client"

    expected_calls = BASE_EXPECTED_CALLS + Counter({"oauth_token": 1})

    _run_collect_and_assert(tmp_path, mock_jamf_api, credentials, expected_calls)


def test_collect_replays_rejected_oauth_pagination_request(tmp_path, mock_jamf_api):
    from openhound_jamf.auth import JamfClientCredentials

    credentials = JamfClientCredentials(
        host="https://jamf.test",
        client_id="jamf-client-id",
        client_secret="jamf-client-secret",
    )
    state = mock_jamf_api.app.state
    rejected = []

    def reject_later_page_once(request):
        url = urlsplit(request.url)
        if (
            not rejected
            and url.path == "/api/v1/computers-inventory"
            and parse_qs(url.query).get("page") == ["1"]
        ):
            rejected.append(request)
            return Response(401, json={"message": "Unauthorized"})
        return None

    state.request_override = reject_later_page_once
    expected_calls = BASE_EXPECTED_CALLS + Counter({"oauth_token": 2})
    _run_collect_and_assert(tmp_path, mock_jamf_api, credentials, expected_calls)

    first_page, rejected_page, replayed_page = [
        request
        for request in state.request_log
        if urlsplit(request.url).path == "/api/v1/computers-inventory"
    ]
    assert rejected == [rejected_page]
    assert parse_qs(urlsplit(first_page.url).query)["page"] == ["0"]
    assert replayed_page.method == rejected_page.method == "GET"
    assert replayed_page.url == rejected_page.url
    assert first_page.headers["Authorization"] == rejected_page.headers["Authorization"]
    assert (
        replayed_page.headers["Authorization"] != rejected_page.headers["Authorization"]
    )


@pytest.mark.parametrize(
    ("status", "challenge", "replay_succeeds", "attempts"),
    [
        pytest.param(401, 'Bearer error="invalid_token"', True, 2, id="invalid-token"),
        pytest.param(401, None, False, 2, id="repeated-unauthorized"),
        pytest.param(
            401, 'Bearer error="insufficient_scope"', False, 1, id="insufficient-scope"
        ),
        pytest.param(403, None, False, 1, id="forbidden"),
    ],
)
def test_collect_directory_search_replay_is_bounded(
    tmp_path, mock_jamf_api, status, challenge, replay_succeeds, attempts
):
    from openhound_jamf.auth import JamfPasswordCredentials

    credentials = JamfPasswordCredentials(
        host="https://jamf.test",
        username="jamf-user",
        password="jamf-pass",
    )
    state = mock_jamf_api.app.state
    state.include_token_expiry = False
    state.cloud_idp_pages[0]["results"][0]["id"] = "1"
    directory_requests = []

    def reject_directory_search(request):
        if urlsplit(request.url).path != "/api/v1/cloud-idp/1/test-user":
            return None
        directory_requests.append(request)
        if replay_succeeds and len(directory_requests) > 1:
            return None
        headers = {"WWW-Authenticate": challenge} if challenge else None
        return Response(status, headers=headers, json={"message": "Access rejected"})

    state.request_override = reject_directory_search
    expected_calls = BASE_EXPECTED_CALLS + Counter({"auth_token": attempts})
    if replay_succeeds:
        expected_calls["cloud_user_test"] += 1
    _run_collect_and_assert(tmp_path, mock_jamf_api, credentials, expected_calls)

    assert len(directory_requests) == attempts
    for request in directory_requests:
        assert request.method == "POST"
        assert json.loads(request.body) == {"username": "John Smith"}
    if attempts == 2:
        original, replay = directory_requests
        assert replay.url == original.url
        assert replay.body == original.body
        assert replay.headers["Authorization"] != original.headers["Authorization"]
