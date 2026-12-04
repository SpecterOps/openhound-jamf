from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import Request
from requests import PreparedRequest, Response
from requests.adapters import HTTPAdapter
from requests.structures import CaseInsensitiveDict
from starlette.responses import Response as StarletteResponse

TEST_DATA_DIR = Path(__file__).parent / "test_data"

JAMF_SP_METADATA = """<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://jamf.test/saml/metadata">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://jamf.test/saml/SSO" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"""

OKTA_IDP_METADATA = """<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://www.okta.com/example-jamf-app">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://example.idp.com/app/id/sso/saml"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
"""


def _load_json(relative_path: str):
    with (TEST_DATA_DIR / relative_path).open(encoding="utf-8") as handle:
        return json.load(handle)


def _page_payload(relative_path: str, page: int | None):
    payload = _load_json(relative_path)
    if not page:
        return payload
    if isinstance(payload, dict) and "results" in payload:
        return {**payload, "results": []}
    return payload


@pytest.fixture
def mock_jamf_api() -> Any:
    """Provide an in-process Jamf API with configurable directory search responses.

    Expose response overrides and a request log through app.state so tests can
    exercise collection and failures without contacting a live Jamf tenant.
    """
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.state.calls = []
    app.state.request_log = []
    app.state.request_override = None
    app.state.include_token_expiry = True
    app.state.cloud_idp_pages = [
        {
            "totalCount": 2,
            "results": [
                {
                    "id": "1001",
                    "displayName": "Entra ID",
                    "enabled": True,
                    "providerName": "AZURE",
                    "providerDescription": "Entra ID",
                },
                {
                    "id": "1002",
                    "displayName": "Test",
                    "enabled": True,
                    "providerName": "AZURE",
                    "providerDescription": "Entra ID",
                },
            ],
        }
    ]

    app.state.cloud_user_response = {"totalCount": 0, "results": []}
    app.state.cloud_user_status = 200

    @app.post("/api/v1/cloud-idp/{provider_id}/test-user")
    async def cloud_user_test(provider_id: str, request: Request):
        """Record the user search request and return the configured payload and status."""
        from fastapi.responses import JSONResponse

        payload = await request.json()
        app.state.calls.append("cloud_user_test")
        app.state.last_cloud_user_request = (provider_id, payload)
        return JSONResponse(
            app.state.cloud_user_response, status_code=app.state.cloud_user_status
        )

    app.state.group_details_override = None
    app.state.cloud_group_response = {"totalCount": 0, "results": []}
    app.state.cloud_group_status = 200

    @app.post("/api/v1/cloud-idp/{provider_id}/test-group")
    async def cloud_group_test(provider_id: str, request: Request):
        """Record the group search request and return the configured payload and status."""
        from fastapi.responses import JSONResponse

        payload = await request.json()
        app.state.calls.append("cloud_group_test")
        app.state.last_cloud_group_request = (provider_id, payload)
        return JSONResponse(
            app.state.cloud_group_response, status_code=app.state.cloud_group_status
        )

    app.state.cloud_azure_overrides = {}
    app.state.cloud_azure_status = {}

    @app.get("/api/v1/cloud-azure/{provider_id}")
    async def cloud_azure_details(provider_id: str):
        """Return Azure configuration fixtures with provider-specific values or overrides."""
        from fastapi.responses import JSONResponse

        app.state.calls.append("cloud_azure_details")
        payload = _load_json("v1/cloud-azure.json")
        payload["cloudIdPCommon"]["id"] = provider_id
        payload["server"]["id"] = provider_id
        for page in app.state.cloud_idp_pages:
            for provider in page["results"]:
                if provider["id"] == provider_id:
                    payload["cloudIdPCommon"]["displayName"] = provider["displayName"]
                    payload["server"]["enabled"] = provider["enabled"]
        return JSONResponse(
            app.state.cloud_azure_overrides.get(provider_id, payload),
            status_code=app.state.cloud_azure_status.get(provider_id, 200),
        )

    @app.post("/api/v1/auth/token")
    async def auth_token():
        app.state.calls.append("auth_token")
        payload = {"token": f"test-token-{app.state.calls.count('auth_token')}"}
        if app.state.include_token_expiry:
            payload["expires"] = (datetime.now(UTC) + timedelta(minutes=20)).isoformat()
        return payload

    @app.post("/api/v1/oauth/token")
    async def oauth_token(request: Request):
        form_data = parse_qs((await request.body()).decode())

        assert form_data == {
            "grant_type": ["client_credentials"],
            "client_id": ["jamf-client-id"],
            "client_secret": ["jamf-client-secret"],
        }

        app.state.calls.append("oauth_token")
        payload = {
            "access_token": f"test-client-token-{app.state.calls.count('oauth_token')}"
        }
        if app.state.include_token_expiry:
            payload["expires_in"] = 1200
        return payload

    @app.get("/JSSResource/users")
    async def users():
        app.state.calls.append("users")
        return _load_json("jss_resource/users.json")

    @app.get("/JSSResource/users/id/{user_id}")
    async def user_details(user_id: int):
        app.state.calls.append("user_details")
        return _load_json("jss_resource/user-details.json")

    @app.get("/JSSResource/accounts")
    async def accounts():
        app.state.calls.append("accounts")
        return _load_json("jss_resource/accounts.json")

    @app.get("/JSSResource/accounts/userid/{account_id}")
    async def account_details(account_id: int):
        app.state.calls.append("account_details")
        return _load_json("jss_resource/accounts-by-id.json")

    @app.get("/JSSResource/accounts/groupid/{group_id}")
    async def account_group_details(group_id: int):
        """Return overridden group details when configured, otherwise the fixture payload."""
        app.state.calls.append("account_group_details")
        if app.state.group_details_override is not None:
            return app.state.group_details_override
        return _load_json("jss_resource/group-by-id.json")

    @app.get("/JSSResource/policies")
    async def policies():
        app.state.calls.append("policies")
        return _load_json("jss_resource/policies.json")

    @app.get("/JSSResource/policies/id/{policy_id}")
    async def policy_details(policy_id: int):
        app.state.calls.append("policy_details")
        return _load_json("jss_resource/policy-by-id.json")

    @app.get("/JSSResource/scripts")
    async def scripts():
        app.state.calls.append("scripts")
        return _load_json("jss_resource/scripts.json")

    @app.get("/JSSResource/scripts/id/{script_id}")
    async def script_details(script_id: int):
        app.state.calls.append("script_details")
        return _load_json("jss_resource/script-by-id.json")

    @app.get("/JSSResource/computerextensionattributes")
    async def computerextensionattributes():
        app.state.calls.append("computerextensionattributes")
        return _load_json("jss_resource/computerextensionattributes.json")

    @app.get("/JSSResource/sites")
    async def sites():
        app.state.calls.append("sites")
        return _load_json("jss_resource/sites.json")

    app.state.sso_user_mapping = None

    @app.get("/api/v3/sso")
    async def sso():
        app.state.calls.append("sso")
        payload = _load_json("v3/sso.json")
        if app.state.sso_user_mapping:
            payload["samlSettings"]["userMapping"] = app.state.sso_user_mapping
        return payload

    @app.get("/saml/metadata")
    async def jamf_sp_metadata():
        app.state.calls.append("jamf_sp_metadata")
        return StarletteResponse(JAMF_SP_METADATA, media_type="application/xml")

    @app.get("/app/id/sso/saml/metadata")
    async def okta_idp_metadata():
        app.state.calls.append("okta_idp_metadata")
        return StarletteResponse(OKTA_IDP_METADATA, media_type="application/xml")

    @app.get("/api/v1/computers-inventory")
    async def computers_inventory(
        page: int | None = None, section: list[str] | None = None
    ):
        del section
        app.state.calls.append("computers")
        return _page_payload("v1/computers-inventory.json", page)

    @app.get("/api/v1/api-integrations")
    async def api_integrations(page: int | None = None):
        app.state.calls.append("api_integrations")
        return _page_payload("v1/api-integrations.json", page)

    @app.get("/api/v1/cloud-idp")
    async def cloud_idp(page: int = 0):
        """Record provider enumeration and return the configured page of cloud providers."""
        app.state.calls.append("cloud_integrations")
        return app.state.cloud_idp_pages[page]

    @app.get("/api/v1/api-roles")
    async def api_roles(page: int | None = None):
        app.state.calls.append("api_roles")
        return _page_payload("v1/api-roles.json", page)

    return TestClient(app)


@pytest.fixture
def mock_dlt_requests(monkeypatch, mock_jamf_api):
    import asyncio

    from httpx import ASGITransport, AsyncClient, Response as HttpxResponse

    async def request_mock_api(
        method: str,
        path: str,
        headers: dict[str, str],
        content: str | bytes | None,
    ) -> HttpxResponse:
        transport = ASGITransport(app=mock_jamf_api.app)
        async with AsyncClient(
            transport=transport, base_url="https://jamf.test"
        ) as client:
            return await client.request(
                method=method, url=path, headers=headers, content=content
            )

    def mock_send(self, request: PreparedRequest, **kwargs: Any) -> Response:
        state = mock_jamf_api.app.state
        state.request_log.append(request)
        parsed = urlsplit(request.url)
        path = parsed.path
        if parsed.query:
            path = f"{path}?{parsed.query}"

        response = state.request_override(request) if state.request_override else None
        if response is None:
            # DLT calls this bridge from worker threads; an async ASGI transport
            # avoids routing concurrent requests through TestClient's shared AnyIO portal.
            response = asyncio.run(
                request_mock_api(
                    method=request.method,
                    path=path,
                    headers=dict(request.headers),
                    content=request.body,
                )
            )
        requests_response = Response()
        requests_response.status_code = response.status_code
        requests_response._content = response.content
        requests_response._content_consumed = True
        requests_response.headers = CaseInsensitiveDict(response.headers)
        requests_response.encoding = response.encoding or "utf-8"
        requests_response.reason = response.reason_phrase
        requests_response.url = request.url
        requests_response.request = request
        return requests_response

    monkeypatch.setattr(HTTPAdapter, "send", mock_send)
