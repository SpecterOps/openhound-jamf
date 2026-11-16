import logging
from collections.abc import Iterator
from threading import Lock
from typing import Any, Union
from urllib.parse import urlsplit

import dlt
from dlt.sources.helpers.rest_client.client import RESTClient
from dlt.sources.helpers.rest_client.paginators import PageNumberPaginator

from .auth import JamfClientCredentials, JamfPasswordCredentials
from .main import app
from .saml_metadata import MetadataOrigin, enrich_sso_metadata, parse_allowed_origins
from .models.cloudldap import (
    CloudGroupResponse,
    CloudGroupTest,
    CloudUserResponse,
    CloudUserTest,
    LDAPServer,
    normalize_ldap_servers,
)
from .models import (
    SSO,
    SAMLAccountResolutionField,
    SAMLAccountResolutionRule,
    SAMLAssertionConsumerService,
    SAMLIssuer,
    SAMLServiceProvider,
    Account,
    ApiIntegration,
    ApiRole,
    BaseAccount,
    BaseGroup,
    BasePolicy,
    BaseScript,
    BaseUser,
    AzureCloudConfiguration,
    CloudIntegration,
    CloudIntegrationAsset,
    CloudIntegrationResponse,
    CloudIntegrationSnapshot,
    Computer,
    ComputerextensionAttribute,
    Group,
    Policy,
    Script,
    Site,
    Tenant,
    User,
)
from .transport import JamfTransport


logger = logging.getLogger(__name__)


class SourceContext:
    def __init__(
        self,
        client: RESTClient | JamfTransport,
        tenant_id: str | None = None,
        nodes_only: bool = False,
        base_url: str = "",
        allowed_idp_origins: frozenset[MetadataOrigin] = frozenset(),
    ):
        self._client = client
        self.tenant_id = tenant_id
        self.nodes_only = nodes_only
        self.base_url = base_url
        self.allowed_idp_origins = allowed_idp_origins
        self._cloud_snapshot: CloudIntegrationSnapshot | None = None
        self._cloud_error: Exception | None = None
        self._cloud_lock = Lock()
        self._unsupported_logged: set[str] = set()

    @property
    def client(self) -> RESTClient:
        if isinstance(self._client, JamfTransport):
            return self._client.client
        return self._client

    def get_json(self, path: str) -> dict:
        response = self.client.get(path)
        response.raise_for_status()
        return response.json()

    def cloud_snapshot(self) -> CloudIntegrationSnapshot:
        # Resources run in parallel: share one complete provider snapshot per run.
        """Return one complete cloud-provider snapshot shared by parallel resources.

        Serialize initial enumeration with a lock and cache either its result or
        its exception. Subsequent calls reuse the snapshot or re-raise the cached
        collection error rather than making another enumeration request.
        """
        with self._cloud_lock:
            if self._cloud_error is not None:
                raise self._cloud_error
            if self._cloud_snapshot is None:
                try:
                    self._cloud_snapshot = fetch_cloud_integrations(self.client)
                except Exception as error:
                    self._cloud_error = error
                    raise
            return self._cloud_snapshot

    def account_cloud_tests(self, account: dict) -> list[dict]:
        """Collect directory search evidence for a Jamf directory account.

        Args:
            account: Account details containing its name, directory-user flag,
                and optional LDAP server associations.

        Returns:
            Serialized search evidence for associated, enabled providers, or an
            empty list when none are eligible. Azure providers receive test-user
            POSTs; unsupported providers produce evidence without a search.
            Individual search failures are logged and retained as error evidence.

        Raises:
            Exception: If the shared cloud-provider snapshot cannot be collected.
            ValidationError: If an LDAP server association is malformed.
        """
        if not account.get("directory_user"):
            return []
        associations = [
            LDAPServer.model_validate(item)
            for item in normalize_ldap_servers(
                account.get("ldap_server", account.get("ldap_servers"))
            )
        ]
        if not associations:
            return []
        provider_ids = {server.id for server in associations}
        tests = []
        for provider in self.cloud_snapshot().results:
            if provider.id not in provider_ids or not provider.enabled:
                continue
            evidence = dict(
                provider_id=provider.id,
                provider_name=provider.provider_name,
                requested_username=account["name"],
            )
            if provider.provider_name != "AZURE":
                self.log_unsupported_provider(provider)
                test = CloudUserTest(**evidence, status="unsupported")
            else:
                try:
                    response = self.client.post(
                        f"/api/v1/cloud-idp/{provider.id}/test-user",
                        json={"username": account["name"]},
                    )
                    response.raise_for_status()
                    result = CloudUserResponse.model_validate(response.json())
                    if any(user.server_id != provider.id for user in result.results):
                        raise ValueError(
                            "Cloud directory response belongs to another provider"
                        )
                    test = CloudUserTest(
                        **evidence,
                        status="success",
                        total_count=result.total_count,
                        results=result.results,
                    )
                except Exception as error:
                    # Keep the principal even when its optional directory lookup fails.
                    logger.warning(
                        "Cloud directory lookup failed for account %s, provider %s: %s",
                        account["id"],
                        provider.id,
                        type(error).__name__,
                    )
                    test = CloudUserTest(
                        **evidence, status="error", error=type(error).__name__
                    )
            tests.append(test.model_dump(mode="json"))
        return tests

    def log_unsupported_provider(self, provider: CloudIntegration) -> None:
        """Log an unsupported provider once per collection, shared across resources.

        Protect the logged-provider set with the cloud lock so concurrent account,
        group, and configuration resources do not duplicate warnings.
        """
        with self._cloud_lock:
            if provider.id not in self._unsupported_logged:
                message = (
                    "Google cloud integrations are unsupported."
                    if provider.provider_name == "GOOGLE"
                    else "Cloud Integration provider not currently supported"
                )
                logger.warning(message, extra={"provider_id": provider.id})
                self._unsupported_logged.add(provider.id)

    def group_cloud_tests(self, group: dict) -> list[dict]:
        """Collect directory search evidence for a Jamf directory group.

        Args:
            group: Group details containing its name and optional LDAP server
                associations.

        Returns:
            Serialized evidence for associated, enabled providers, or an empty
            list when no associations or enabled integrations exist. Azure
            providers receive test-group POSTs; unsupported providers produce
            evidence without a search. Individual failures are logged and saved
            as error evidence without discarding the group.

        Raises:
            Exception: If the shared cloud-provider snapshot cannot be collected.
            ValidationError: If an LDAP server association is malformed.
        """
        associations = [
            LDAPServer.model_validate(item)
            for item in normalize_ldap_servers(
                group.get("ldap_server", group.get("ldap_servers"))
            )
        ]
        if not associations:
            return []
        snapshot = self.cloud_snapshot()
        if not snapshot.cloudintegrationenabled:
            return []
        provider_ids = {server.id for server in associations}
        tests = []
        for provider in snapshot.results:
            if provider.id not in provider_ids or not provider.enabled:
                continue
            evidence = dict(
                provider_id=provider.id,
                provider_name=provider.provider_name,
                requested_groupname=group["name"],
            )
            if provider.provider_name != "AZURE":
                self.log_unsupported_provider(provider)
                test = CloudGroupTest(**evidence, status="unsupported")
            else:
                try:
                    response = self.client.post(
                        f"/api/v1/cloud-idp/{provider.id}/test-group",
                        json={"groupname": group["name"]},
                    )
                    response.raise_for_status()
                    result = CloudGroupResponse.model_validate(response.json())
                    if any(item.server_id != provider.id for item in result.results):
                        raise ValueError(
                            "Cloud directory group response belongs to another provider"
                        )
                    test = CloudGroupTest(
                        **evidence,
                        status="success",
                        total_count=result.total_count,
                        results=result.results,
                    )
                except Exception as error:
                    logger.warning(
                        "Cloud directory lookup failed for group %s, provider %s: %s",
                        group["id"],
                        provider.id,
                        type(error).__name__,
                    )
                    test = CloudGroupTest(
                        **evidence, status="error", error=type(error).__name__
                    )
            tests.append(test.model_dump(mode="json"))
        return tests


@app.resource(name="users", parallelized=True, columns=BaseUser)
def users(ctx: SourceContext):
    """DLT resource, fetches JAMF users via the /JSSResource/use¬rs endpoint.

    Yields:
        dict: The JAMF user with user ID, excluding user details.
    """
    response = ctx.get_json("/JSSResource/users")
    for user in response["users"]:
        yield user


@app.transformer(name="user_details", data_from=users, parallelized=True, columns=User)
def user_details(user, ctx: SourceContext):
    """DLT transformer, fetches JAMF user details via the /JSSResource/users/id/<id> endpoint.

    Args:
        user (dict): The previously collected JAMF user with the user ID.
    Yields:
        user (User): The JAMF user including user details, parsed by the Pydantic User model.
    """
    response = ctx.get_json(f"/JSSResource/users/id/{user['id']}")
    yield response["user"]


@app.resource(name="accounts", parallelized=True, columns=BaseAccount)
def accounts(ctx: SourceContext):
    """DLT resource, fetches JAMF accounts via the /JSSResource/accounts endpoint.

    Yields:
        dict: The JAMF account with account ID, excluding account details.
    """
    response = ctx.get_json("/JSSResource/accounts")
    for account in response["accounts"]["users"]:
        yield account


@app.transformer(
    name="account_details", data_from=accounts, parallelized=True, columns=Account
)
def account_details(user, ctx: SourceContext):
    """DLT transformer, fetches JAMF account user details via the /JSSResource/accounts/userid/<id> endpoint.

    Args:
        user (dict): The previously collected JAMF account with the account ID.

    Yields:
        account (Account): The JAMF account including account details, parsed by the Pydantic Account model.
    """
    response = ctx.get_json(f"/JSSResource/accounts/userid/{user['id']}")
    account = response["account"]
    try:
        account["cloud_idp_user_tests"] = (
            [] if ctx.nodes_only else ctx.account_cloud_tests(account)
        )
    except Exception as error:
        logger.warning(
            "Cloud directory enrichment failed for account %s: %s",
            account["id"],
            type(error).__name__,
        )
        account["cloud_idp_user_tests"] = []
    yield account


@app.resource(name="account_groups", parallelized=True, columns=BaseGroup)
def account_groups(ctx: SourceContext):
    """DLT resource, fetches JAMF account groups via the /JSSResource/accounts endpoint.

    Yields:
        dict: The JAMF account group with group ID, excluding group details.
    """
    response = ctx.get_json("/JSSResource/accounts")
    for account in response["accounts"]["groups"]:
        yield account


@app.transformer(
    name="account_group_details",
    data_from=account_groups,
    parallelized=True,
    columns=Group,
)
def account_group_details(group, ctx: SourceContext):
    """DLT transformer, fetches JAMF account group details via the /JSSResource/accounts/groupid/<id> endpoint.

    Args:
        group (dict): The previously collected JAMF account group with the group ID.

    Yields:
        group (Group): The JAMF account group including group details, parsed by the Pydantic Group model.
    """
    response = ctx.get_json(f"/JSSResource/accounts/groupid/{group['id']}")
    details = response["group"]
    try:
        details["cloud_idp_group_tests"] = (
            [] if ctx.nodes_only else ctx.group_cloud_tests(details)
        )
    except Exception as error:
        logger.warning(
            "Cloud directory enrichment failed for group %s: %s",
            details["id"],
            type(error).__name__,
        )
        details["cloud_idp_group_tests"] = []
    yield details


@app.resource(name="policies", parallelized=True, columns=BasePolicy)
def policies(ctx: SourceContext):
    """DLT resource, fetches JAMF policies via the /JSSResource/policies endpoint.

    Yields:
        dict: The JAMF policy with policy ID, excluding policy details.
    """
    response = ctx.get_json("/JSSResource/policies")
    for policy in response["policies"]:
        yield policy


@app.transformer(
    name="policy_details", data_from=policies, parallelized=True, columns=Policy
)
def policy_details(policy, ctx: SourceContext):
    """DLT transformer, fetches JAMF policy details via the /JSSResource/policies/id/<id> endpoint.

    Args:
        policy (dict): The previously collected JAMF policy with the policy ID.

    Yields:
        policy (Policy): The JAMF policy including policy details, parsed by the Pydantic Policy model.
    """
    response = ctx.get_json(f"/JSSResource/policies/id/{policy['id']}")
    policy = response["policy"]
    general = policy.pop("general")
    yield {**general, **policy}


@app.resource(name="scripts", parallelized=True, columns=BaseScript)
def scripts(ctx: SourceContext):
    """DLT resource, fetches JAMF scripts via the /JSSResource/scripts endpoint.

    Yields:
        dict: The JAMF script with script ID, excluding script details.
    """
    response = ctx.get_json("/JSSResource/scripts")
    for script in response["scripts"]:
        yield script


@app.transformer(
    name="script_details", data_from=scripts, parallelized=True, columns=Script
)
def script_details(script, ctx: SourceContext):
    """DLT transformer, fetches JAMF script details via the /JSSResource/scripts/id/<id> endpoint.

    Args:
        script (dict): The previously collected JAMF script with the script ID.

    Yields:
        script (Script): The JAMF script including script details, parsed by the Pydantic Script model.
    """
    response = ctx.get_json(f"/JSSResource/scripts/id/{script['id']}")
    yield response["script"]


@app.resource(
    name="computerextensionattributes",
    parallelized=True,
    columns=ComputerextensionAttribute,
)
def computerextensionattributes(ctx: SourceContext):
    """DLT resource, fetches JAMF computer extension attributes via the /JSSResource/computerextensionattributes endpoint.

    Yields:
        dict: The JAMF computer extension attribute definition.
    """
    response = ctx.get_json("/JSSResource/computerextensionattributes")
    for assoc in response["computer_extension_attributes"]:
        yield assoc


@app.resource(name="sites", parallelized=True, columns=Site)
def sites(ctx: SourceContext):
    """DLT resource, fetches JAMF sites via the /JSSResource/sites endpoint.

    Yields:
        site (Site): The JAMF site, parsed by the Pydantic Site model.
    """
    response = ctx.get_json("/JSSResource/sites")
    for site in response["sites"]:
        yield site


@app.resource(name="sso", parallelized=True, columns=SSO)
def sso(ctx: SourceContext):
    """DLT resource, fetches JAMF SSO settings via the /api/v3/sso endpoint.

    Yields:
        dict: The JAMF SSO settings.
    """
    response = ctx.get_json("/api/v3/sso")
    yield enrich_sso_metadata(response, ctx.base_url, ctx.allowed_idp_origins)


@app.transformer(
    name="saml_service_provider",
    data_from=sso,
    parallelized=True,
    columns=SAMLServiceProvider,
)
def saml_service_provider(sso_config: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """DLT transformer, forwards the SSO record to the SAML service provider asset."""
    yield sso_config


@app.transformer(
    name="saml_account_resolution_rule",
    data_from=sso,
    parallelized=True,
    columns=SAMLAccountResolutionRule,
)
def saml_account_resolution_rule(
    sso_config: dict[str, Any],
) -> Iterator[dict[str, Any]]:
    """DLT transformer, forwards the SSO record to the account resolution rule asset."""
    yield sso_config


@app.transformer(
    name="saml_account_resolution_field",
    data_from=sso,
    parallelized=True,
    columns=SAMLAccountResolutionField,
)
def saml_account_resolution_field(
    sso_config: dict[str, Any],
) -> Iterator[dict[str, Any]]:
    """DLT transformer, forwards the SSO record to the account resolution field asset."""
    yield sso_config


@app.transformer(
    name="saml_issuer", data_from=sso, parallelized=True, columns=SAMLIssuer
)
def saml_issuer(sso_config: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """DLT transformer, forwards the SSO record to the SAML issuer asset."""
    yield sso_config


@app.transformer(
    name="saml_assertion_consumer_service",
    data_from=sso,
    parallelized=True,
    columns=SAMLAssertionConsumerService,
)
def saml_assertion_consumer_service(
    sso_config: dict[str, Any],
) -> Iterator[dict[str, Any]]:
    """DLT transformer, forwards the SSO record once for each ACS endpoint in the SP metadata."""
    sp_metadata = (sso_config.get("samlMetadata") or {}).get("sp") or {}
    for endpoint in sp_metadata.get("assertionConsumerServices", []):
        yield {**sso_config, "samlAcs": endpoint}


@app.resource(name="computers", parallelized=True, columns=Computer)
def computers(ctx: SourceContext):
    """DLT resource, fetches JAMF computers via the /api/v1/computers-inventory endpoint.

    Yields:
        computer (Computer): The JAMF computer, parsed by the Pydantic Computer model.
    """
    paginator = PageNumberPaginator(page_param="page", total_path="totalCount")
    for page in ctx.client.paginate(
        "/api/v1/computers-inventory?section=GENERAL&section=HARDWARE&section=USER_AND_LOCATION&section=CONFIGURATION_PROFILES&section=LOCAL_USER_ACCOUNTS&section=SECURITY&section=OPERATING_SYSTEM&section=GROUP_MEMBERSHIPS",
        paginator=paginator,
    ):
        for computer in page:
            general = computer.pop("general")
            yield {
                **computer,
                **general,
            }


@app.resource(name="api_integrations", parallelized=True, columns=ApiIntegration)
def api_integrations(ctx: SourceContext):
    """DLT resource, fetches JAMF API integrations via the /api/v1/api-integrations endpoint.

    Yields:
        integration (ApiIntegration): The JAMF API integration, parsed by the Pydantic ApiIntegration model.
    """
    paginator = PageNumberPaginator(page_param="page", total_path="totalCount")
    for integration in ctx.client.paginate(
        "/api/v1/api-integrations", paginator=paginator
    ):
        yield integration


@app.resource(name="api_roles", parallelized=True, columns=ApiRole)
def api_roles(ctx: SourceContext):
    """DLT resource, fetches JAMF API roles via the /api/v1/api-roles endpoint.

    Yields:
        apirole (ApiRole): The JAMF API role, parsed by the Pydantic ApiRole model.
    """
    paginator = PageNumberPaginator(page_param="page", total_path="totalCount")
    for role in ctx.client.paginate("/api/v1/api-roles", paginator=paginator):
        yield role


def fetch_cloud_integrations(client: RESTClient) -> CloudIntegrationSnapshot:
    """Fetch a complete provider snapshot for all resources in this source run."""
    integrations: list[CloudIntegration] = []
    expected_total: int | None = None
    page_number = 0

    while True:
        response = client.get(
            "/api/v1/cloud-idp",
            params={"page": page_number, "page-size": 100},
        )
        response.raise_for_status()
        page = CloudIntegrationResponse.model_validate(response.json())

        if expected_total is None:
            expected_total = page.total_count
        elif page.total_count != expected_total:
            raise RuntimeError(
                "Cloud Identity Provider count changed during collection; retry."
            )

        integrations.extend(page.results)
        if len(integrations) == expected_total:
            break
        if not page.results or len(integrations) > expected_total:
            raise RuntimeError(
                "Cloud Identity Provider pagination returned an incomplete "
                "or inconsistent collection."
            )
        page_number += 1

    snapshot = CloudIntegrationSnapshot(
        total_count=len(integrations),
        results=integrations,
        cloudintegrationenabled=any(item.enabled for item in integrations),
    )
    return snapshot


@app.resource(
    name="cloud_integrations",
    parallelized=True,
    columns=CloudIntegrationSnapshot,
)
def cloud_integrations(ctx: SourceContext):
    """Persist the same provider snapshot used for account directory searches."""
    yield ctx.cloud_snapshot().model_dump(mode="json")


@app.resource(
    name="cloud_integration_details",
    parallelized=True,
    columns=CloudIntegrationAsset,
)
def cloud_integration_details(ctx: SourceContext):
    """Collect one Azure graph asset per discovered provider, including disabled ones."""
    if not ctx.tenant_id:
        raise ValueError(
            "A Jamf tenant hostname is required for cloud integration identity"
        )
    for provider in ctx.cloud_snapshot().results:
        graph_id = provider.graph_node_id(ctx.tenant_id)
        if graph_id is None:
            ctx.log_unsupported_provider(provider)
            continue
        identity = dict(
            summary=provider,
            graph_id=graph_id,
            tenant=ctx.tenant_id,
        )
        try:
            response = ctx.client.get(f"/api/v1/cloud-azure/{provider.id}")
            response.raise_for_status()
            details = AzureCloudConfiguration.model_validate(response.json())
            asset = CloudIntegrationAsset(**identity, details=details)
            if provider.enabled != details.server.enabled:
                logger.warning(
                    "Cloud integration %s enabled status differs between summary and details",
                    provider.id,
                )
        except Exception as error:
            logger.warning(
                "Cloud integration detail collection failed for provider %s: %s",
                provider.id,
                type(error).__name__,
            )
            asset = CloudIntegrationAsset(
                **identity, details_error=type(error).__name__
            )
        yield asset.model_dump(mode="json")


@app.resource(name="tenant", parallelized=True, columns=Tenant)
def tenant(host: str):
    parse_host = urlsplit(host)
    yield {"id": parse_host.hostname, "name": parse_host.hostname}


@dlt.source(name="jamf", max_table_nesting=0)
def source(
    credentials: Union[
        JamfPasswordCredentials, JamfClientCredentials
    ] = dlt.secrets.value,
    nodes_only: bool = False,
    saml_metadata_allowed_origins: str | None = dlt.config.value,
):
    """DLT source, defines JAMF collection resources and transformers.

    Args:
        credentials (JamfPasswordCredentials | JamfClientCredentials): The JAMF credentials configuration
        nodes_only: Skip enrichment used exclusively by graph edges.
        saml_metadata_allowed_origins (str | None): Comma-separated HTTPS origins that may
            serve the IdP metadata, set with SOURCES__JAMF__SAML_METADATA_ALLOWED_ORIGINS.
            Without it, only the Jamf origin may serve metadata.

    Returns:
        (tuple[users, user_details, sites, scripts, script_details, policy_details, policies, computers, computerextensionattributes, api_roles, api_integrations, accounts, account_details, account_groups, account_group_details]): A tuple of DLT resources/transformers registered for the JAMF source.

    """

    ctx = SourceContext(
        tenant_id=urlsplit(credentials.host).hostname,
        nodes_only=nodes_only,
        client=JamfTransport(credentials),
        base_url=credentials.host,
        allowed_idp_origins=parse_allowed_origins(saml_metadata_allowed_origins),
    )

    users_resource = users(ctx)
    policies_resource = policies(ctx)
    scripts_resource = scripts(ctx)
    accounts_resource = accounts(ctx)
    groups_resource = account_groups(ctx)
    sso_resource = sso(ctx)

    return (
        users_resource | user_details(ctx),
        policies_resource | policy_details(ctx),
        scripts_resource | script_details(ctx),
        accounts_resource | account_details(ctx),
        groups_resource | account_group_details(ctx),
        computers(ctx),
        computerextensionattributes(ctx),
        sites(ctx),
        api_integrations(ctx),
        api_roles(ctx),
        cloud_integrations(ctx),
        cloud_integration_details(ctx),
        sso_resource,
        sso_resource | saml_service_provider(),
        sso_resource | saml_account_resolution_rule(),
        sso_resource | saml_account_resolution_field(),
        sso_resource | saml_issuer(),
        sso_resource | saml_assertion_consumer_service(),
        tenant(credentials.host),
    )
