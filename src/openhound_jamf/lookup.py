from functools import lru_cache

from duckdb import DuckDBPyConnection
from openhound.core.lookup import LookupManager

from openhound_jamf.cloud_snapshot import cloud_snapshot_rows


class JamfLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "jamf"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client

    @lru_cache
    def sites(self):
        return self._find_all_objects(f"""SELECT id FROM {self.schema}.sites""")

    @lru_cache
    def tenant_id(self):
        return self._find_single_object(f"SELECT id FROM {self.schema}.tenant")

    @lru_cache
    def client_has_permission(self, client_id: int, privilege: str):
        return self._find_single_object(
            f"""
            SELECT role_name FROM {self.schema}.api_client_resolved_privileges
            WHERE client_id = ? AND privilege = ?
            """,
            [client_id, privilege],
        )

    @lru_cache
    def client_permissions(self, client_id: int):
        return self._find_all_objects(
            f"""
            SELECT privilege FROM {self.schema}.api_client_resolved_privileges
            WHERE client_id = ?
            """,
            [client_id],
        )

    @lru_cache
    def all_computers(self):
        return self._find_all_objects(f"SELECT id FROM {self.schema}.computers")

    @lru_cache
    def computers_by_site(self, site_id: str):
        return self._find_all_objects(
            f"SELECT id FROM {self.schema}.computers WHERE site->>'$.id' = ?",
            [site_id],
        )

    @lru_cache
    def all_accounts(self):
        return self._find_all_objects(f"SELECT id FROM {self.schema}.account_details")

    @lru_cache
    def all_groups(self):
        return self._find_all_objects(
            f"SELECT id FROM {self.schema}.account_group_details"
        )

    @lru_cache
    def policies_exist(self):
        return self._find_single_object(
            f"SELECT id FROM {self.schema}.policy_details LIMIT 1"
        )

    @lru_cache
    def roles_exist(self):
        return self._find_single_object(
            f"SELECT id FROM {self.schema}.api_roles LIMIT 1"
        )

    @lru_cache
    def recurring_policy_computers(self):
        return self._find_all_objects(
            f"SELECT computer_id FROM {self.schema}.recurring_policy_target_computers"
        )

    @lru_cache
    def accounts_by_email(self, email: str):
        return self._find_all_objects(
            f"SELECT id FROM {self.schema}.account_details WHERE email = ?",
            [email],
        )

    @lru_cache
    def accounts_by_name(self, name: str):
        return self._find_all_objects(
            f"SELECT id FROM {self.schema}.account_details WHERE name = ? OR full_name = ?",
            [name, name],
        )

    @lru_cache
    def accounts_by_full_name(self, full_name: str) -> list[tuple[int]]:
        """Find accounts with the same full name or a space-delimited suffix on either name."""
        if not full_name.strip():
            return []

        # Apply the same whitespace test to account names as str.strip() does above.
        return self._find_all_objects(
            rf"""
            WITH computer_user(full_name) AS (VALUES (?))
            SELECT DISTINCT a.id
            FROM {self.schema}.account_details AS a
            CROSS JOIN computer_user AS u
            WHERE regexp_matches(a.full_name, '[^[:space:]\p{{Z}}\x85\x1c-\x1f]')
              AND (
                  a.full_name = u.full_name
                  OR starts_with(a.full_name, u.full_name || ' ')
                  OR starts_with(u.full_name, a.full_name || ' ')
              )
            ORDER BY a.id
            """,
            [full_name],
        )

    @lru_cache
    def clients_exist(self):
        return self._find_single_object(
            f"SELECT id FROM {self.schema}.api_integrations LIMIT 1"
        )

    @lru_cache
    def extension_attrs_exist(self):
        return self._find_single_object(
            f"SELECT id FROM {self.schema}.computerextensionattributes LIMIT 1"
        )

    @lru_cache
    def sso_config_type(self):
        return self._find_single_object(
            f"SELECT configuration_type FROM {self.schema}.sso WHERE sso_enabled = true"
        )

    @lru_cache
    def cloud_integration_enabled(self) -> bool:
        """Return the collected enabled status, or false when no snapshot exists."""
        rows = cloud_snapshot_rows(self.client, self.schema, "cloudintegrationenabled")
        if not rows:
            return False
        if len(rows) > 1:
            raise RuntimeError(
                "Expected one Cloud Identity Provider snapshot. "
                "Run collection and preprocessing with cloud_integrations included."
            )
        enabled = rows[0][0]
        if not isinstance(enabled, bool):
            raise RuntimeError(
                "Cloud Identity Provider snapshot has an invalid enabled status."
            )
        return enabled

    @lru_cache
    def ldap_match_user_ids(self, account_id: int) -> list[str]:
        """Return distinct Azure object IDs matched to the given Jamf account."""
        rows = self.client.execute(
            f"SELECT DISTINCT azure_object_id FROM {self.schema}.cloud_ldap_matches WHERE account_id = ?",
            [account_id],
        ).fetchall()
        return [row[0] for row in rows]

    @lru_cache
    def ldap_match_group_ids(self, group_id: int) -> list[str]:
        """Return distinct Azure object IDs matched to the given Jamf group."""
        rows = self.client.execute(
            f"SELECT DISTINCT azure_object_id FROM {self.schema}.cloud_ldap_group_matches WHERE group_id = ?",
            [group_id],
        ).fetchall()
        return [row[0] for row in rows]
