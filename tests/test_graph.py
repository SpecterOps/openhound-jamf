import json
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from typing import cast
from unittest.mock import MagicMock

import duckdb
import pytest
from openhound.core.models.entries_dataclass import EdgePath
from openhound.core.models.entries_dataclass import Node as BaseNode

from openhound_jamf.graph import JAMFNode
from openhound_jamf.kinds import edges as ek
from openhound_jamf.kinds import nodes as nk
from openhound_jamf.lookup import JamfLookup
from openhound_jamf.models.account import Account
from openhound_jamf.models.user import User


TENANT_ID = "Tenant.Example.com"


def _make_account() -> Account:
    lookup = MagicMock(spec=JamfLookup)
    lookup.tenant_id.return_value = TENANT_ID
    account = Account(
        id=7,
        name="alice",
        full_name="Alice Smith",
        email="Stored.User@Example.com",
        enabled="Enabled",
        access_level="Full Access",
        privilege_set="Administrator",
        directory_user=False,
    )
    account._lookup = cast(JamfLookup, lookup)
    return account


def _make_user(lookup: MagicMock | None = None) -> User:
    if lookup is None:
        lookup = MagicMock(spec=JamfLookup)
        lookup.tenant_id.return_value = TENANT_ID
        lookup.accounts_by_name.return_value = []
        lookup.accounts_by_email.return_value = []
    user = User(
        id=9,
        name="alice",
        full_name="Alice Smith",
        email="alice@example.com",
        phone_number="555-0100",
    )
    user._lookup = cast(JamfLookup, lookup)
    return user


def test_guid_uppercases_existing_uuid():
    """Keep existing graph identities when ingest stops normalizing ObjectIDs."""
    assert (
        JAMFNode.guid("mixedCaseSourceId", nk.ACCOUNT, TENANT_ID)
        == BaseNode.guid("mixedCaseSourceId", nk.ACCOUNT, TENANT_ID).upper()
    )


def test_node_id_is_uppercase():
    """Ensure emitted JAMF nodes satisfy the uppercase ObjectID requirement."""
    node_id = _make_account().as_node.id

    assert node_id == node_id.upper()


def test_id_edge_paths_reference_uppercase_node_ids():
    """Ensure uppercasing ObjectIDs does not disconnect edge endpoints."""
    account = _make_account()
    admin_edge = next(edge for edge in account.edges if edge.kind == ek.ADMIN_TO)
    edge_start = cast(EdgePath, admin_edge.start)
    edge_end = cast(EdgePath, admin_edge.end)

    assert (edge_start.value, edge_end.value) == (
        account.as_node.id,
        account.tenant_node_id,
    )


def test_name_property_is_uppercased():
    """Keep existing graph names when ingest stops normalizing `name`."""
    account = _make_account()

    assert account.as_node.properties.name == "ALICE"


def test_displayname_property_is_not_uppercased():
    """`displayname` is explicitly out of scope for uppercasing."""
    account = _make_account()

    assert account.as_node.properties.displayname == "alice"


def test_matched_name_edges_resolve_after_uppercasing_name():
    """Uppercasing `name` on the graph node must not break the internal
    User -> Account name-match edge, which queries raw (pre-transform)
    lookup data via `self.name` on the Pydantic model, not the uppercased
    node properties.
    """
    lookup = MagicMock(spec=JamfLookup)
    lookup.tenant_id.return_value = TENANT_ID
    lookup.accounts_by_name.return_value = [(7,)]
    lookup.accounts_by_email.return_value = []
    user = _make_user(lookup=lookup)

    # The node-level name is uppercased...
    assert user.as_node.properties.name == "ALICE"

    # ...but the internal lookup still matches on the raw (mixed-case) name.
    matched_edges = list(user._matched_name_edges)
    lookup.accounts_by_name.assert_called_once_with("alice")
    assert len(matched_edges) == 1
    assert matched_edges[0].kind == ek.MATCHED_NAME


@pytest.fixture
def full_name_connection() -> Iterator[duckdb.DuckDBPyConnection]:
    with duckdb.connect(":memory:") as connection:
        connection.execute("CREATE SCHEMA jamf")
        connection.execute("CREATE TABLE jamf.tenant (id VARCHAR)")
        connection.execute("INSERT INTO jamf.tenant VALUES (?)", [TENANT_ID])
        connection.execute(
            "CREATE TABLE jamf.account_details "
            "(id INTEGER, full_name VARCHAR, name VARCHAR, email VARCHAR)"
        )
        yield connection


@pytest.mark.parametrize(
    ("user_full_name", "account_full_name", "matches"),
    [
        ("James Bird", "James Bird", True),
        ("James Bird", "James Bird local account", True),
        ("James Bird 2nd computer", "James Bird", True),
        ("James O'Bird", "James O'Bird local account", True),
        ("James Bird", "James Birdington 2", False),
        ("James Bird", "NotJames Bird local account", False),
        ("Dr James Bird local", "James Bird", False),
        ("Rick Sanchez", "Steffany Rick Sanchez", False),
        ("Rick Sanchez", "Steffany Rick Sanchez local", False),
        ("James Bird", " James Bird local", False),
        ("James Bird", "James Bird\tlocal", False),
        ("James Bird", "James Bird\N{NO-BREAK SPACE}local", False),
        ("James Bird", "james Bird local", False),
        ("James Bird", None, False),
        (" James Bird", "", False),
        ("  James Bird", " ", False),
        ("", " James Bird", False),
        (" ", "  James Bird", False),
    ],
)
def test_accounts_by_full_name_requires_exact_or_space_delimited_prefix(
    full_name_connection, user_full_name, account_full_name, matches
):
    full_name_connection.execute(
        "INSERT INTO jamf.account_details (id, full_name) VALUES (7, ?)",
        [account_full_name],
    )

    lookup = JamfLookup(full_name_connection)
    assert lookup.accounts_by_full_name(user_full_name) == ([(7,)] if matches else [])


def test_matched_full_name_edges_connect_computer_user_to_distinct_accounts(
    full_name_connection,
):
    full_name_connection.executemany(
        "INSERT INTO jamf.account_details VALUES (?, ?, ?, ?)",
        [
            (7, "James Bird", "local.james", "local@example.com"),
            (7, "James Bird", "local.james", "local@example.com"),
            (8, "James Bird local account", "admin.james", "admin@example.com"),
            (9, "James Birdington 2", "another.james", "another@example.com"),
        ],
    )
    user = User(
        id=9,
        name="computer.james",
        full_name="James Bird",
        email="computer@example.com",
        phone_number="555-0100",
    )
    user._lookup = JamfLookup(full_name_connection)

    edges = [asdict(edge) for edge in user.edges]

    assert user.as_node.kinds == [nk.USER]
    assert len(edges) == 2
    for edge in edges:
        assert edge["kind"] == "jamf_MatchedFullName"
        assert edge["start"] == {"match_by": "id", "value": user.as_node.id}
        assert edge["end"]["match_by"] == "id"
        assert edge["properties"]["traversable"] is True
    assert {edge["end"]["value"] for edge in edges} == {
        JAMFNode.guid(str(account_id), nk.ACCOUNT, TENANT_ID) for account_id in (7, 8)
    }


def test_matched_full_name_edge_is_registered_as_traversable():
    schema_file = Path(__file__).parents[1] / "extension" / "schema.json"
    schema = json.loads(schema_file.read_text())
    relationships = [
        kind
        for kind in schema["relationship_kinds"]
        if kind["name"] == ek.MATCHED_FULL_NAME
    ]

    assert len(relationships) == 1
    assert relationships[0]["is_traversable"] is True
