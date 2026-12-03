"""Field masking of ``Visibility``: entries, headers, access counts."""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Column, ForeignKey, Table
from sqlalchemy.exc import UnboundExecutionError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

import audit_trail
from audit_trail import AuditOptions
from audit_trail._compaction import ActivityData, ActivityRow, FieldChange, compact_rows
from audit_trail.diff import ERASED, MASKED, REDACTED
from audit_trail.query import AccessCount, LabelResolver, TransactionHeader
from audit_trail.serialization import JSONValue
from audit_trail.tables import build_tables
from audit_trail.visibility import (
    TypeRule,
    Visibility,
    _mask_activity,
    _mask_counts,
    _mask_header,
)

CREATED_AT = datetime(2026, 9, 25, 12, 0, tzinfo=UTC)
CORRELATION = UUID("00000000-0000-0000-0000-00000000000c")
REQUEST = UUID("00000000-0000-0000-0000-00000000000d")
HASHED = "h1:0123abcd"


def row(
    row_id: int = 1,
    verb: str = "entity.updated",
    *,
    changes: dict[str, FieldChange] | None = None,
    payload: dict[str, JSONValue] | None = None,
    object_type: str = "Invoice",
    object_id: str = "1",
    actor_id: str | None = "ann",
    scope_id: str | None = "t1",
) -> ActivityRow:
    data: ActivityData = {
        "v": 1,
        "context": {
            "actor_type": "user",
            "actor_label": "Ann",
            "remote_addr": "192.0.2.7",
            "request_id": str(REQUEST),
            "meta": {"tenant": "t1", "plan": "pro"},
        },
    }
    if changes is not None:
        data["changes"] = changes
    if payload is not None:
        data["payload"] = payload
    return {
        "id": row_id,
        "transaction_id": 1,
        "verb": verb,
        "severity": 10,
        "object_type": object_type,
        "object_id": object_id,
        "object_label": "Invoice 1",
        "target_type": None,
        "target_id": None,
        "actor_id": actor_id,
        "scope_id": scope_id,
        "correlation_id": CORRELATION,
        "created_at": CREATED_AT,
        "data": data,
    }


def header(**fields: object) -> TransactionHeader:
    values: dict[str, object] = {
        "id": 1,
        "issued_at": CREATED_AT,
        "actor_type": "user",
        "actor_id": "ann",
        "actor_label": "Ann",
        "remote_addr": "192.0.2.7",
        "user_agent": "Firefox",
        "method": "POST",
        "path": "/invoices",
        "channel": "api",
        "auth_method": "password",
        "request_id": REQUEST,
        "correlation_id": CORRELATION,
        "scope_id": "t1",
        "meta": {"tenant": "t1", "plan": "pro"},
        "from_snapshot": False,
    }
    values.update(fields)
    return TransactionHeader(**values)  # type: ignore[arg-type]


def test_masked_is_exported() -> None:
    assert MASKED == "[hidden]"
    assert audit_trail.MASKED is MASKED


def test_header_masked_defaults_to_empty() -> None:
    assert header().masked == frozenset()


def test_hidden_column_change_keeps_key_and_null() -> None:
    changes: dict[str, FieldChange] = {
        "iban": [None, "DE1"],
        "amount": [1, 2],
    }
    masked = _mask_activity(row(changes=changes), Visibility(hidden_fields={"iban"}))

    assert masked["data"]["changes"] == {"iban": [None, MASKED], "amount": [1, 2]}


def test_markers_and_hashes_are_masked_too() -> None:
    changes: dict[str, FieldChange] = {
        "secret": [REDACTED, ERASED],
        "email": [HASHED, None],
    }
    masked = _mask_activity(
        row(changes=changes), Visibility(hidden_fields={"secret", "email"})
    )

    assert masked["data"]["changes"] == {
        "secret": [MASKED, MASKED],
        "email": [MASKED, None],
    }


def test_relationship_ids_are_masked() -> None:
    changes: dict[str, FieldChange] = {
        "tags": {"added": ["1", "2"], "removed": [ERASED]},
    }
    masked = _mask_activity(row(changes=changes), Visibility(hidden_fields={"tags"}))

    assert masked["data"]["changes"] == {
        "tags": {"added": [MASKED, MASKED], "removed": [MASKED]},
    }


def test_payload_keys_are_masked() -> None:
    payload: dict[str, JSONValue] = {
        "iban": "DE1",
        "nested": {"a": 1},
        "empty": None,
        "to": "x",
    }
    masked = _mask_activity(
        row(verb="invoice.sent", payload=payload),
        Visibility(hidden_fields={"iban", "nested", "empty"}),
    )

    assert masked["data"]["payload"] == {
        "iban": MASKED,
        "nested": MASKED,
        "empty": None,
        "to": "x",
    }


def test_update_with_only_hidden_fields_is_kept() -> None:
    changes: dict[str, FieldChange] = {"iban": ["DE1", "DE2"]}
    masked = _mask_activity(row(changes=changes), Visibility(hidden_fields={"iban"}))

    assert masked["verb"] == "entity.updated"
    assert masked["data"]["changes"] == {"iban": [MASKED, MASKED]}


def test_type_rule_masks_only_its_type() -> None:
    changes: dict[str, FieldChange] = {"iban": ["DE1", "DE2"]}
    visibility = Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})})

    invoice = _mask_activity(row(changes=changes), visibility)
    payment = _mask_activity(row(changes=changes, object_type="Payment"), visibility)

    assert invoice["data"]["changes"] == {"iban": [MASKED, MASKED]}
    assert payment["data"]["changes"] == changes


def test_global_and_type_fields_add_up() -> None:
    changes: dict[str, FieldChange] = {"iban": ["a", "b"], "note": ["c", "d"]}
    visibility = Visibility(
        hidden_fields={"note"}, types={"Invoice": TypeRule(hidden_fields={"iban"})}
    )

    masked = _mask_activity(row(changes=changes), visibility)

    assert masked["data"]["changes"] == {
        "iban": [MASKED, MASKED],
        "note": [MASKED, MASKED],
    }


def test_header_fields_mask_entry_context_and_columns() -> None:
    visibility = Visibility(
        hidden_header_fields={
            "actor_id",
            "scope_id",
            "correlation_id",
            "remote_addr",
            "request_id",
            "meta.plan",
        }
    )

    masked = _mask_activity(row(changes={}), visibility)

    assert masked["actor_id"] == MASKED
    assert masked["scope_id"] == MASKED
    assert masked["correlation_id"] is None
    assert masked["data"]["context"] == {
        "actor_type": "user",
        "actor_label": "Ann",
        "meta": {"tenant": "t1"},
    }


def test_hidden_meta_removes_all_of_it() -> None:
    masked = _mask_activity(
        row(changes={}), Visibility(hidden_header_fields={"meta", "actor_label"})
    )

    assert "meta" not in masked["data"]["context"]
    assert "actor_label" not in masked["data"]["context"]


def test_null_columns_stay_null() -> None:
    masked = _mask_activity(
        row(changes={}, actor_id=None, scope_id=None),
        Visibility(hidden_header_fields={"actor_id", "scope_id"}),
    )

    assert masked["actor_id"] is None
    assert masked["scope_id"] is None


def test_input_is_not_modified() -> None:
    original = row(
        changes={"iban": ["a", "b"], "tags": {"added": ["1"], "removed": []}},
        payload={"iban": "x"},
    )
    before = copy.deepcopy(original)

    _mask_activity(
        original,
        Visibility(
            hidden_fields={"iban", "tags"},
            hidden_header_fields={"actor_id", "meta.plan", "remote_addr"},
        ),
    )

    assert original == before


def test_nothing_hidden_returns_the_same_row() -> None:
    original = row(changes={"iban": ["a", "b"]})

    assert _mask_activity(original, Visibility(verbs={"entity.updated"})) is original


def test_header_fields_become_none_and_are_listed() -> None:
    hidden = {"actor_id", "remote_addr", "correlation_id", "scope_id", "meta.plan"}

    masked = _mask_header(header(), Visibility(hidden_header_fields=hidden))

    assert masked == header(
        actor_id=None,
        remote_addr=None,
        correlation_id=None,
        scope_id=None,
        meta={"tenant": "t1"},
        masked=frozenset(hidden),
    )


def test_header_meta_hides_all_of_meta() -> None:
    masked = _mask_header(header(), Visibility(hidden_header_fields={"meta"}))

    assert masked.meta is None
    assert masked.masked == {"meta"}


def test_header_without_hidden_fields_is_unchanged() -> None:
    original = header()

    assert _mask_header(original, Visibility(hidden_fields={"iban"})) is original


def test_header_input_meta_is_not_modified() -> None:
    original = header()

    _mask_header(original, Visibility(hidden_header_fields={"meta.plan"}))

    assert original.meta == {"tenant": "t1", "plan": "pro"}


def counts() -> list[AccessCount]:
    return [
        AccessCount("ann", 2, CREATED_AT + timedelta(1), CREATED_AT + timedelta(5)),
        AccessCount(None, 1, CREATED_AT, CREATED_AT),
        AccessCount("bob", 3, CREATED_AT + timedelta(2), CREATED_AT + timedelta(3)),
    ]


def test_hidden_actor_collapses_access_counts() -> None:
    masked = _mask_counts(counts(), Visibility(hidden_header_fields={"actor_id"}))

    assert masked == [AccessCount(MASKED, 6, CREATED_AT, CREATED_AT + timedelta(5))]


def test_counts_without_actors_collapse_to_none() -> None:
    only_none = [AccessCount(None, 1, CREATED_AT, CREATED_AT)]

    masked = _mask_counts(only_none, Visibility(hidden_header_fields={"actor_id"}))

    assert masked == only_none


@pytest.mark.parametrize(
    "visibility",
    [Visibility(), Visibility(hidden_header_fields={"remote_addr"})],
)
def test_counts_kept_unless_actor_hidden(visibility: Visibility) -> None:
    assert _mask_counts(counts(), visibility) == counts()


def test_recompacting_masked_rows_changes_nothing() -> None:
    rows = [
        row(1, changes={"iban": ["a", "b"], "amount": [1, 2]}),
        row(2, changes={"iban": ["b", "c"]}),
        # Two actors on one object: not merged, before or after masking.
        row(3, changes={"iban": ["c", "d"]}, object_id="2"),
        row(4, changes={"iban": ["d", "e"]}, object_id="2", actor_id="bob"),
    ]
    visibility = Visibility(hidden_fields={"iban"}, hidden_header_fields={"actor_id"})

    compacted = compact_rows(rows)
    masked = [_mask_activity(item, visibility) for item in compacted]

    assert [item["id"] for item in masked] == [1, 3, 4]
    assert {item["actor_id"] for item in masked} == {MASKED}
    assert masked[0]["data"]["changes"] == {
        "iban": [MASKED, MASKED],
        "amount": [1, 2],
    }
    assert compact_rows(masked) == masked


def test_rows_of_a_hidden_actor_are_not_merged() -> None:
    rows = [
        row(1, changes={"amount": [1, 2]}, actor_id=MASKED),
        row(2, changes={"amount": [2, 3]}, actor_id=MASKED),
    ]

    assert compact_rows(rows) == rows


def test_masked_values_never_compare_equal() -> None:
    rows = [
        row(1, changes={"iban": [MASKED, "x"]}),
        row(2, changes={"iban": ["x", MASKED]}),
    ]

    (merged,) = compact_rows(rows)

    assert merged["data"]["changes"] == {"iban": [MASKED, MASKED]}


def test_state_values_are_masked_whole() -> None:
    entry = row(changes={"iban": ["DE1", "DE2"]})
    entry["data"]["state"] = {"iban": "DE2", "tags": ["1", "2"], "note": None, "n": 5}

    masked = _mask_activity(entry, Visibility(hidden_fields={"iban", "tags", "note"}))

    assert masked["data"]["state"] == {
        "iban": MASKED,
        "tags": MASKED,
        "note": None,
        "n": 5,
    }
    assert entry["data"]["state"]["iban"] == "DE2"  # the input is left alone


class Base(DeclarativeBase):
    pass


card_board = Table(
    "card_board",
    Base.metadata,
    Column("card_id", ForeignKey("card.id"), primary_key=True),
    Column("board_id", ForeignKey("board.id"), primary_key=True),
)


class Board(Base):
    __tablename__ = "board"
    __audit__ = AuditOptions(label=lambda board: str(board.id))
    id: Mapped[int] = mapped_column(primary_key=True)


class Card(Base):
    __tablename__ = "card"
    id: Mapped[int] = mapped_column(primary_key=True)
    board_id: Mapped[int | None] = mapped_column(ForeignKey("board.id"))
    boards: Mapped[list[Board]] = relationship(secondary=card_board, viewonly=True)


def card(changes: dict[str, FieldChange]) -> ActivityRow:
    return row(changes=changes, object_type="Card")


def test_label_resolver_does_not_look_up_masked_ids() -> None:
    resolver = LabelResolver(build_tables(), Base)
    masked = _mask_activity(
        card({"board_id": [1, 2], "boards": {"added": ["1"], "removed": []}}),
        Visibility(hidden_fields={"board_id", "boards"}),
    )

    # The session has no bind: any lookup would raise.
    with Session() as session:
        assert resolver.resolve(session, [masked]) == {}


def test_label_resolver_looks_up_unmasked_ids() -> None:
    resolver = LabelResolver(build_tables(), Base)

    with Session() as session, pytest.raises(UnboundExecutionError):
        resolver.resolve(session, [card({"board_id": [1, 2]})])
