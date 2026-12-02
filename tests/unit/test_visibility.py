"""``Visibility`` and ``TypeRule``: checks, ``narrow`` and the SQL condition."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import create_engine

import audit_trail
from audit_trail import query
from audit_trail.tables import build_tables
from audit_trail.visibility import UNRESTRICTED, TypeRule, Visibility

INVOICE = TypeRule(verbs={"invoice.created", "invoice.sent"}, hidden_fields={"iban"})


def test_exported_from_the_package_and_the_query_module() -> None:
    assert audit_trail.Visibility is Visibility
    assert query.Visibility is Visibility
    assert audit_trail.TypeRule is TypeRule
    assert audit_trail.UNRESTRICTED is UNRESTRICTED


def test_defaults_restrict_nothing() -> None:
    visibility = Visibility()

    assert visibility == UNRESTRICTED
    assert visibility is not UNRESTRICTED
    assert visibility.types == {}
    assert visibility.mark_hidden is False
    assert TypeRule() == TypeRule(verbs=None, exclude_verbs=(), hidden_fields=())


@pytest.mark.parametrize(
    "field",
    [
        "object_types",
        "verbs",
        "scope_ids",
        "exclude_object_types",
        "exclude_verbs",
        "hidden_fields",
        "hidden_header_fields",
    ],
)
def test_visibility_rejects_str(field: str) -> None:
    options: dict[str, Any] = {field: "abc"}
    with pytest.raises(TypeError, match=field):
        Visibility(**options)


@pytest.mark.parametrize("field", ["verbs", "exclude_verbs", "hidden_fields"])
def test_type_rule_rejects_str(field: str) -> None:
    options: dict[str, Any] = {field: "abc"}
    with pytest.raises(TypeError, match=field):
        TypeRule(**options)


def test_types_must_map_to_type_rules() -> None:
    bad_rule: Any = {"Invoice": {"verbs": {"invoice.sent"}}}
    not_a_mapping: Any = [("Invoice", INVOICE)]

    with pytest.raises(TypeError, match="Invoice"):
        Visibility(types=bad_rule)
    with pytest.raises(TypeError, match="mapping"):
        Visibility(types=not_a_mapping)


@pytest.mark.parametrize(
    "name", ["actor_id", "actor_label", "remote_addr", "meta", "meta.tenant"]
)
def test_hidden_header_fields_accepts_header_fields(name: str) -> None:
    assert Visibility(hidden_header_fields={name}).hidden_header_fields == {name}


@pytest.mark.parametrize(
    "name", ["id", "issued_at", "from_snapshot", "ip", "meta.", "metadata", "Meta"]
)
def test_hidden_header_fields_rejects_other_names(name: str) -> None:
    with pytest.raises(ValueError, match=repr(name)):
        Visibility(hidden_header_fields={name})


def test_nothing_allows_no_entry() -> None:
    assert Visibility.NOTHING.object_types == frozenset()
    assert isinstance(Visibility.NOTHING, Visibility)


# narrow


def test_narrow_intersects_allowlists() -> None:
    mine = Visibility(object_types={"Invoice", "Note"}, verbs=None, scope_ids={"t1"})
    other = Visibility(object_types={"Note", "Payment"}, verbs={"v"}, scope_ids=None)

    narrowed = mine.narrow(other)

    assert narrowed.object_types == {"Note"}
    assert narrowed.verbs == {"v"}
    assert narrowed.scope_ids == {"t1"}
    assert Visibility().narrow(Visibility()).object_types is None


def test_narrow_adds_up_exclusions_and_hidden_fields() -> None:
    mine = Visibility(
        exclude_object_types={"Payment"},
        exclude_verbs={"a"},
        hidden_fields={"iban"},
        hidden_header_fields={"remote_addr"},
    )
    other = Visibility(
        exclude_object_types={"Secret"},
        exclude_verbs={"b"},
        hidden_fields={"email"},
        hidden_header_fields={"meta.tenant"},
        mark_hidden=True,
    )

    narrowed = mine.narrow(other)

    assert narrowed == Visibility(
        exclude_object_types={"Payment", "Secret"},
        exclude_verbs={"a", "b"},
        hidden_fields={"iban", "email"},
        hidden_header_fields={"remote_addr", "meta.tenant"},
        mark_hidden=True,
    )
    assert mine.narrow(Visibility()).mark_hidden is False


def test_narrow_combines_type_rules() -> None:
    note = TypeRule(exclude_verbs={"note.deleted"})
    mine = Visibility(types={"Invoice": INVOICE, "Note": note})
    other = Visibility(
        types={
            "Invoice": TypeRule(
                verbs={"invoice.sent", "invoice.voided"},
                exclude_verbs={"invoice.sent"},
                hidden_fields={"amount"},
            ),
            "Payment": TypeRule(verbs=set()),
        }
    )

    narrowed = mine.narrow(other)

    assert narrowed.types == {
        "Invoice": TypeRule(
            verbs={"invoice.sent"},
            exclude_verbs={"invoice.sent"},
            hidden_fields={"iban", "amount"},
        ),
        "Note": note,
        "Payment": TypeRule(verbs=set()),
    }
    assert mine.types == {"Invoice": INVOICE, "Note": note}


def test_narrow_with_unrestricted_is_identity() -> None:
    visibility = Visibility(verbs={"v"}, types={"Invoice": INVOICE})

    assert visibility.narrow(UNRESTRICTED) is visibility
    assert UNRESTRICTED.narrow(visibility) is visibility
    assert UNRESTRICTED.narrow(UNRESTRICTED) is UNRESTRICTED


def test_narrow_with_nothing_is_nothing() -> None:
    visibility = Visibility(
        object_types={"Invoice"}, hidden_fields={"iban"}, mark_hidden=True
    )

    assert visibility.narrow(Visibility.NOTHING) is Visibility.NOTHING
    assert Visibility.NOTHING.narrow(visibility) is Visibility.NOTHING
    assert UNRESTRICTED.narrow(Visibility.NOTHING) is Visibility.NOTHING
    assert Visibility.NOTHING.narrow(UNRESTRICTED) is Visibility.NOTHING


@pytest.mark.parametrize("field", ["object_types", "verbs", "scope_ids"])
def test_narrow_to_an_empty_allowlist_is_nothing(field: str) -> None:
    def only(values: Any) -> Visibility:
        return Visibility(**{field: values})

    empty = only(())
    disjoint = (only({"a"}), only({"b"}))

    assert Visibility(mark_hidden=True).narrow(empty) is Visibility.NOTHING
    assert empty.narrow(UNRESTRICTED) is Visibility.NOTHING
    assert UNRESTRICTED.narrow(empty) is Visibility.NOTHING
    assert disjoint[0].narrow(disjoint[1]) is Visibility.NOTHING


def test_narrow_to_nothing_shows_the_same_rows() -> None:
    # An empty allowlist and NOTHING both compile to a condition no row meets.
    assert "false" in sql(Visibility(scope_ids=()))
    assert "false" in sql(Visibility.NOTHING)


# predicate


def sql(visibility: Visibility) -> str:
    table = build_tables().activity
    compiled = visibility.predicate(table).compile(
        dialect=create_engine("postgresql+psycopg://").dialect,
        compile_kwargs={"literal_binds": True},
    )
    return str(compiled)


def test_predicate_without_rules_is_true() -> None:
    assert sql(Visibility()) == "true"
    assert sql(Visibility(hidden_fields={"iban"}, mark_hidden=True)) == "true"
    assert sql(Visibility(types={"Invoice": TypeRule(hidden_fields={"x"})})) == "true"


def test_predicate_exclusions_let_null_through() -> None:
    condition = sql(Visibility(exclude_object_types={"Payment"}))

    assert "object_type IS NULL OR" in condition
    assert "NOT IN ('Payment')" in condition


def test_predicate_type_rules_apply_to_their_type_only() -> None:
    condition = sql(Visibility(types={"Invoice": INVOICE}))

    assert "object_type IS DISTINCT FROM 'Invoice'" in condition
    assert "verb IN ('invoice.created', 'invoice.sent')" in condition


# repr


def test_repr_shows_only_the_fields_that_are_set() -> None:
    assert repr(Visibility()) == "Visibility()"
    assert repr(TypeRule()) == "TypeRule()"
    assert repr(Visibility.NOTHING) == "Visibility.NOTHING"
    assert repr(UNRESTRICTED) == "UNRESTRICTED"
    assert repr(Visibility(object_types=())) == "Visibility(object_types=set())"
    assert repr(
        Visibility(
            verbs=["b", "a"],
            exclude_verbs={"c"},
            types={"Note": TypeRule(verbs=()), "Invoice": INVOICE},
            mark_hidden=True,
        )
    ) == (
        "Visibility(verbs={'a', 'b'}, exclude_verbs={'c'}, types={"
        "'Invoice': TypeRule(verbs={'invoice.created', 'invoice.sent'}, "
        "hidden_fields={'iban'}), 'Note': TypeRule(verbs=set())}, "
        "mark_hidden=True)"
    )
