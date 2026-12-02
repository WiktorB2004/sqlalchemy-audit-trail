"""Model rules: ``AuditOptions(visibility=...)`` read by
``by_actor_type(models=...)``."""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from enum import StrEnum
from typing import Any

import pytest
from sqlalchemy import ForeignKey, create_engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    column_property,
    mapped_column,
    registry,
    relationship,
)

from audit_trail import AuditContext, Audited, AuditOptions, AuditTrail
from audit_trail import visibility as visibility_module
from audit_trail.visibility import UNRESTRICTED, TypeRule, Visibility, by_actor_type


class Role(StrEnum):
    USER = "user"
    SUPPORT = "support"


def same(visibility: object, other: Visibility) -> bool:
    # `narrow` returns frozensets; the repr shows only the rules.
    return repr(visibility) == repr(other)


def ctx(actor_type: str) -> AuditContext:
    return AuditContext(actor_type=actor_type)


def invoice_models(rules: dict[str, TypeRule], **options: Any) -> type[DeclarativeBase]:
    class Base(DeclarativeBase):
        pass

    class Customer(Base, Audited):
        __tablename__ = "customer"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str]
        invoices: Mapped[list[Invoice]] = relationship(back_populates="customer")

    class Invoice(Base, Audited):
        __tablename__ = "invoice"
        id: Mapped[int] = mapped_column(primary_key=True)
        iban: Mapped[str]
        amount: Mapped[int] = mapped_column()
        secret: Mapped[str] = mapped_column(info={"audit": "exclude"})
        customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id"))
        customer: Mapped[Customer] = relationship(back_populates="invoices")
        doubled = column_property(amount * 2)

        __audit__ = AuditOptions(visibility=rules, **options)

    # The registry refers to its classes weakly; keep them alive.
    Base.models = (Customer, Invoice)
    return Base


def test_audit_options_visibility_defaults_to_no_rules() -> None:
    assert AuditOptions().visibility == {}


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (["user"], "must be a mapping of actor types to TypeRule"),
        ({1: TypeRule()}, "actor type 1 must be a str"),
        (
            {"user": Visibility()},
            r"visibility\['user'\] must be a TypeRule, got Visibility",
        ),
        ({Role.USER: {"iban"}}, r"visibility\['user'\] must be a TypeRule, got set"),
    ],
)
def test_audit_options_visibility_is_checked(value: Any, message: str) -> None:
    with pytest.raises(TypeError, match=message):
        AuditOptions(visibility=value)


def test_model_rules_narrow_the_actor_types_visibility() -> None:
    base = invoice_models(
        {
            "user": TypeRule(hidden_fields={"iban"}),
            Role.SUPPORT: TypeRule(exclude_verbs={"entity.deleted"}),
        }
    )
    resolve = by_actor_type(
        {
            "user": Visibility(
                object_types={"Invoice", "Customer"},
                types={"Invoice": TypeRule(verbs={"entity.created"})},
            ),
            Role.SUPPORT: UNRESTRICTED,
            "admin": UNRESTRICTED,
        },
        models=base,
    )

    assert same(
        resolve(ctx("user")),
        Visibility(
            object_types={"Invoice", "Customer"},
            types={
                "Invoice": TypeRule(verbs={"entity.created"}, hidden_fields={"iban"})
            },
        ),
    )
    assert same(
        resolve(ctx("support")),
        Visibility(types={"Invoice": TypeRule(exclude_verbs={"entity.deleted"})}),
    )
    assert resolve(ctx("admin")) is UNRESTRICTED


def test_model_rules_cannot_widen() -> None:
    # A model rule allowing a verb the mapping hides still hides it.
    base = invoice_models({"user": TypeRule(verbs={"entity.created", "x"})})
    resolve = by_actor_type(
        {"user": Visibility(types={"Invoice": TypeRule(verbs={"entity.created"})})},
        models=base,
    )

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Invoice": TypeRule(verbs={"entity.created"})}),
    )


def test_an_actor_type_only_in_model_rules_gets_the_default(
    caplog: pytest.LogCaptureFixture,
) -> None:
    base = invoice_models({"guest": TypeRule(hidden_fields={"iban"})})
    resolve = by_actor_type({"user": UNRESTRICTED}, models=base)

    with caplog.at_level(logging.WARNING, logger="audit_trail.visibility"):
        visibility = resolve(ctx("guest"))

    assert same(
        visibility,
        Visibility(
            object_types=set(), types={"Invoice": TypeRule(hidden_fields={"iban"})}
        ),
    )
    assert "no visibility for actor type 'guest'" in caplog.text


def test_a_given_default_is_narrowed_by_model_rules_too() -> None:
    base = invoice_models({"guest": TypeRule(hidden_fields={"iban"})})
    resolve = by_actor_type({}, default=Visibility(), models=base)

    assert same(
        resolve(ctx("guest")),
        Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})}),
    )
    assert same(resolve(ctx("other")), Visibility())


def test_model_rules_use_the_models_object_type() -> None:
    base = invoice_models(
        {"user": TypeRule(hidden_fields={"iban"})}, object_type="billing.invoice"
    )
    resolve = by_actor_type({"user": UNRESTRICTED}, models=base)

    assert same(
        resolve(ctx("user")),
        Visibility(types={"billing.invoice": TypeRule(hidden_fields={"iban"})}),
    )


def test_model_rules_apply_with_same_scope() -> None:
    base = invoice_models({"user": TypeRule(hidden_fields={"iban"})})
    resolve = by_actor_type({"user": UNRESTRICTED}, same_scope=True, models=base)

    assert same(
        resolve(AuditContext(actor_type="user", scope_id="t1")),
        Visibility(
            scope_ids={"t1"}, types={"Invoice": TypeRule(hidden_fields={"iban"})}
        ),
    )


def test_models_accepts_a_registry() -> None:
    base = invoice_models({"user": TypeRule(hidden_fields={"iban"})})
    resolve = by_actor_type({"user": UNRESTRICTED}, models=base.registry)

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})}),
    )


def test_models_must_be_a_registry_or_a_base() -> None:
    with pytest.raises(TypeError, match="expected a registry or a declarative base"):
        by_actor_type({}, models=object)


def test_without_models_model_rules_are_not_read() -> None:
    invoice_models({"user": TypeRule(hidden_fields={"iban"})})
    resolve = by_actor_type({"user": UNRESTRICTED})

    assert resolve(ctx("user")) is UNRESTRICTED


def test_a_collection_relationship_may_be_hidden() -> None:
    class Base(DeclarativeBase):
        pass

    class Customer(Base, Audited):
        __tablename__ = "customer"
        id: Mapped[int] = mapped_column(primary_key=True)
        invoices: Mapped[list[Invoice]] = relationship()

        __audit__ = AuditOptions(
            track_relationships={"invoices"},
            visibility={"user": TypeRule(hidden_fields={"invoices"})},
        )

    class Invoice(Base):
        __tablename__ = "invoice"
        id: Mapped[int] = mapped_column(primary_key=True)
        customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id"))

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Customer": TypeRule(hidden_fields={"invoices"})}),
    )


@pytest.mark.parametrize(
    ("field", "why"),
    [
        ("ibna", "is not an attribute of .*Invoice"),
        ("secret", r'is excluded from the audit on .*Invoice \(info=\{"audit"'),
        ("customer", "is a scalar relationship of .*Invoice"),
        ("doubled", "is not an audited column or collection relationship"),
    ],
)
def test_an_unknown_field_in_a_model_rule_raises(field: str, why: str) -> None:
    base = invoice_models({Role.SUPPORT: TypeRule(hidden_fields={field})})

    resolve = by_actor_type({"support": UNRESTRICTED}, models=base)

    with pytest.raises(
        ValueError,
        match=rf"Invoice\.__audit__\.visibility\['support'\] "
        rf"hides '{field}', which {why}",
    ):
        resolve(ctx("support"))
    # It fails every read until it is fixed, not only the first one.
    with pytest.raises(ValueError, match="hides"):
        resolve(ctx("user"))


def test_an_unknown_field_in_a_mapping_rule_for_a_model_raises() -> None:
    base = invoice_models({})
    resolve = by_actor_type(
        {Role.USER: Visibility(types={"Invoice": TypeRule(hidden_fields={"ibna"})})},
        models=base,
    )

    with pytest.raises(
        ValueError,
        match=(
            r"by_actor_type: mapping\['user'\]\.types\['Invoice'\] hides 'ibna', "
            "which is not an attribute of .*Invoice"
        ),
    ):
        resolve(ctx("user"))


def test_an_unknown_field_in_the_default_for_a_model_raises() -> None:
    base = invoice_models({})

    resolve = by_actor_type(
        {},
        default=Visibility(types={"Invoice": TypeRule(hidden_fields={"ibna"})}),
        models=base,
    )

    with pytest.raises(ValueError, match=r"by_actor_type: default\.types\['Invoice'\]"):
        resolve(ctx("user"))


def test_mapping_rules_for_other_types_are_not_checked() -> None:
    base = invoice_models({})
    rule = TypeRule(hidden_fields={"anything"})

    resolve = by_actor_type(
        {"user": Visibility(types={"report.exported": rule})}, models=base
    )

    assert same(resolve(ctx("user")), Visibility(types={"report.exported": rule}))


def test_mapping_rules_are_not_checked_without_models() -> None:
    rule = TypeRule(hidden_fields={"ibna"})
    resolve = by_actor_type({"user": Visibility(types={"Invoice": rule})})

    assert same(resolve(ctx("user")), Visibility(types={"Invoice": rule}))


def single_table_models() -> type[DeclarativeBase]:
    class Base(DeclarativeBase):
        pass

    class Employee(Base, Audited):
        __tablename__ = "employee"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        salary: Mapped[int]
        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "e"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"salary"})}
        )

    class Manager(Employee):
        # Inherits `Employee.__audit__`: same rules, own object type.
        bonus: Mapped[int | None]
        __mapper_args__ = {"polymorphic_identity": "m"}  # noqa: RUF012

    class Director(Employee):
        budget: Mapped[int | None]
        __mapper_args__ = {"polymorphic_identity": "d"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"salary", "budget"})}
        )

    # The registry refers to its classes weakly; keep them alive.
    Base.models = (Employee, Manager, Director)
    return Base


def test_inherited_single_table_models_use_their_own_object_type() -> None:
    # Held until the resolver has read the models: the resolver keeps only
    # the registry, which refers to its classes weakly.
    base = single_table_models()
    resolve = by_actor_type({"user": UNRESTRICTED}, models=base)

    assert same(
        resolve(ctx("user")),
        Visibility(
            types={
                "Director": TypeRule(hidden_fields={"salary", "budget"}),
                "Employee": TypeRule(hidden_fields={"salary"}),
                "Manager": TypeRule(hidden_fields={"salary"}),
            }
        ),
    )


def test_a_subclass_field_is_unknown_on_the_base_model() -> None:
    base = single_table_models()
    resolve = by_actor_type(
        {"user": Visibility(types={"Employee": TypeRule(hidden_fields={"bonus"})})},
        models=base,
    )

    with pytest.raises(
        ValueError,
        match=r"mapping\['user'\]\.types\['Employee'\] hides 'bonus', which is not "
        "an attribute of .*Employee",
    ):
        resolve(ctx("user"))


def test_inherited_joined_models_use_their_own_object_type() -> None:
    class Base(DeclarativeBase):
        pass

    class Account(Base, Audited):
        __tablename__ = "account"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        email: Mapped[str]
        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "a"}  # noqa: RUF012

    class Company(Account):
        __tablename__ = "company"
        id: Mapped[int] = mapped_column(ForeignKey("account.id"), primary_key=True)
        tax_id: Mapped[str]
        __mapper_args__ = {"polymorphic_identity": "c"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"email", "tax_id"})}
        )

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Company": TypeRule(hidden_fields={"email", "tax_id"})}),
    )


def test_models_sharing_an_object_type_combine_their_rules() -> None:
    class Base(DeclarativeBase):
        pass

    class Person(Base, Audited):
        __tablename__ = "person"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        phone: Mapped[str]
        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "p"}  # noqa: RUF012

        __audit__ = AuditOptions(
            object_type="Person",
            visibility={"user": TypeRule(hidden_fields={"phone"})},
        )

    class Patient(Person):
        diagnosis: Mapped[str | None]
        __mapper_args__ = {"polymorphic_identity": "x"}  # noqa: RUF012

        __audit__ = AuditOptions(
            object_type="Person",
            visibility={"user": TypeRule(hidden_fields={"diagnosis"})},
        )

    resolve = by_actor_type(
        {"user": Visibility(types={"Person": TypeRule(hidden_fields={"diagnosis"})})},
        models=Base,
    )

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Person": TypeRule(hidden_fields={"phone", "diagnosis"})}),
    )


def test_models_that_are_not_audited_are_ignored() -> None:
    reg = registry()

    @reg.mapped
    class Plain:
        __tablename__ = "plain"
        id: Mapped[int] = mapped_column(primary_key=True)

        __audit__ = AuditOptions(visibility={"user": TypeRule(hidden_fields={"x"})})

    resolve = by_actor_type({"user": UNRESTRICTED}, models=reg)

    assert resolve(ctx("user")) is UNRESTRICTED


def test_visibility_for_shows_the_model_rules() -> None:
    base = invoice_models({"user": TypeRule(hidden_fields={"iban"})})
    audit = AuditTrail(
        create_engine("postgresql+psycopg://localhost/unused"),
        events=[],
        visibility=by_actor_type({"user": UNRESTRICTED}, models=base),
    )

    assert (
        repr(audit.visibility_for(ctx("user")))
        == "Visibility(types={'Invoice': TypeRule(hidden_fields={'iban'})})"
    )


def test_a_subclass_with_its_own_audit_options_keeps_the_base_rules() -> None:
    class Base(DeclarativeBase):
        pass

    class Employee(Base, Audited):
        __tablename__ = "employee"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        salary: Mapped[int]
        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "e"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"salary"})}
        )

    class Contractor(Employee):
        # Sets only a label: the base's rules still apply.
        __mapper_args__ = {"polymorphic_identity": "c"}  # noqa: RUF012

        __audit__ = AuditOptions(label=lambda obj: "contractor")

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    assert same(
        resolve(ctx("user")),
        Visibility(
            types={
                "Contractor": TypeRule(hidden_fields={"salary"}),
                "Employee": TypeRule(hidden_fields={"salary"}),
            }
        ),
    )


def test_inherited_rules_are_narrowed_with_the_subclass_rules() -> None:
    class Base(DeclarativeBase):
        pass

    class Account(Base, Audited):
        __tablename__ = "account"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        email: Mapped[str]
        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "a"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={
                "user": TypeRule(
                    verbs={"entity.created", "entity.updated"},
                    hidden_fields={"email"},
                )
            }
        )

    class Company(Account):
        __mapper_args__ = {"polymorphic_identity": "c"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(verbs={"entity.created", "entity.deleted"})}
        )

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    assert same(
        Visibility(types={"Company": resolve(ctx("user")).types["Company"]}),
        Visibility(
            types={
                "Company": TypeRule(verbs={"entity.created"}, hidden_fields={"email"})
            }
        ),
    )


def test_a_rule_on_an_unmapped_base_class_applies_to_its_models() -> None:
    class Base(DeclarativeBase):
        pass

    class Billing(Audited):
        __audit__ = AuditOptions(visibility={"user": TypeRule(hidden_fields={"iban"})})

    class Invoice(Billing, Base):
        __tablename__ = "invoice"
        id: Mapped[int] = mapped_column(primary_key=True)
        iban: Mapped[str]

        __audit__ = AuditOptions(object_type="invoice")

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    assert same(
        resolve(ctx("user")),
        Visibility(types={"invoice": TypeRule(hidden_fields={"iban"})}),
    )


def test_models_mapped_after_the_resolver_is_built_are_read() -> None:
    class Base(DeclarativeBase):
        pass

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    class Invoice(Base, Audited):
        __tablename__ = "invoice"
        id: Mapped[int] = mapped_column(primary_key=True)
        iban: Mapped[str]

        __audit__ = AuditOptions(visibility={"user": TypeRule(hidden_fields={"iban"})})

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})}),
    )

    class Customer(Base, Audited):
        # Mapped after the first read: read on the next one.
        __tablename__ = "customer"
        id: Mapped[int] = mapped_column(primary_key=True)
        phone: Mapped[str]

        __audit__ = AuditOptions(visibility={"user": TypeRule(hidden_fields={"phone"})})

    assert same(
        resolve(ctx("user")),
        Visibility(
            types={
                "Customer": TypeRule(hidden_fields={"phone"}),
                "Invoice": TypeRule(hidden_fields={"iban"}),
            }
        ),
    )


def test_models_are_read_once_and_not_again_without_new_mappers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = invoice_models({"user": TypeRule(hidden_fields={"iban"})})
    reads = 0
    original = visibility_module._model_rules
    barrier = threading.Barrier(8)

    def counting(*args: Any) -> Any:
        nonlocal reads
        reads += 1
        time.sleep(0.05)  # let the other threads reach the lock
        return original(*args)

    monkeypatch.setattr(visibility_module, "_model_rules", counting)
    resolve = by_actor_type({"user": UNRESTRICTED}, models=base)
    assert reads == 0  # not read when built

    def first_read() -> Visibility:
        barrier.wait()
        return resolve(ctx("user"))

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: first_read(), range(8)))
    resolve(ctx("user"))

    assert reads == 1
    expected = Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})})
    assert all(same(result, expected) for result in results)


def test_models_accepts_several_registries() -> None:
    billing = invoice_models({"user": TypeRule(hidden_fields={"iban"})})
    hr = single_table_models()
    resolve = by_actor_type(
        {"user": UNRESTRICTED}, models=[billing, hr.registry, billing]
    )

    assert same(
        resolve(ctx("user")),
        Visibility(
            types={
                "Director": TypeRule(hidden_fields={"salary", "budget"}),
                "Employee": TypeRule(hidden_fields={"salary"}),
                "Invoice": TypeRule(hidden_fields={"iban"}),
                "Manager": TypeRule(hidden_fields={"salary"}),
            }
        ),
    )


def test_models_must_hold_registries_or_bases() -> None:
    base = invoice_models({})

    with pytest.raises(TypeError, match="expected a registry or a declarative base"):
        by_actor_type({}, models=[base, "Base"])  # type: ignore[list-item]


def test_an_untracked_collection_relationship_is_refused() -> None:
    class Base(DeclarativeBase):
        pass

    class Customer(Base, Audited):
        __tablename__ = "customer"
        id: Mapped[int] = mapped_column(primary_key=True)
        invoices: Mapped[list[Invoice]] = relationship()

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"invoices"})},
        )

    class Invoice(Base):
        __tablename__ = "invoice"
        id: Mapped[int] = mapped_column(primary_key=True)
        customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id"))

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    with pytest.raises(
        ValueError,
        match=r"Customer\.__audit__\.visibility\['user'\] hides 'invoices', which is "
        r"a collection relationship of .*Customer that is not tracked",
    ):
        resolve(ctx("user"))


def test_a_collection_tracked_by_a_base_class_may_be_hidden() -> None:
    class Base(DeclarativeBase):
        pass

    class Customer(Base, Audited):
        __tablename__ = "customer"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        invoices: Mapped[list[Invoice]] = relationship()
        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "c"}  # noqa: RUF012

        __audit__ = AuditOptions(track_relationships={"invoices"})

    class Company(Customer):
        __mapper_args__ = {"polymorphic_identity": "co"}  # noqa: RUF012

        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"invoices"})},
        )

    class Invoice(Base):
        __tablename__ = "invoice"
        id: Mapped[int] = mapped_column(primary_key=True)
        customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id"))

    resolve = by_actor_type({"user": UNRESTRICTED}, models=Base)

    assert same(
        resolve(ctx("user")),
        Visibility(types={"Company": TypeRule(hidden_fields={"invoices"})}),
    )
