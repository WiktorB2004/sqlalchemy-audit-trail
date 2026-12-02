"""Model rules (``AuditOptions(visibility=...)``) on entries the listener wrote."""

from __future__ import annotations

from typing import Any

from sqlalchemy import Engine, ForeignKey, MetaData
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from audit_trail import Audited, AuditOptions, TypeRule
from audit_trail.context import context
from audit_trail.diff import MASKED
from audit_trail.visibility import UNRESTRICTED, Visibility, by_actor_type
from tests.db.listener_support import make_env


def test_model_rules_mask_the_entries_of_each_model(
    engine: Engine, schema: str
) -> None:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Employee(Base, Audited):
        __tablename__ = "employee"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str] = mapped_column(default="employee")
        name: Mapped[str] = mapped_column(default="")
        salary: Mapped[int] = mapped_column(default=0)

        __mapper_args__ = {  # noqa: RUF012
            "polymorphic_on": "kind",
            "polymorphic_identity": "employee",
        }
        __audit__ = AuditOptions(
            visibility={"user": TypeRule(hidden_fields={"salary"})}
        )

    class Manager(Employee):
        # Single-table subclass: inherits the rules, written as "Manager".
        __mapper_args__ = {"polymorphic_identity": "manager"}  # noqa: RUF012

    class Contractor(Employee):
        # Joined subclass with rules of its own, added to the inherited ones.
        __tablename__ = "contractor"
        id: Mapped[int] = mapped_column(ForeignKey("employee.id"), primary_key=True)
        rate: Mapped[int] = mapped_column(default=0)

        __mapper_args__ = {"polymorphic_identity": "contractor"}  # noqa: RUF012
        __audit__ = AuditOptions(visibility={"user": TypeRule(hidden_fields={"rate"})})

    Base.metadata.create_all(engine)
    env = make_env(
        engine,
        schema,
        visibility=by_actor_type(
            {"user": Visibility(), "admin": UNRESTRICTED}, models=Base
        ),
    )
    with env.factory() as session:
        session.add_all(
            [
                Employee(id=1, name="Ann", salary=10),
                Manager(id=2, name="Bob", salary=20),
                Contractor(id=3, name="Cy", salary=30, rate=5),
            ]
        )
        session.commit()

    def changes(actor_type: str) -> dict[str | None, dict[str, Any]]:
        with context(actor_type=actor_type), Session(engine) as session:
            page = env.trail.query.list_groups(session)
        return {
            activity["object_type"]: activity["data"]["changes"]
            for group in page.groups
            for activity in group.activities
        }

    user, admin = changes("user"), changes("admin")

    assert user["Employee"]["salary"] == [None, MASKED]
    assert user["Manager"]["salary"] == [None, MASKED]
    assert user["Manager"]["name"] == [None, "Bob"]
    # Contractor has its own __audit__: its rate is hidden, and so is the
    # salary hidden by Employee's rules, which it inherits.
    assert user["Contractor"]["rate"] == [None, MASKED]
    assert user["Contractor"]["salary"] == [None, MASKED]
    assert user["Contractor"]["name"] == [None, "Cy"]
    assert admin["Employee"]["salary"] == [None, 10]
    assert admin["Contractor"]["rate"] == [None, 5]
