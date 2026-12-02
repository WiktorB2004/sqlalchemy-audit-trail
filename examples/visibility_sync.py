"""Visibility outside FastAPI: write and read as a user with a sync ``Session``.

Run against an empty PostgreSQL database::

    DATABASE_URL=postgresql+psycopg://user:password@localhost/app \
        python examples/visibility_sync.py
"""

from __future__ import annotations

import os
from enum import StrEnum
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from audit_trail import (
    UNRESTRICTED,
    AuditContext,
    Audited,
    AuditOptions,
    AuditTrail,
    TypeRule,
    Visibility,
    by_actor_type,
)
from audit_trail.diff import object_id_for
from audit_trail.migrations import create_audit_tables

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql+psycopg://postgres:postgres@localhost:5432/app"
)


# --8<-- [start:setup]
class Role(StrEnum):
    DOCTOR = "doctor"
    RECEPTIONIST = "receptionist"
    AUDITOR = "auditor"


class Base(DeclarativeBase):
    pass


class Patient(Base, Audited):
    __tablename__ = "patient"

    id: Mapped[int] = mapped_column(primary_key=True)
    clinic_id: Mapped[str]
    name: Mapped[str]
    diagnosis: Mapped[str | None]

    __audit__ = AuditOptions(
        # Entries are filed under the patient's clinic, whoever writes them.
        scope=lambda patient: patient.clinic_id,
        visibility={Role.RECEPTIONIST: TypeRule(hidden_fields={"diagnosis"})},
    )


visibility = by_actor_type(
    {
        Role.DOCTOR: Visibility(),
        Role.RECEPTIONIST: Visibility(),
        Role.AUDITOR: UNRESTRICTED,
    },
    same_scope=True,
    unscoped={Role.AUDITOR},
    models=Base,
)

engine = create_engine(DATABASE_URL)
audit = AuditTrail(engine, events=[], visibility=visibility)  # no domain events
SessionLocal = sessionmaker(engine, expire_on_commit=False)
audit.install(SessionLocal)


def create_tables() -> None:
    # In an application, this belongs in a migration (see the partitions guide).
    with engine.begin() as connection:
        Base.metadata.create_all(connection)
        create_audit_tables(connection, audit.tables, audit.severities)
    # Monthly partitions: run this on a schedule too, not only at start-up.
    audit.maintenance.ensure_partitions()


# --8<-- [end:setup]

# --8<-- [start:users]
# Your users, as the context each one writes and reads with.
DOCTOR = AuditContext(actor_type=Role.DOCTOR, actor_id="1", scope_id="north")
RECEPTIONIST = AuditContext(
    actor_type=Role.RECEPTIONIST, actor_id="2", scope_id="north"
)
AUDITOR = AuditContext(actor_type=Role.AUDITOR, actor_id="3", scope_id="hq")
# --8<-- [end:users]


# --8<-- [start:write]
def admit(name: str, diagnosis: str) -> int:
    with audit.context(DOCTOR), SessionLocal() as session:
        patient = Patient(clinic_id="north", name=name, diagnosis=diagnosis)
        session.add(patient)
        session.commit()
        return patient.id


def correct_diagnosis(patient_id: int, diagnosis: str) -> None:
    # The auditor's scope is "hq", but the entry goes to "north": the model's
    # `scope` wins over the writer's context.
    with audit.context(AUDITOR), SessionLocal() as session:
        patient = session.get(Patient, patient_id)
        assert patient is not None
        patient.diagnosis = diagnosis
        session.commit()


# --8<-- [end:write]


# --8<-- [start:read]
def history(user: AuditContext, patient_id: int) -> list[dict[str, Any]]:
    with audit.context(user), SessionLocal() as session:
        page = audit.query.object_history(
            session, "Patient", object_id_for(Patient, patient_id)
        )
        return [
            activity["data"]["changes"]
            for group in page.groups
            for activity in group.activities
        ]


# --8<-- [end:read]


def main() -> None:
    create_tables()
    patient_id = admit("Anna", "flu")
    correct_diagnosis(patient_id, "pneumonia")
    for name, user in (("doctor", DOCTOR), ("receptionist", RECEPTIONIST)):
        print(name, history(user, patient_id))


if __name__ == "__main__":
    main()
