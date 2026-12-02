"""Visibility: what each user role of a FastAPI application may read.

Run against an empty PostgreSQL database::

    DATABASE_URL=postgresql+asyncpg://user:password@localhost/app \
        uvicorn examples.visibility_fastapi:app

then, for example::

    curl -X POST -H 'X-User: ada' -H 'Content-Type: application/json' \
        -d '{"number": "INV-1", "total": "120.00", "iban": "DE89370400440532013000"}' \
        localhost:8000/invoices
    curl -H 'X-User: carol' localhost:8000/invoices/1/history
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from audit_trail import (
    UNRESTRICTED,
    Actor,
    Audited,
    AuditOptions,
    AuditTrail,
    Group,
    TypeRule,
    Visibility,
    by_actor_type,
)
from audit_trail.diff import object_id_for
from audit_trail.integrations.fastapi import (
    AuditMiddleware,
    session_dependency,
    set_actor,
)
from audit_trail.migrations import create_audit_tables

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql+asyncpg://postgres:postgres@localhost:5432/app"
)


# --8<-- [start:roles]
class UserRole(StrEnum):
    ADMIN = "admin"
    MANAGER = "manager"
    SUPPORT = "support"
    CUSTOMER = "customer"


@dataclass
class User:
    id: int
    email: str
    role: UserRole
    tenant_id: str


# Stand-in for your user table.
USERS = {
    "ada": User(1, "ada@acme.test", UserRole.MANAGER, "acme"),
    "bob": User(2, "bob@acme.test", UserRole.SUPPORT, "acme"),
    "carol": User(3, "carol@acme.test", UserRole.CUSTOMER, "acme"),
    "dan": User(4, "dan@globex.test", UserRole.MANAGER, "globex"),
    "root": User(5, "root@example.test", UserRole.ADMIN, "example"),
}
# --8<-- [end:roles]


# --8<-- [start:models]
class Base(DeclarativeBase):
    pass


class Invoice(Base, Audited):
    __tablename__ = "invoice"

    id: Mapped[int] = mapped_column(primary_key=True)
    number: Mapped[str]
    total: Mapped[Decimal]
    status: Mapped[str] = mapped_column(default="draft")
    iban: Mapped[str | None]
    internal_note: Mapped[str | None]

    __audit__ = AuditOptions(
        label=lambda invoice: invoice.number,
        # Fields some roles may not see, read by by_actor_type(models=Base).
        visibility={
            UserRole.SUPPORT: TypeRule(hidden_fields={"iban"}),
            UserRole.CUSTOMER: TypeRule(hidden_fields={"iban", "internal_note"}),
        },
    )


# --8<-- [end:models]


class AppSession(Session):
    pass


# --8<-- [start:setup]
visibility = by_actor_type(
    {
        UserRole.ADMIN: UNRESTRICTED,
        UserRole.MANAGER: Visibility(),
        UserRole.SUPPORT: Visibility(
            hidden_header_fields={"remote_addr", "user_agent"},
        ),
        UserRole.CUSTOMER: Visibility(
            object_types={"Invoice"},
            exclude_verbs={"entity.deleted"},
            hidden_header_fields={
                "actor_id",
                "actor_label",
                "remote_addr",
                "user_agent",
            },
            mark_hidden=True,
        ),
    },
    same_scope=True,
    unscoped={UserRole.ADMIN},
    models=Base,
)

engine = create_async_engine(DATABASE_URL)
audit = AuditTrail(engine, events=[], visibility=visibility)  # no domain events
SessionLocal = async_sessionmaker(
    engine, sync_session_class=AppSession, expire_on_commit=False
)
audit.install(SessionLocal)
# --8<-- [end:setup]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Tables belong in migrations; partitions are also created on a schedule.
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        await connection.run_sync(create_audit_tables, audit.tables, audit.severities)
    await audit.maintenance.aensure_partitions()
    yield
    await audit.adispose()
    await engine.dispose()


# --8<-- [start:auth]
app = FastAPI(lifespan=lifespan)
app.add_middleware(AuditMiddleware)
get_session = session_dependency(SessionLocal)


def current_user(x_user: Annotated[str, Header()]) -> User:
    # Stand-in for real authentication.
    user = USERS.get(x_user)
    if user is None:
        raise HTTPException(status_code=401)
    set_actor(
        Actor(type=user.role, id=str(user.id), label=user.email),
        auth_method="header",
        scope_id=user.tenant_id,
    )
    return user


# --8<-- [end:auth]


class InvoiceIn(BaseModel):
    number: str
    total: Decimal
    iban: str | None = None


class InvoiceChange(BaseModel):
    status: str | None = None
    iban: str | None = None
    internal_note: str | None = None


@app.post("/invoices", status_code=201)
async def create_invoice(
    invoice_in: InvoiceIn,
    user: Annotated[User, Depends(current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, int]:
    invoice = Invoice(**invoice_in.model_dump())
    session.add(invoice)
    await session.commit()
    return {"id": invoice.id}


@app.patch("/invoices/{invoice_id}")
async def change_invoice(
    invoice_id: int,
    change: InvoiceChange,
    user: Annotated[User, Depends(current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, int]:
    invoice = await session.get(Invoice, invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404)
    for key, value in change.model_dump(exclude_unset=True).items():
        setattr(invoice, key, value)
    await session.commit()
    return {"id": invoice_id}


# --8<-- [start:reads]
def as_json(group: Group) -> dict[str, Any]:
    header = group.transaction
    return {
        "actor_id": header.actor_id,
        "actor_label": header.actor_label,
        "hidden": sorted(header.masked),
        "partial": group.partial,
        "entries": [
            {
                "verb": activity["verb"],
                "actor_id": activity["actor_id"],
                "changes": activity["data"].get("changes", {}),
            }
            for activity in group.activities
        ],
    }


@app.get("/invoices/{invoice_id}/history")
async def invoice_history(
    invoice_id: int,
    user: Annotated[User, Depends(current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> list[dict[str, Any]]:
    # No visibility argument: the default applies, resolved for this user.
    page = await audit.query.aobject_history(
        session, "Invoice", object_id_for(Invoice, invoice_id)
    )
    return [as_json(group) for group in page.groups]


@app.get("/activity")
async def activity(
    user: Annotated[User, Depends(current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    updates_only: bool = False,
) -> list[dict[str, Any]]:
    # A per-call visibility narrows the default: it can only hide more.
    narrower = Visibility(verbs={"entity.updated"}) if updates_only else None
    page = await audit.query.alist_groups(session, visibility=narrower)
    return [as_json(group) for group in page.groups]


# --8<-- [end:reads]
