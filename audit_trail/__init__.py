"""Audit trail for SQLAlchemy on PostgreSQL.

The names below load on first use, so that ``python -m
audit_trail.integrity`` (the offline bundle verifier) runs without
SQLAlchemy installed.
"""

from __future__ import annotations

import importlib
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from audit_trail.checks import ModelIssue, check_models
    from audit_trail.config import AuditOptions, AuditTrail, Target
    from audit_trail.context import Actor, AuditContext
    from audit_trail.diff import MASKED, AuditOptionError, FieldPolicyError
    from audit_trail.events import AuditEvent, Severity, event
    from audit_trail.integrity import Integrity
    from audit_trail.listener import AsyncLoadError
    from audit_trail.mixin import Audited
    from audit_trail.privacy import ScrubNotAllowedError, ScrubResult
    from audit_trail.query import (
        ALL_HISTORY,
        AccessCount,
        ActivityData,
        ActivityDetail,
        AllHistory,
        Cursor,
        FieldChange,
        FieldLabels,
        Group,
        LabelResolver,
        Operation,
        OperationCursor,
        OperationPage,
        Page,
        RelationshipLabels,
        TransactionHeader,
    )
    from audit_trail.serialization import Pseudonymized
    from audit_trail.visibility import (
        UNRESTRICTED,
        TypeRule,
        Visibility,
        VisibilityResolver,
        by_actor_type,
    )
    from audit_trail.writer import AuditWriteError

try:
    __version__ = version("sqlalchemy-audit-trail")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0"

_LAZY = {
    "ALL_HISTORY": "query",
    "MASKED": "diff",
    "AccessCount": "query",
    "ActivityData": "query",
    "ActivityDetail": "query",
    "Actor": "context",
    "AllHistory": "query",
    "AsyncLoadError": "listener",
    "AuditContext": "context",
    "AuditEvent": "events",
    "AuditOptionError": "diff",
    "AuditOptions": "config",
    "AuditTrail": "config",
    "AuditWriteError": "writer",
    "Audited": "mixin",
    "Cursor": "query",
    "FieldChange": "query",
    "FieldLabels": "query",
    "FieldPolicyError": "diff",
    "Group": "query",
    "Integrity": "integrity",
    "LabelResolver": "query",
    "ModelIssue": "checks",
    "Operation": "query",
    "OperationCursor": "query",
    "OperationPage": "query",
    "Page": "query",
    "Pseudonymized": "serialization",
    "RelationshipLabels": "query",
    "ScrubNotAllowedError": "privacy",
    "ScrubResult": "privacy",
    "Severity": "events",
    "Target": "config",
    "TransactionHeader": "query",
    "TypeRule": "visibility",
    "UNRESTRICTED": "visibility",
    "Visibility": "visibility",
    "VisibilityResolver": "visibility",
    "by_actor_type": "visibility",
    "check_models": "checks",
    "event": "events",
}


def __getattr__(name: str) -> Any:
    module = _LAZY.get(name)
    if module is None:
        # A submodule, such as ``audit_trail.migrations``, as before.
        try:
            return importlib.import_module(f"{__name__}.{name}")
        except ModuleNotFoundError as exc:
            if exc.name != f"{__name__}.{name}":
                raise
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(f"{__name__}.{module}"), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_LAZY})


__all__ = [
    "ALL_HISTORY",
    "MASKED",
    "UNRESTRICTED",
    "AccessCount",
    "ActivityData",
    "ActivityDetail",
    "Actor",
    "AllHistory",
    "AsyncLoadError",
    "AuditContext",
    "AuditEvent",
    "AuditOptionError",
    "AuditOptions",
    "AuditTrail",
    "AuditWriteError",
    "Audited",
    "Cursor",
    "FieldChange",
    "FieldLabels",
    "FieldPolicyError",
    "Group",
    "Integrity",
    "LabelResolver",
    "ModelIssue",
    "Operation",
    "OperationCursor",
    "OperationPage",
    "Page",
    "Pseudonymized",
    "RelationshipLabels",
    "ScrubNotAllowedError",
    "ScrubResult",
    "Severity",
    "Target",
    "TransactionHeader",
    "TypeRule",
    "Visibility",
    "VisibilityResolver",
    "__version__",
    "by_actor_type",
    "check_models",
    "event",
]
