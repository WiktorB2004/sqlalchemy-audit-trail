"""The retention map: ``KEEP``, ``None`` and conflicts, without a database."""

from __future__ import annotations

import pickle
from collections import ChainMap
from collections.abc import Mapping
from datetime import timedelta
from enum import IntEnum
from typing import TypeVar

import pytest

from audit_trail.integrity._verify_db import verify_options
from audit_trail.maintenance import KEEP, _retention_limits

DAY = timedelta(days=1)
S = TypeVar("S", bound=int)


def limits_of(
    retention: Mapping[S, timedelta | None],
    transaction_retention: timedelta | None = None,
) -> dict[int, timedelta | None]:
    """The retention part of the result."""
    return _retention_limits(retention, transaction_retention)[0]


class Sev(IntEnum):
    INFO = 10
    NOTICE = 20
    CRITICAL = 40


Retention = dict[Sev, timedelta | None]


def test_keep_reads_as_keep_forever() -> None:
    limits = limits_of({Sev.INFO: DAY, Sev.NOTICE: None, Sev.CRITICAL: KEEP})
    assert limits == {10: DAY, 20: None, 40: None}
    assert all(type(key) is int for key in limits)


def test_keep_severities_come_back_with_the_limits() -> None:
    overrides: Retention = {Sev.CRITICAL: None, Sev.INFO: DAY}
    policy: Retention = {Sev.CRITICAL: KEEP, Sev.NOTICE: KEEP}
    limits, keep = _retention_limits(ChainMap(overrides, policy))
    assert limits == {10: DAY, 20: None, 40: None}
    assert keep == {20, 40}
    assert _retention_limits({Sev.INFO: DAY, Sev.NOTICE: None}) == (
        {10: DAY, 20: None},
        frozenset(),
    )


def test_none_is_unchanged() -> None:
    assert limits_of({Sev.NOTICE: None}) == {20: None}
    assert limits_of({}) == {}


def test_keep_is_a_timedelta_known_by_its_type() -> None:
    # A map annotated with timedelta values takes it as it is.
    retention: Retention = {Sev.CRITICAL: KEEP}
    assert repr(KEEP) == str(KEEP) == "KEEP"
    assert isinstance(KEEP, timedelta)
    # timedelta.max itself is a finite retention, not KEEP.
    assert limits_of({Sev.CRITICAL: timedelta.max}) == {40: timedelta.max}
    assert limits_of(retention) == {40: None}
    # A copy is still KEEP.
    copy = pickle.loads(pickle.dumps(KEEP))
    assert limits_of({Sev.CRITICAL: copy}) == {40: None}


def test_a_finite_retention_in_another_layer_is_refused() -> None:
    policy: Retention = {Sev.CRITICAL: KEEP}
    overrides: Retention = {Sev.INFO: DAY, Sev.CRITICAL: 30 * DAY}
    with pytest.raises(ValueError, match="severity 40 is KEEP") as raised:
        limits_of(ChainMap(overrides, policy))
    assert "30 days" in str(raised.value)
    # Whichever layer comes first.
    with pytest.raises(ValueError, match="severity 40 is KEEP"):
        limits_of(ChainMap(policy, overrides))


def test_layers_match_by_value_not_by_key_type() -> None:
    by_int: dict[int, timedelta | None] = {40: DAY}
    by_enum: dict[int, timedelta | None] = {Sev.CRITICAL: KEEP}
    with pytest.raises(ValueError, match="severity 40 is KEEP"):
        limits_of(ChainMap(by_int, by_enum))


def test_nested_layers_are_read() -> None:
    policy: Retention = {Sev.CRITICAL: KEEP}
    overrides: Retention = {Sev.CRITICAL: DAY}
    with pytest.raises(ValueError, match="severity 40"):
        limits_of(ChainMap(overrides, ChainMap(policy)))


def test_keep_in_any_layer_wins_over_none() -> None:
    overrides: Retention = {Sev.CRITICAL: None, Sev.INFO: DAY}
    policy: Retention = {Sev.CRITICAL: KEEP}
    assert limits_of(ChainMap(overrides, policy)) == {10: DAY, 40: None}


def test_chain_map_without_keep_layers_as_usual() -> None:
    overrides: Retention = {Sev.INFO: DAY}
    defaults: Retention = {Sev.INFO: 30 * DAY, Sev.NOTICE: None}
    assert limits_of(ChainMap(overrides, defaults)) == {10: DAY, 20: None}


def test_an_unknown_value_is_refused() -> None:
    with pytest.raises(TypeError, match="severity 10"):
        limits_of({Sev.INFO: "KEEP"})  # type: ignore[dict-item]


def test_transaction_retention_cannot_be_keep() -> None:
    with pytest.raises(ValueError, match="transaction_retention cannot be KEEP"):
        limits_of({Sev.INFO: DAY}, KEEP)


def test_verify_reads_keep_as_keep_forever() -> None:
    options = verify_options({20: KEEP, 10: DAY}, None, None, 100)
    assert options.streams == {
        "activity.20": None,
        "activity.10": DAY,
        "transaction": DAY,
    }
    overrides: dict[int, timedelta | None] = {20: DAY}
    policy: dict[int, timedelta | None] = {20: KEEP}
    with pytest.raises(ValueError, match="severity 20 is KEEP"):
        verify_options(ChainMap(overrides, policy), None, None, 100)
    with pytest.raises(ValueError, match="transaction_retention"):
        verify_options({20: DAY}, KEEP, None, 100)
