"""Key history, the report's head, runs after an earlier report, and recorded
checkpoints, in the verifier core."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from audit_trail.integrity._block import checkpoint_body
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._ed25519 import Ed25519Verifier
from audit_trail.integrity._history import KeyHistory, KeyProblem, KeyWindow
from audit_trail.integrity._verify import (
    Anchor,
    FailureKind,
    NoteKind,
    Partition,
    Status,
    VerificationReport,
    Verifier,
)
from tests.unit.test_integrity_anchoring import (
    BOTH,
    NEW,
    OLD,
    declare_fork,
    sign,
    take_checkpoint,
)
from tests.unit.test_integrity_verify import (
    ACT_PART,
    CHAIN,
    TX_PART,
    Chain,
    Sealed,
    activity_row,
    check,
    failures,
    transaction_row,
)


@pytest.fixture
def sealed() -> Sealed:
    transactions = [transaction_row(1, 200)]
    activities = [activity_row(1, 200), activity_row(2, 200)]
    chain = Chain()
    chain.seal(300, transactions, activities)
    return chain, transactions, activities


# -- the window --------------------------------------------------------------------


def test_a_window_is_half_open() -> None:
    window = KeyWindow(valid_from=3, retired_at=10)
    assert [window.problem(seq) for seq in (2, 3, 9, 10)] == [
        KeyProblem.NOT_VALID,
        None,
        None,
        KeyProblem.NOT_VALID,
    ]


def test_compromise_wins_over_retirement() -> None:
    window = KeyWindow(retired_at=10, compromised_from=5)
    assert window.problem(4) is None
    assert window.problem(5) is KeyProblem.COMPROMISED
    assert window.problem(12) is KeyProblem.COMPROMISED


@pytest.mark.parametrize(
    "fields",
    [
        {"valid_from": 0},
        {"valid_from": True},
        {"retired_at": 0},
        {"compromised_from": "5"},
        {"valid_from": 5, "retired_at": 4},
    ],
)
def test_an_invalid_window_is_refused(fields: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"seq|below"):
        KeyWindow(**fields)


def test_a_history_needs_windows() -> None:
    with pytest.raises(ValueError, match="KeyWindow"):
        KeyHistory({OLD.key_id: (1, None, None)})  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="non-empty"):
        KeyHistory({"": KeyWindow()})


def test_a_key_without_a_window_is_not_valid() -> None:
    history = KeyHistory({OLD.key_id: KeyWindow()})
    assert history.check(OLD.key_id, 7) is None
    found = history.check(NEW.key_id, 7)
    assert found is not None
    assert found[0] is KeyProblem.NOT_VALID
    assert "no window" in found[1]
    assert history == KeyHistory(history.windows)


# -- block signatures -----------------------------------------------------------


def rotated(sealed: Sealed) -> tuple[Chain, list[dict[str, Any]], list[Any]]:
    """Blocks 1-2 signed by OLD, then block 3 signed by NEW."""
    chain, transactions, activities = sealed
    more = [transaction_row(2, 350)]
    chain.seal(400, more)
    sign(chain, OLD, 1, 2)
    sign(chain, NEW, 3)
    return chain, transactions + more, activities


def test_signatures_inside_their_windows_verify(sealed: Sealed) -> None:
    chain, rows, activities = rotated(sealed)
    history = KeyHistory(
        {OLD.key_id: KeyWindow(1, retired_at=3), NEW.key_id: KeyWindow(3)}
    )
    report = check(chain, rows, activities, signatures=BOTH, key_history=history)
    assert report.status is Status.VALID


def test_a_retired_key_signing_later_is_a_finding(sealed: Sealed) -> None:
    chain, rows, activities = rotated(sealed)
    sign(chain, OLD, 3)
    history = KeyHistory(
        {OLD.key_id: KeyWindow(1, retired_at=3), NEW.key_id: KeyWindow(3)}
    )
    assert check(chain, rows, activities, signatures=BOTH).status is Status.VALID
    report = check(chain, rows, activities, signatures=BOTH, key_history=history)
    assert failures(report) == {FailureKind.KEY_NOT_VALID}
    assert [f.seq for f in report.failures] == [3]


def test_a_compromised_key_signing_later_is_a_finding(sealed: Sealed) -> None:
    chain, rows, activities = rotated(sealed)
    history = KeyHistory(
        {OLD.key_id: KeyWindow(), NEW.key_id: KeyWindow(compromised_from=3)}
    )
    report = check(chain, rows, activities, signatures=BOTH, key_history=history)
    assert failures(report) == {FailureKind.KEY_COMPROMISED}
    assert [f.seq for f in report.failures] == [3]
    assert "compromised from block 3" in report.failures[0].detail


def test_a_key_used_before_its_window_is_a_finding(sealed: Sealed) -> None:
    chain, rows, activities = rotated(sealed)
    history = KeyHistory({OLD.key_id: KeyWindow(2), NEW.key_id: KeyWindow(3)})
    report = check(chain, rows, activities, signatures=BOTH, key_history=history)
    assert failures(report) == {FailureKind.KEY_NOT_VALID}
    assert [f.seq for f in report.failures] == [1]


def test_a_signature_outside_its_window_counts_as_unsigned(sealed: Sealed) -> None:
    chain, _rows, _activities = rotated(sealed)
    history = KeyHistory({OLD.key_id: KeyWindow(), NEW.key_id: KeyWindow(4)})
    verifier = Verifier(chain.blocks, horizon=10_000, signatures=BOTH)
    assert verifier.signed == {1, 2, 3}
    windowed = Verifier(
        chain.blocks, horizon=10_000, signatures=BOTH, key_history=history
    )
    assert windowed.signed == {1, 2}


def test_key_history_needs_a_verifier() -> None:
    with pytest.raises(ValueError, match="signature verifier"):
        Verifier(Chain().blocks, horizon=1, key_history=KeyHistory({}))


# -- checkpoint signatures ------------------------------------------------------


def test_a_checkpoint_by_a_retired_key_is_a_finding(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    checkpoint = take_checkpoint(chain).signed([OLD])
    history = KeyHistory({OLD.key_id: KeyWindow(retired_at=3)})
    good = KeyHistory({OLD.key_id: KeyWindow(retired_at=4)})
    ok = check(
        chain,
        transactions,
        activities,
        signatures=BOTH,
        key_history=good,
        checkpoints=[checkpoint],
    )
    assert ok.anchor is Anchor.ANCHORED
    report = check(
        chain,
        transactions,
        activities,
        signatures=BOTH,
        key_history=history,
        checkpoints=[checkpoint],
    )
    assert failures(report) == {FailureKind.KEY_NOT_VALID}
    assert report.failures[0].seq == checkpoint.seq
    assert report.anchor is Anchor.UNANCHORED


def test_a_fork_signed_by_a_compromised_key_explains_nothing() -> None:
    chain = Chain()
    first = [transaction_row(1, 200)]
    chain.seal(300, first)
    good = take_checkpoint(chain)
    lost = dataclasses.replace(good, seq=good.seq + 2, block_hash=bytes(32))
    fork = declare_fork(chain, good, 380)
    sign(chain, OLD, fork)
    history = KeyHistory({OLD.key_id: KeyWindow(compromised_from=fork)})
    explained = check(chain, first, [], checkpoints=[lost], signatures=BOTH)
    assert explained.failures == []
    report = check(
        chain, first, [], checkpoints=[lost], signatures=BOTH, key_history=history
    )
    assert failures(report) == {FailureKind.KEY_COMPROMISED, FailureKind.TRUNCATED}


# -- the head ----------------------------------------------------------------------


def test_the_report_names_its_head_as_a_checkpoint(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    report = check(chain, transactions, activities)
    head = report.head
    assert head is not None
    assert (head.chain, head.seq, head.xid_to, head.incarnation) == (CHAIN, 2, 300, 1)
    assert head.block_hash == chain.blocks[-1].block_hash
    assert head.sealed_at == chain.blocks[-1].sealed_at
    assert head.signatures == ()
    # What an exported checkpoint of the same block would state.
    exported = take_checkpoint(chain)
    again = check(chain, transactions, activities).head
    assert again == exported


def test_the_head_after_a_fork_names_the_new_incarnation() -> None:
    chain = Chain()
    first = [transaction_row(1, 200)]
    chain.seal(300, first)
    good = take_checkpoint(chain)
    declare_fork(chain, good, 380)
    head = check(chain, first, []).head
    assert head is not None
    assert (head.seq, head.incarnation, head.xid_to) == (4, 2, 380)


# -- since ----------------------------------------------------------------------


def grown(sealed: Sealed) -> tuple[Chain, VerificationReport, list[Any], list[Any]]:
    """A clean report at seq 2, then two more rows sealed at seq 3."""
    chain, transactions, activities = sealed
    report = check(chain, transactions, activities)
    assert report.status is Status.VALID
    new_tx = [transaction_row(2, 350)]
    new_act = [activity_row(3, 350)]
    chain.seal(400, new_tx, new_act)
    return chain, report, transactions + new_tx, activities + new_act


def partial(
    chain: Chain,
    since: VerificationReport,
    transactions: list[dict[str, Any]],
    activities: list[dict[str, Any]],
    **options: Any,
) -> tuple[Verifier, VerificationReport]:
    """Verify after ``since``, giving only the rows ``rows_from`` asks for."""
    verifier = Verifier(chain.blocks, horizon=10_000, since=since.head, **options)
    wanted = verifier.rows_from
    low = 0 if wanted is None else wanted[0]
    verifier.check_partition(
        Partition("transaction", TX_PART), [r for r in transactions if r["xid"] >= low]
    )
    verifier.check_partition(
        Partition("activity", ACT_PART), [r for r in activities if r["xid"] >= low]
    )
    verifier.schema([])
    return verifier, verifier.report()


def test_a_run_after_a_report_checks_only_the_rows_after_it(sealed: Sealed) -> None:
    chain, earlier, transactions, activities = grown(sealed)
    verifier, report = partial(chain, earlier, transactions, activities)
    assert verifier.rows_from == (300, None)
    assert report.status is Status.VALID
    assert report.since == 2
    assert report.head is not None
    assert report.head.seq == 3
    # A full run reports no ``since``.
    assert check(chain, transactions, activities).since is None


def test_a_run_after_a_report_finds_a_tamper_after_its_head(sealed: Sealed) -> None:
    chain, earlier, transactions, activities = grown(sealed)
    transactions[-1]["actor_type"] = "forged"
    _, report = partial(chain, earlier, transactions, activities)
    assert failures(report) == {FailureKind.ROOT_MISMATCH}
    assert {f.seq for f in report.failures} == {3}


def test_a_run_after_a_report_leaves_earlier_rows_to_a_full_run(
    sealed: Sealed,
) -> None:
    chain, earlier, transactions, activities = grown(sealed)
    transactions[0]["actor_type"] = "forged"
    _, report = partial(chain, earlier, transactions, activities)
    assert report.status is Status.VALID
    assert failures(check(chain, transactions, activities)) == {
        FailureKind.ROOT_MISMATCH
    }


def test_a_rewritten_head_fails_the_run_after_it(sealed: Sealed) -> None:
    chain, earlier, transactions, activities = grown(sealed)
    assert earlier.head is not None
    moved = dataclasses.replace(
        earlier, head=dataclasses.replace(earlier.head, block_hash=bytes(32))
    )
    verifier, report = partial(chain, moved, transactions, activities)
    assert verifier.rows_from is None
    assert failures(report) == {FailureKind.CHAIN_MISMATCH}
    assert report.since is None


def test_a_chain_cut_below_the_head_is_truncated(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    chain.seal(400, [transaction_row(2, 350)])
    earlier = check(chain, [*transactions, transaction_row(2, 350)], activities)
    del chain.blocks[-1]
    chain.sealed_to = 300
    _, report = partial(chain, earlier, transactions, activities)
    assert failures(report) == {FailureKind.TRUNCATED}


def test_after_a_fork_the_run_is_a_full_one(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    earlier = check(chain, transactions, activities)
    good = take_checkpoint(chain)
    declare_fork(chain, good, 380)
    verifier, report = partial(chain, earlier, transactions, activities)
    assert verifier.rows_from is None
    assert report.since is None
    assert report.failures == []
    assert NoteKind.FORKED in report.kinds()


# -- recorded checkpoints -------------------------------------------------------


def record(chain: Chain, head: Checkpoint) -> int:
    note = head.signed([OLD]).to_note()
    return chain.add(
        "checkpoint", checkpoint_body(CHAIN, chain.next, chain.sealed_to, note=note)
    )


def test_a_recorded_checkpoint_verifies(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    head = check(chain, transactions, activities).head
    assert head is not None
    record(chain, head)
    assert check(chain, transactions, activities).status is Status.VALID


def test_a_recorded_checkpoint_naming_no_block_is_malformed(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    head = check(chain, transactions, activities).head
    assert head is not None
    record(chain, dataclasses.replace(head, block_hash=bytes(32)))
    report = check(chain, transactions, activities)
    assert failures(report) == {FailureKind.MALFORMED_BLOCK}


def test_a_fork_may_name_the_head_of_a_recorded_checkpoint(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    head = check(chain, transactions, activities).head
    assert head is not None
    record(chain, head)
    declare_fork(chain, head, 380)
    report = check(chain, transactions, activities)
    assert report.failures == []
    assert NoteKind.FORKED in report.kinds()


def test_a_fork_may_not_name_a_seal_block_nobody_recorded(sealed: Sealed) -> None:
    chain, transactions, activities = sealed
    head = check(chain, transactions, activities).head
    assert head is not None
    declare_fork(chain, head, 380)
    assert failures(check(chain, transactions, activities)) == {
        FailureKind.MALFORMED_BLOCK
    }


def test_a_history_does_not_touch_an_unsigned_chain(
    sealed: Sealed,
) -> None:
    chain, transactions, activities = sealed
    history = KeyHistory({})
    report = check(
        chain,
        transactions,
        activities,
        signatures=Ed25519Verifier([OLD.vkey]),
        key_history=history,
    )
    assert report.status is Status.VALID
