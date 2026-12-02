"""Restore kits, and the proofs between the checkpoints of a ledger bundle,
without a database."""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import subprocess
import sys
import textwrap
import zipfile
from typing import Any

import pytest

from audit_trail.integrity import _merkle
from audit_trail.integrity._bundle_verify import BundleError
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.ledger import (
    ConsistencyProof,
    LedgerCheckpoint,
    LedgerJournal,
    RestoreKit,
    verify_bundle,
)
from audit_trail.ledger._kit import kit_of
from tests.unit.bundle_support import SEALER
from tests.unit.ledger_vectors import (
    CHAIN,
    DIRECTORY,
    ROOT,
    TRUSTED,
    Chain,
    base,
    bundle,
    entries_of,
    lines,
)


def erased_chain() -> Chain:
    """The vectors' chain with entry 2 erased, then three more notes."""
    built = base(erase=True)
    for n in range(4, 7):
        built.add("note.added", {"n": n})
    return built


def step(built: Chain, old: int, new: int, chain: str = CHAIN) -> ConsistencyProof:
    path = _merkle.consistency_proof(old, new, built.get)
    return ConsistencyProof(
        chain, old, new, built.root(old), built.root(new), tuple(path)
    )


def journal_of(built: Chain, size: int) -> LedgerJournal:
    from audit_trail.ledger._journal import journal_of as build

    return build(CHAIN, size, built.entries[:size])


@pytest.fixture
def built() -> Chain:
    return erased_chain()


@pytest.fixture
def kit(built: Chain) -> RestoreKit:
    checkpoint = built.checkpoint(9, journal=True)
    return RestoreKit(
        checkpoint, journal_of(built, 9), (step(built, 3, 6), step(built, 6, 9))
    )


def test_a_kit_reads_back_from_its_json(kit: RestoreKit) -> None:
    text = kit.to_json()
    value = json.loads(text)
    assert set(value) == {"checkpoint", "journal", "proof", "v"}
    assert value["v"] == 1
    assert value["checkpoint"] == kit.checkpoint.to_note()
    assert value["journal"] == json.loads(kit.journal.to_json())  # type: ignore[union-attr]
    assert [(s["old_size"], s["new_size"]) for s in value["proof"]] == [(3, 6), (6, 9)]
    assert RestoreKit.from_json(text) == kit
    # Any JSON of that shape reads, not only the canonical form.
    assert RestoreKit.from_json(json.dumps(value, indent=2)) == kit


def test_a_kit_without_journal_or_proof(built: Chain) -> None:
    checkpoint = built.checkpoint(9)
    kit = kit_of(checkpoint, None, None)
    assert (kit.journal, kit.proof) == (None, ())
    assert json.loads(kit.to_json())["journal"] is None
    assert RestoreKit.from_json(kit.to_json()) == kit
    assert kit_of(checkpoint, None, step(built, 4, 9)).proof == (step(built, 4, 9),)


def test_the_signatures_are_read_not_checked(kit: RestoreKit) -> None:
    read = RestoreKit.from_json(kit.to_json())
    assert read.checkpoint.signatures == kit.checkpoint.signatures
    assert read.checkpoint.verify(KeyVerifier([SEALER.vkey]))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda b, k: {"journal": None}, "must carry it"),
        (
            lambda b, k: {"checkpoint": b.checkpoint(9), "proof": ()},
            "commits to no journal",
        ),
        (
            lambda b, k: {"journal": journal_of(b, 8)},
            "at size 8",
        ),
        (
            lambda b, k: {
                "journal": LedgerJournal(CHAIN, 9, k.journal.erasures[:0]),
            },
            "not the one",
        ),
        (lambda b, k: {"proof": (step(b, 3, 6, "box-2"), k.proof[1])}, "of chain"),
        (lambda b, k: {"proof": (step(b, 3, 5), k.proof[1])}, "start where"),
        (lambda b, k: {"proof": (k.proof[0],)}, "ends at size 6"),
        (lambda b, k: {"proof": (step(b, 6, 9), step(b, 9, 9))}, "go up"),
        (
            lambda b, k: {
                "proof": (
                    dataclasses.replace(k.proof[0], path=(bytes(32),)),
                    k.proof[1],
                )
            },
            "does not hold",
        ),
        (
            lambda b, k: {"checkpoint": b.checkpoint(9, journal=True, root=bytes(32))},
            "not at the checkpoint",
        ),
        (lambda b, k: {"proof": ("a proof",)}, "ConsistencyProof"),
    ],
)
def test_parts_that_do_not_belong_together_are_refused(
    built: Chain, kit: RestoreKit, change: Any, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        dataclasses.replace(kit, **change(built, kit))


def _edited(kit: RestoreKit, change: Any) -> str:
    value = json.loads(kit.to_json())
    change(value)
    return json.dumps(value)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda v: v.update(extra=1), "unexpected fields"),
        (lambda v: v.update(v=2), "version"),
        (lambda v: v.update(checkpoint=None), "not a note"),
        (lambda v: v.update(checkpoint="not a note\n"), "MALFORMED|not a ledger"),
        (lambda v: v.update(journal={"chain": CHAIN}), "unexpected fields"),
        (lambda v: v.update(proof={}), "not a list"),
        (lambda v: v["proof"][0].pop("path"), "unexpected fields"),
        (lambda v: v["proof"][0].update(old_size="3"), "integers"),
        (lambda v: v["proof"][0].update(path="AA=="), "path is a list"),
        (lambda v: v["proof"][0].update(old_root="AA=="), "32 bytes"),
        (lambda v: v["proof"][0].update(old_size=4), "does not hold"),
    ],
)
def test_a_text_that_is_not_a_kit_is_refused(
    kit: RestoreKit, change: Any, message: str
) -> None:
    with pytest.raises(ValueError, match=f"not a restore kit: .*({message})"):
        RestoreKit.from_json(_edited(kit, change))


def test_a_kit_is_read_from_text_only() -> None:
    with pytest.raises(TypeError):
        RestoreKit.from_json(b"{}")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="not a restore kit"):
        RestoreKit.from_json("[]")


def test_a_kit_is_read_without_sqlalchemy(kit: RestoreKit) -> None:
    code = textwrap.dedent(
        f"""
        import sys
        sys.modules["sqlalchemy"] = None  # importing it now raises
        from audit_trail.ledger import RestoreKit
        kit = RestoreKit.from_json({kit.to_json()!r})
        loaded = sorted(m for m in sys.modules if m.startswith("sqlalchemy.")
                        or (m == "sqlalchemy" and sys.modules[m] is not None))
        print(kit.proof[-1].new_size, "loaded:", loaded)
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "9 loaded: []"


# -- the proofs of checkpoints.jsonl ---------------------------------------------


def _with_lines(change: Any) -> bytes:
    """The bundle of ``checkpoint-proofs`` with its checkpoint lines changed."""
    chain = base()
    found = entries_of(
        chain,
        listed=[
            ("given", None, chain.checkpoint(4)),
            ("given", None, chain.checkpoint(6)),
        ],
    )
    records = [json.loads(line) for line in found["checkpoints.jsonl"].splitlines()]
    change(records)
    return bundle({**found, "checkpoints.jsonl": lines(records)})


def test_the_vector_is_the_bundle_changed_here() -> None:
    data = (DIRECTORY / "checkpoint-proofs.zip").read_bytes()
    assert _with_lines(lambda records: None) == data


def test_the_vector_links_its_checkpoints() -> None:
    with zipfile.ZipFile(DIRECTORY / "checkpoint-proofs.zip") as archive:
        records = [
            json.loads(line) for line in archive.read("checkpoints.jsonl").splitlines()
        ]
    assert records[0]["proof"] is None
    assert records[1]["proof"]["from"] == 0
    first, second = (LedgerCheckpoint.from_note(r["note"]) for r in records)
    path = [base64.b64decode(h) for h in records[1]["proof"]["path"]]
    assert _merkle.verify_consistency(
        first.size, second.size, first.root, second.root, path
    )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda r: r[1].pop("proof"), "no proof"),
        (lambda r: r[1].update(proof=[]), "null or a from and a path"),
        (lambda r: r[1]["proof"].update(extra=1), "null or a from and a path"),
        (lambda r: r[1]["proof"].update({"from": "0"}), "from is not an integer"),
        (lambda r: r[1]["proof"].update({"from": 1}), "smaller size"),
        (lambda r: r[1]["proof"].update({"from": 7}), "smaller size"),
        (lambda r: r[1]["proof"].update({"from": -1}), "smaller size"),
        (lambda r: r[1]["proof"].update(path="AA=="), "not a list"),
        (lambda r: r[1]["proof"].update(path=["AA=="]), "non-hash"),
        (
            lambda r: r[0].update(proof={"from": 1, "path": []}),
            "smaller size",
        ),
    ],
)
def test_a_malformed_proof_line_raises(change: Any, message: str) -> None:
    with pytest.raises(BundleError, match=message):
        verify_bundle(io.BytesIO(_with_lines(change)), verifier=KeyVerifier(TRUSTED))


def test_a_proof_between_untrusted_checkpoints_is_checked_too() -> None:
    def untrusted(records: list[dict[str, Any]]) -> None:
        records[1]["proof"]["path"][0] = base64.b64encode(bytes(32)).decode()

    report = verify_bundle(io.BytesIO(_with_lines(untrusted)), verifier=KeyVerifier([]))
    assert [(f.kind, f.seq) for f in report.failures] == [("CHAIN_MISMATCH", 6)]
