"""``verify_bundle`` and its command line, on bundles built without a database.

The database tests (``tests/db/test_integrity_bundle_verify.py``) compare it
with ``verify`` on real exports; these cover what a bundle alone can get
wrong: its layout, its manifest and anchors, and what trust it may claim.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import sys
import textwrap
import zipfile
from collections.abc import Iterator
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from audit_trail.integrity import (
    BundleError,
    FailureKind,
    NoteKind,
    Status,
    VerificationReport,
    _bundle,
    verify_bundle,
)
from audit_trail.integrity._block import genesis_body, parse_body, retire_body
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._cli import main
from audit_trail.integrity._verify import StoredBlock
from audit_trail.maintenance import KEEP
from tests.unit import bundle_support as support
from tests.unit.bundle_support import (
    ARCHIVE,
    CHAIN,
    KEYS,
    OTHER,
    SEALER,
    T0,
    TRANSACTIONS,
    chain,
    checkpoint,
    entries,
    jsonl,
    lines,
    pack,
    replace,
)

ROOT = Path(__file__).parents[2]


def check(data: bytes, **options: Any) -> VerificationReport:
    options.setdefault("verifier", KEYS)
    report = verify_bundle(io.BytesIO(data), **options)
    assert isinstance(report, VerificationReport)
    return report


def kinds(findings: list[Any]) -> set[Any]:
    return {finding.kind for finding in findings}


# -- the chain and its rows ----------------------------------------------------


def test_a_bundle_from_the_genesis_block_verifies() -> None:
    report = check(pack(entries(chain())))
    assert report.status is Status.VALID
    assert report.anchor == "UNANCHORED"
    assert report.verified_to == 3
    assert report.head is not None
    assert report.head.seq == 3


def test_a_bundle_after_the_genesis_block_verifies() -> None:
    built = chain()
    report = check(pack(entries(built, first=3)))
    assert report.status is Status.VALID
    assert report.verified_to == 3
    # Block 2 names its horizon, so the first seal block is checked against it.
    forged = entries(built, first=3)
    blocks = jsonl(forged["blocks.jsonl"])
    blocks[0]["body"] = base64.b64encode(b"{}").decode()
    forged["blocks.jsonl"] = lines(blocks)
    report = check(pack(forged))
    assert kinds(report.failures) == {
        FailureKind.HASH_MISMATCH,
        FailureKind.MALFORMED_BLOCK,
    }
    assert {f.seq for f in report.failures} == {2}


def test_a_changed_leaf_is_root_mismatch() -> None:
    found = entries(chain())
    rows = jsonl(found["rows.jsonl"])
    rows[0]["leaf"] = rows[0]["leaf"].replace('"path":"/docs"', '"path":"/doc"')
    found["rows.jsonl"] = lines(rows)
    report = check(pack(found))
    assert kinds(report.failures) == {FailureKind.ROOT_MISMATCH}
    (finding,) = report.failures
    assert (finding.seq, finding.table, finding.partition) == (
        2,
        "transaction",
        TRANSACTIONS,
    )


def test_a_changed_group_is_commitment_mismatch() -> None:
    found = entries(chain())
    rows = jsonl(found["rows.jsonl"])
    (noted,) = [r for r in rows if r["table"] == "activity" and r["seq"] == 2]
    noted["groups"]["payload"] = '{"n":2}'
    found["rows.jsonl"] = lines(rows)
    report = check(pack(found))
    assert kinds(report.failures) == {FailureKind.COMMITMENT_MISMATCH}
    assert {f.group for f in report.failures} == {"payload"}


def test_a_dropped_row_is_row_count_mismatch() -> None:
    found = entries(chain())
    rows = jsonl(found["rows.jsonl"])
    found["rows.jsonl"] = lines(
        r for r in rows if r["table"] != "activity" or r["seq"] != 3
    )
    report = check(pack(found))
    assert kinds(report.failures) == {FailureKind.ROW_COUNT_MISMATCH}
    (finding,) = report.failures
    assert (finding.seq, finding.count) == (3, 0)


def test_a_dropped_partition_is_segment_missing() -> None:
    found = entries(chain())
    rows = jsonl(found["rows.jsonl"])
    found["rows.jsonl"] = lines(r for r in rows if r["table"] != "transaction")
    report = check(pack(found))
    assert kinds(report.failures) == {FailureKind.SEGMENT_MISSING}


def test_blocks_missing_from_the_end_are_truncated() -> None:
    found = entries(chain())
    found["blocks.jsonl"] = lines(jsonl(found["blocks.jsonl"])[:-1])
    found["rows.jsonl"] = lines(r for r in jsonl(found["rows.jsonl"]) if r["seq"] != 3)
    report = check(pack(found))
    assert kinds(report.failures) == {FailureKind.TRUNCATED}
    assert report.verified_to == 2


def test_block_signatures_are_checked_with_the_keys_given() -> None:
    found = entries(chain())
    assert check(pack(found), require_signatures=True).status is Status.VALID
    blocks = jsonl(found["blocks.jsonl"])
    blocks[1]["signature"] = base64.b64encode(bytes(64)).decode()
    found["blocks.jsonl"] = lines(blocks)
    assert kinds(check(pack(found)).failures) == {FailureKind.BAD_SIGNATURE}
    unsigned = entries(chain(signer=None))
    assert check(pack(unsigned)).status is Status.VALID
    report = check(pack(unsigned), require_signatures=True)
    assert kinds(report.failures) == {FailureKind.BAD_SIGNATURE}


def test_the_nulls_tell_a_null_key_from_an_absent_one() -> None:
    # A stamped (erased) group must be in erased form: a key stored as
    # null is not, an absent one is. Only the nulls tell them apart.
    built = support.Chain()
    built.append("genesis", genesis_body(CHAIN, 100), SEALER)
    erased = support.activity(1, 101, {"context": {"actor_type": "user"}})
    erased["seal_commitments"] = {"payload": base64.b64encode(bytes(32)).decode()}
    erased["seal_salts"] = {}
    erased["seal_erased"] = {"payload": "105"}
    erased["object_label"] = None
    built.seal(100, 110, [], [erased], SEALER)
    found = entries(built)
    rows = jsonl(found["rows.jsonl"])
    assert rows[0]["nulls"] == []
    as_null = [{**rows[0], "nulls": ["payload"]}]
    found_null = {**found, "rows.jsonl": lines(as_null)}
    clean = check(pack(found))
    assert FailureKind.ERASURE_UNEXPLAINED not in kinds(clean.failures)
    nulled = check(pack(found_null))
    assert FailureKind.ERASURE_UNEXPLAINED in kinds(nulled.failures)


LONG_DECIMAL = "0.1234567890123456789012345678901234567891"
LONG_INT = "7" * 700


@pytest.fixture
def low_int_limit() -> Iterator[None]:
    # The lowest limit Python allows, as a host may set it.
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    yield
    sys.set_int_max_str_digits(previous)


def exact_numbers() -> dict[str, bytes]:
    """A bundle of a row holding numbers a double cannot hold, and integers
    longer than the lowest digit limit, in its leaf and in a group."""
    numbers = [Decimal(LONG_DECIMAL), Decimal(LONG_INT), Decimal("-" + LONG_INT)]
    data = {**support.DATA, "exact": numbers, "payload": {"exact": numbers}}
    built = support.Chain()
    built.append("genesis", genesis_body(CHAIN, 100), SEALER)
    built.seal(100, 110, [], [support.activity(1, 101, data)], SEALER)
    found = entries(built)
    (row,) = jsonl(found["rows.jsonl"])
    assert f"[{LONG_DECIMAL},{LONG_INT},-{LONG_INT}]" in row["leaf"]
    assert (
        row["groups"]["payload"]
        == f'{{"exact":[{LONG_DECIMAL},{LONG_INT},-{LONG_INT}]}}'
    )
    return found


def test_numbers_are_read_exactly(low_int_limit: None) -> None:
    report = check(pack(exact_numbers()))
    assert report.status is Status.VALID
    assert report.failures == []


def test_a_digit_changed_past_a_double_is_commitment_mismatch(
    low_int_limit: None,
) -> None:
    found = exact_numbers()
    rows = jsonl(found["rows.jsonl"])
    # A change in the 30th fraction digit, lost in a double.
    changed = LONG_DECIMAL[:31] + "9" + LONG_DECIMAL[32:]
    rows[0]["groups"]["payload"] = rows[0]["groups"]["payload"].replace(
        LONG_DECIMAL, changed
    )
    found["rows.jsonl"] = lines(rows)
    report = check(pack(found))
    assert kinds(report.failures) == {FailureKind.COMMITMENT_MISMATCH}
    assert {f.group for f in report.failures} == {"payload"}


# -- checkpoints -----------------------------------------------------------------


def test_a_checkpoint_given_anchors_the_bundle() -> None:
    built = chain()
    report = check(pack(entries(built)), checkpoints=[checkpoint(built, 2)])
    assert report.anchor == "ANCHORED"
    assert kinds(report.notes) == {NoteKind.UNANCHORED_TAIL}
    other = chain()  # other salts: other rows, another block hash
    report = check(pack(entries(other)), checkpoints=[checkpoint(built, 3).to_note()])
    assert kinds(report.failures) == {FailureKind.CHAIN_MISMATCH}


def test_a_checkpoint_outside_the_bundle_is_a_note() -> None:
    built = chain()
    report = check(pack(entries(built, first=3)), checkpoints=[checkpoint(built, 1)])
    assert report.failures == []
    assert report.anchor == "UNANCHORED"
    (note,) = report.notes
    assert (note.kind, note.seq) == (NoteKind.OUT_OF_SCOPE, 1)
    # The block before the scope is in the bundle, and anchors it.
    report = check(pack(entries(built, first=3)), checkpoints=[checkpoint(built, 2)])
    assert report.anchor == "ANCHORED"


def test_checkpoints_in_the_bundle_count_only_with_a_trusted_signature() -> None:
    built = chain()

    def record(signer: Any) -> dict[str, Any]:
        note = checkpoint(built, 3, signer).to_note()
        return {"source": "given", "block": None, "note": note}

    trusted = pack(entries(built, checkpoints=[record(ARCHIVE)]))
    assert check(trusted).anchor == "ANCHORED"
    for signer in (OTHER, None):
        untrusted = pack(entries(built, checkpoints=[record(signer)]))
        report = check(untrusted)
        assert report.anchor == "UNANCHORED"
        assert report.status is Status.VALID
    # A trusted key's signature that does not verify is reported.
    forged = record(ARCHIVE)
    forged["note"] = forged["note"].replace('"xid_to":120', '"xid_to":121')
    report = check(pack(entries(built, checkpoints=[forged])))
    assert kinds(report.failures) == {FailureKind.BAD_SIGNATURE}


# -- retire blocks after the scope ---------------------------------------------


def retire_after(built: support.Chain, signer: Any) -> StoredBlock:
    """A retire block of the transaction partition, after block 3."""
    seq = built.head.seq + 1
    from audit_trail.integrity._block import SealedSegment, Segment

    segments = []
    for block in built.blocks:
        if block.kind != "seal":
            continue
        for item in parse_body(block.body)["segments"]:
            if item["partition"] == TRANSACTIONS:
                segments.append(
                    SealedSegment(
                        block.seq,
                        Segment(
                            item["stream"],
                            TRANSACTIONS,
                            item["rows"],
                            base64.b64decode(item["root"]),
                        ),
                    )
                )
    body = retire_body(
        CHAIN,
        seq,
        table="transaction",
        partition=TRANSACTIONS,
        streams=["transaction"],
        upper_bound=T0,
        retention=None,
        segments=segments,
    )
    built.append("retire", body, signer)
    return built.head


def test_a_retire_block_after_the_scope_explains_rows_when_vouched_for() -> None:
    for signer, anchored in ((SEALER, False), (None, True), (None, False)):
        built = chain(signer=None)
        retired = retire_after(built, signer)
        found = entries(built, last=3, retired=[retired])
        found["rows.jsonl"] = lines(
            r for r in jsonl(found["rows.jsonl"]) if r["table"] != "transaction"
        )
        given = [checkpoint(built, retired.seq)] if anchored else []
        report = check(pack(found), checkpoints=given)
        if signer is not None or anchored:
            assert report.failures == []
            assert kinds(report.notes) == {NoteKind.RETIRED}
        else:
            assert kinds(report.failures) == {FailureKind.SEGMENT_MISSING}
            assert NoteKind.OUT_OF_SCOPE in kinds(report.notes)


def retired_in_scope() -> bytes:
    """A bundle whose last block retires the transaction partition."""
    built = chain()
    retire_after(built, SEALER)
    found = entries(built)
    found["rows.jsonl"] = lines(
        r for r in jsonl(found["rows.jsonl"]) if r["table"] != "transaction"
    )
    return pack(found)


def test_a_retire_inside_the_retention_is_retired_early() -> None:
    data = retired_in_scope()
    assert check(data).failures == []
    early = {FailureKind.RETIRED_EARLY}
    for retention, transactions, failures in (
        ({}, None, early),  # kept while no severity has a retention
        ({}, timedelta(days=1), early),
        ({}, timedelta(0), set()),
        ({support.INFO: timedelta(days=30)}, None, early),
        ({support.INFO: KEEP}, None, early),
    ):
        report = check(data, retention=retention, transaction_retention=transactions)
        assert kinds(report.failures) == failures, (retention, transactions)
    with pytest.raises(ValueError, match="cannot be KEEP"):
        check(data, retention={}, transaction_retention=KEEP)


# -- the manifest and host files -----------------------------------------------


def test_host_files_are_unanchored_without_a_trusted_manifest() -> None:
    found = entries(chain(), hosts={"case/request.txt": b"request"})
    report = check(pack(found))
    assert report.failures == []
    (note,) = report.notes
    assert note.kind is NoteKind.UNANCHORED
    assert "host/case/request.txt" in note.detail
    assert report.status is Status.VALID_WITH_NOTES
    # A manifest signed by a key the reader does not trust anchors nothing.
    assert kinds(check(pack(found, signer=OTHER)).notes) == {NoteKind.UNANCHORED}


def test_a_trusted_signature_anchors_the_manifest() -> None:
    found = entries(chain(), hosts={"case/request.txt": b"request"})
    data = pack(found, signer=ARCHIVE)
    assert check(data).status is Status.VALID
    changed = replace(data, "host/case/request.txt", b"another request")
    report = check(changed)
    assert kinds(report.failures) == {FailureKind.MANIFEST_MISMATCH}
    assert "host/case/request.txt" in report.failures[0].detail


def test_a_manifest_hash_given_anchors_it() -> None:
    found = entries(chain(), hosts={"note.txt": b"x"})
    data = pack(found)
    digest = hashlib.sha256(support.manifest_of(data).encode()).hexdigest()
    assert check(data, manifest_sha256=digest).status is Status.VALID
    report = check(data, manifest_sha256=bytes(32).hex())
    assert kinds(report.failures) == {FailureKind.MANIFEST_MISMATCH}
    assert kinds(report.notes) == {NoteKind.UNANCHORED}
    with pytest.raises(ValueError, match="64 hex"):
        check(data, manifest_sha256="abc")


def test_an_entry_changed_after_the_manifest_is_manifest_mismatch() -> None:
    data = pack(entries(chain()))
    keys = json.dumps({"key_ids": [], "history": None}).encode()
    report = check(replace(data, "keys.json", keys))
    assert kinds(report.failures) == {FailureKind.MANIFEST_MISMATCH}


def test_a_manifest_signature_that_does_not_verify_fails() -> None:
    data = pack(entries(chain()), signer=ARCHIVE)
    manifest = support.manifest_of(data)
    forged = manifest.replace('"bundle_version":1', '"bundle_version": 1', 1)
    report = check(replace(data, "manifest.note", forged.encode()))
    assert FailureKind.BAD_SIGNATURE in kinds(report.failures)


def test_a_manifest_key_outside_its_window_does_not_anchor() -> None:
    from audit_trail.integrity import KeyHistory, KeyWindow

    found = entries(chain(), hosts={"a.txt": b"a"})
    data = pack(found, signer=ARCHIVE)
    history = KeyHistory(
        {SEALER.key_id: KeyWindow(), ARCHIVE.key_id: KeyWindow(compromised_from=2)}
    )
    report = check(data, key_history=history)
    assert kinds(report.failures) == {FailureKind.KEY_COMPROMISED}
    assert kinds(report.notes) == {NoteKind.UNANCHORED}


# -- malformed bundles -----------------------------------------------------------


def rezip(
    data: bytes,
    names: list[str] | None = None,
    changed: dict[str, bytes] | None = None,
) -> bytes:
    changed = changed or {}
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data)) as source,
        zipfile.ZipFile(out, "w") as zipped,
    ):
        for name in names or source.namelist():
            zipped.writestr(name, changed.get(name, source.read(name)))
    return out.getvalue()


def malformed_cases() -> list[tuple[str, bytes]]:
    data = pack(entries(chain()))
    names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    header = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("header.json"))
    rows = jsonl(entries(chain())["rows.jsonl"])
    return [
        ("not a zip", b"not a zip file"),
        ("an entry missing", rezip(data, [n for n in names if n != "scrubs.jsonl"])),
        ("entries out of order", rezip(data, [names[1], names[0], *names[2:]])),
        ("a line not JSON", rezip(data, changed={"rows.jsonl": b"{not json\n"})),
        ("a line without its end", rezip(data, changed={"rows.jsonl": b"{}"})),
        (
            "another bundle version",
            rezip(
                data,
                changed={
                    "header.json": json.dumps({**header, "bundle_version": 2}).encode()
                },
            ),
        ),
        (
            "a leaf of another row",
            rezip(data, changed={"rows.jsonl": lines([{**rows[0], "id": 99}])}),
        ),
        (
            "a row of a block that seals nothing",
            rezip(data, changed={"rows.jsonl": lines([{**rows[0], "seq": 1}])}),
        ),
        (
            "a manifest that is not one",
            rezip(data, changed={"manifest.note": b"hello\n"}),
        ),
        (
            "a line nested too deep",
            rezip(data, changed={"rows.jsonl": b"[" * 200_000 + b"\n"}),
        ),
        (
            "a group nested too deep",
            rezip(
                data,
                changed={
                    "rows.jsonl": lines(
                        [{**rows[0], "groups": {"actor": "[" * 200_000}}]
                    )
                },
            ),
        ),
        ("an encrypted entry", headers(data, flags=0x1)),
        ("an unknown compression method", headers(data, method=99)),
        (
            "a key history that is not one",
            rezip(
                data,
                changed={
                    "keys.json": json.dumps(
                        {"key_ids": [], "history": {"k": {"valid_from": 0}}}
                    ).encode()
                },
            ),
        ),
    ]


def headers(data: bytes, *, flags: int = 0, method: int | None = None) -> bytes:
    """The zip with every entry's flag bits or compression method changed, in
    both its local header and its central directory record."""
    out = bytearray(data)
    for signature, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = out.find(signature)
        while start != -1:
            bits = int.from_bytes(out[start + at : start + at + 2], "little")
            out[start + at : start + at + 2] = (bits | flags).to_bytes(2, "little")
            if method is not None:
                where = start + at + 2
                out[where : where + 2] = method.to_bytes(2, "little")
            start = out.find(signature, start + 4)
    return bytes(out)


@pytest.mark.parametrize(
    ("case", "data"), malformed_cases(), ids=lambda v: v if isinstance(v, str) else ""
)
def test_a_malformed_bundle_raises_bundle_error(case: str, data: bytes) -> None:
    with pytest.raises(BundleError):
        check(data)


@pytest.mark.parametrize(
    ("case", "data"), malformed_cases(), ids=lambda v: v if isinstance(v, str) else ""
)
def test_the_cli_exits_2_on_a_malformed_bundle(
    case: str, data: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle, keys = tmp_path / "bundle.zip", tmp_path / "keys.txt"
    bundle.write_bytes(data)
    keys.write_text(f"{SEALER.vkey}\n")
    assert cli("verify-bundle", bundle, "--keys", keys) == 2
    assert "not a readable bundle" in capsys.readouterr().err


# -- bundle version 2: row state -------------------------------------------------


def stated_chain() -> support.Chain:
    """Genesis and one seal block of a transaction and an activity row that
    has a ``data.state``."""
    built = support.Chain()
    built.append("genesis", genesis_body(CHAIN, 100), SEALER)
    data = {
        "context": {"actor_type": "user"},
        "changes": {"t": [1, 2]},
        "state": {"t": 2, "owner": "ann"},
    }
    built.seal(
        100,
        110,
        [support.transaction(1, 101)],
        [support.activity(1, 101, data)],
        SEALER,
    )
    return built


def header_of(data: bytes) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(
        zipfile.ZipFile(io.BytesIO(data)).read("header.json")
    )
    return value


def test_a_version_2_bundle_with_state_verifies() -> None:
    data = pack(entries(stated_chain(), version=2))
    assert '"bundle_version":2' in support.manifest_of(data)
    rows = jsonl(entries(stated_chain())["rows.jsonl"])
    assert "state" in rows[1]["groups"]
    assert check(data).status is Status.VALID


def test_a_version_1_bundle_with_a_state_group_is_malformed() -> None:
    with pytest.raises(BundleError, match="a state group in a version 1 bundle"):
        check(pack(entries(stated_chain())))


def test_a_version_1_bundle_with_a_state_null_is_malformed() -> None:
    rows = jsonl(entries(chain())["rows.jsonl"])
    rows[1]["nulls"] = ["state"]
    data = pack(entries(chain(), rows=rows))
    with pytest.raises(BundleError, match="a state group in a version 1 bundle"):
        check(data)


def test_a_version_2_header_needs_a_version_2_manifest() -> None:
    found = entries(stated_chain(), version=2)
    listed = [(n, hashlib.sha256(d).digest(), len(d)) for n, d in found.items()]
    manifest = _bundle._manifest(CHAIN, listed, None, 1)
    with pytest.raises(BundleError, match="another bundle version than the header"):
        check(pack(found, manifest=manifest))


@pytest.mark.parametrize(
    ("changes", "version"),
    [({"bundle_version": 3}, 3), ({"bundle_version": 2, "stream_type": "ledger"}, 2)],
    ids=["unknown", "ledger"],
)
def test_a_version_the_reader_does_not_know_is_not_supported(
    changes: dict[str, Any], version: int
) -> None:
    data = pack(entries(chain()))
    header = json.dumps({**header_of(data), **changes}).encode()
    with pytest.raises(
        BundleError, match=f"^bundle version {version} is not supported$"
    ):
        check(rezip(data, changed={"header.json": header}))


@pytest.mark.parametrize(
    ("value", "stream_type"),
    [
        (b"true", "audit"),
        (b"2.0", "audit"),
        (b'"2"', "audit"),
        (b"1.0", "audit"),
        (b"true", "ledger"),
    ],
    ids=["true", "2.0", "text 2", "1.0", "true, ledger"],
)
def test_a_version_that_is_not_an_integer_is_not_supported(
    value: bytes, stream_type: str
) -> None:
    # Equal to 1 or 2 in Python, but not an integer version.
    data = pack(entries(chain()))
    header = canonical({**header_of(data), "stream_type": stream_type})
    header = header.replace(b'"bundle_version":1', b'"bundle_version":' + value)
    with pytest.raises(BundleError, match=r"^bundle version .* is not supported$"):
        check(rezip(data, changed={"header.json": header}))


def test_a_manifest_version_of_true_is_malformed() -> None:
    found = entries(chain())
    listed = [(n, hashlib.sha256(d).digest(), len(d)) for n, d in found.items()]
    manifest = _bundle._manifest(CHAIN, listed, None, True)
    with pytest.raises(BundleError, match="another bundle version than the header"):
        check(pack(found, manifest=manifest))


def test_a_null_state_in_a_version_2_bundle_fails() -> None:
    # A row of the bundle with data.state stored as null: no writer stores it
    # and no scrub leaves it, so it is committed to nothing.
    # The row has no state commitment, so only this rule catches it.
    built = chain()
    rows = jsonl(entries(built)["rows.jsonl"])
    rows[1]["nulls"] = ["state"]
    report = check(pack(entries(built, rows=rows, version=2)))
    (finding,) = report.failures
    assert finding.kind is FailureKind.COMMITMENT_MISMATCH
    assert (finding.group, finding.detail) == ("state", "group state: stored as null")


def test_a_reader_of_version_1_refuses_a_version_2_bundle(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The gate of a reader that knows version 1 only, as 0.7 is: it refuses
    # the bundle by its version, before it reads a row.
    from audit_trail.integrity import _bundle_verify

    monkeypatch.setattr(_bundle_verify, "BUNDLE_VERSIONS", (1,))
    data = pack(entries(stated_chain(), version=2))
    with pytest.raises(BundleError, match=r"^bundle version 2 is not supported$"):
        check(data)
    bundle, keys = tmp_path / "bundle.zip", tmp_path / "keys.txt"
    bundle.write_bytes(data)
    keys.write_text(f"{SEALER.vkey}\n")
    assert cli("verify-bundle", bundle, "--keys", keys) == 2
    assert "bundle version 2 is not supported" in capsys.readouterr().err


def test_bundle_error_names_no_value() -> None:
    rows = jsonl(entries(chain())["rows.jsonl"])
    rows[0]["groups"] = {"actor": "{secret"}
    data = rezip(pack(entries(chain())), changed={"rows.jsonl": lines(rows)})
    with pytest.raises(BundleError, match=r"rows\.jsonl line 1") as info:
        check(data)
    assert "secret" not in str(info.value)


# -- the command line ------------------------------------------------------------


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    built = chain()
    paths = {
        "bundle": tmp_path / "bundle.zip",
        "keys": tmp_path / "keys.txt",
        "checkpoint": tmp_path / "head.note",
        "tampered": tmp_path / "tampered.zip",
        "history": tmp_path / "history.json",
    }
    paths["bundle"].write_bytes(
        pack(entries(built, hosts={"a.txt": b"a"}), signer=ARCHIVE)
    )
    paths["keys"].write_text(f"# trusted keys\n{SEALER.vkey}\n\n{ARCHIVE.vkey}\n")
    paths["checkpoint"].write_text(checkpoint(built, 3).to_note())
    found = entries(built)
    rows = jsonl(found["rows.jsonl"])
    rows[0]["leaf"] = rows[0]["leaf"].replace('"path":"/docs"', '"path":"/doc"')
    found["rows.jsonl"] = lines(rows)
    paths["tampered"].write_bytes(pack(found))
    paths["history"].write_text(
        json.dumps(
            {
                SEALER.key_id: {
                    "valid_from": 1,
                    "retired_at": None,
                    "compromised_from": None,
                },
                ARCHIVE.key_id: {"valid_from": 1},
            }
        )
    )
    return paths


def cli(*args: object) -> int:
    return main([str(a) for a in args])


def test_the_cli_exit_codes(
    files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    bundle, keys = files["bundle"], files["keys"]
    assert cli("verify-bundle", bundle, "--keys", keys) == 0
    printed = capsys.readouterr()
    assert "VALID (UNANCHORED)" in printed.out
    assert "warning: no trusted checkpoint anchors the bundle" in printed.err
    assert cli("verify-bundle", bundle, "--keys", keys, "--require-anchor") == 1
    assert (
        cli(
            "verify-bundle",
            bundle,
            "--keys",
            keys,
            "--checkpoint",
            files["checkpoint"],
            "--key-history",
            files["history"],
            "--require-anchor",
        )
        == 0
    )
    assert "warning" not in capsys.readouterr().err
    assert cli("verify-bundle", files["tampered"], "--keys", keys) == 1
    out = capsys.readouterr().out
    assert "FAIL ROOT_MISMATCH seq=2 table=transaction" in out
    garbage = files["bundle"].with_name("garbage.zip")
    garbage.write_bytes(b"garbage")
    assert cli("verify-bundle", garbage, "--keys", keys) == 2
    assert "not a readable bundle" in capsys.readouterr().err


def test_the_cli_refuses_unusable_inputs(
    files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = files["bundle"]
    empty = bundle.with_name("empty.txt")
    empty.write_text("# no keys\n")
    assert cli("verify-bundle", bundle, "--keys", empty) == 2
    assert "holds no key" in capsys.readouterr().err
    assert cli("verify-bundle", bundle, "--keys", bundle.with_name("missing")) == 2
    bad = bundle.with_name("bad.note")
    bad.write_text("not a checkpoint\n")
    keys = files["keys"]
    assert cli("verify-bundle", bundle, "--keys", keys, "--checkpoint", bad) == 2
    history = bundle.with_name("bad.json")
    for text in (
        '{"k": {"valid_from": 0}}',
        '{"k": {"other": 1}}',
        "[]",
        "[" * 200_000,
    ):
        history.write_text(text)
        assert (
            cli("verify-bundle", bundle, "--keys", keys, "--key-history", history) == 2
        )
    with pytest.raises(SystemExit) as exited:
        cli("verify-bundle", bundle)
    assert exited.value.code == 2


def test_the_cli_takes_the_retention(
    tmp_path: Path, files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = tmp_path / "retired.zip"
    bundle.write_bytes(retired_in_scope())
    keys = files["keys"]
    base = ("verify-bundle", bundle, "--keys", keys)
    for options, code in (
        ((), 0),
        (("--transaction-retention", "1"), 1),
        (("--transaction-retention", "0"), 0),
        (("--retention", f"{support.INFO}=0.5"), 1),
        (("--retention", f"{support.INFO}=KEEP"), 1),
        # The transaction table expires with the shortest retention.
        (("--retention", f"{support.INFO}=keep", "--retention", "30=0"), 0),
    ):
        assert cli(*base, *options) == code, options
        if code:
            assert "FAIL RETIRED_EARLY" in capsys.readouterr().out
    for options in (
        ("--retention", "info=1"),
        ("--retention", "20"),
        ("--retention", "20=-1"),
        ("--retention", "20=nan"),
        ("--retention", "20=soon"),
        ("--retention", "20=1e300"),
        ("--retention", "20=1", "--retention", "20=KEEP"),
        ("--transaction-retention", "KEEP"),
    ):
        with pytest.raises(SystemExit) as exited:
            cli(*base, *options)
        assert exited.value.code == 2, options
        assert "error:" in capsys.readouterr().err


def test_the_cli_prints_json(
    files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli("verify-bundle", files["tampered"], "--keys", files["keys"], "--json") == 1
    )
    printed = json.loads(capsys.readouterr().out)
    assert printed["status"] == "FAILED"
    assert [f["kind"] for f in printed["failures"]] == ["ROOT_MISMATCH"]


def test_the_cli_runs_without_sqlalchemy(files: dict[str, Path]) -> None:
    code = textwrap.dedent(
        f"""
        import runpy, sys
        sys.modules["sqlalchemy"] = None  # importing it now raises
        sys.argv = ["audit_trail.integrity", "verify-bundle", {str(files["bundle"])!r},
                    "--keys", {str(files["keys"])!r}]
        try:
            runpy.run_module("audit_trail.integrity", run_name="__main__")
        except SystemExit as exc:
            loaded = sorted(m for m in sys.modules if m.startswith("sqlalchemy.")
                            or (m == "sqlalchemy" and sys.modules[m] is not None))
            print("loaded:", loaded)
            sys.exit(exc.code)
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
    assert "VALID" in result.stdout
    assert "loaded: []" in result.stdout


def test_the_key_history_json_form_round_trips() -> None:
    from audit_trail.integrity import KeyHistory, KeyWindow
    from audit_trail.integrity._history import (
        history_from_mapping,
        history_to_mapping,
    )

    history = KeyHistory(
        {"a": KeyWindow(), "b": KeyWindow(2, retired_at=5, compromised_from=4)}
    )
    form = history_to_mapping(history)
    assert form["b"] == {"valid_from": 2, "retired_at": 5, "compromised_from": 4}
    assert history_to_mapping(history_from_mapping(form)) == form
    assert history_from_mapping({"a": {}}).windows == {"a": KeyWindow()}
    bad: object
    for bad in ([], {"a": []}, {"a": {"x": 1}}, {"a": {"valid_from": "1"}}, {1: {}}):
        with pytest.raises(ValueError, match=r"window|key history|seq"):
            history_from_mapping(bad)


def test_a_key_history_reads_back_from_its_json() -> None:
    from audit_trail.integrity import KeyHistory, KeyWindow

    for history in (
        KeyHistory({}),
        KeyHistory({"a": KeyWindow(), "b": KeyWindow(2, 5, 4)}),
    ):
        assert KeyHistory.from_json(history.to_json()) == history
    # Text written by hand need not be canonical, and may leave out fields.
    text = '{ "b": {"valid_from": 3}, "a": {} }'
    assert KeyHistory.from_json(text) == KeyHistory(
        {"a": KeyWindow(), "b": KeyWindow(3)}
    )
    for bad in ("[]", '{"a": []}', '{"a": {"x": 1}}', '{"a": {"valid_from": 0}}'):
        with pytest.raises(ValueError, match=r"window|key history|seq"):
            KeyHistory.from_json(bad)


@pytest.mark.parametrize("text", ["", "{", "{'a': {}}", "[" * 100_000])
def test_a_key_history_that_is_not_json_is_refused(text: str) -> None:
    from audit_trail.integrity import KeyHistory

    with pytest.raises(ValueError, match="a key history is JSON text") as caught:
        KeyHistory.from_json(text)
    assert isinstance(caught.value.__cause__, ValueError | RecursionError)


def test_the_key_history_to_json_is_what_the_cli_and_a_bundle_read(
    files: dict[str, Path],
) -> None:
    from audit_trail.integrity import KeyHistory, KeyWindow
    from audit_trail.integrity._bundle import _keys
    from audit_trail.integrity._canonical import canonical
    from audit_trail.integrity._cli import _history
    from audit_trail.integrity._history import (
        history_from_mapping,
        history_to_mapping,
    )

    assert KeyHistory({}).to_json() == "{}"
    rotated = KeyHistory(
        {
            SEALER.key_id: KeyWindow(),
            OTHER.key_id: KeyWindow(2, retired_at=5, compromised_from=4),
        }
    )
    text = rotated.to_json()
    assert json.loads(text) == history_to_mapping(rotated)
    assert history_from_mapping(json.loads(text)) == rotated
    assert KeyHistory.from_json(text) == rotated
    # The bundle writes the same text as the history in keys.json.
    written = canonical(_keys({SEALER.key_id}, rotated))
    assert f'"history":{text}'.encode() in written
    path = files["history"]
    path.write_text(rotated.to_json())
    assert _history(str(path)) == rotated
    assert KeyHistory.from_json(path.read_text()) == rotated
    history = KeyHistory.from_vkeys([SEALER.vkey, ARCHIVE.vkey])
    path.write_text(history.to_json())
    assert (
        cli(
            "verify-bundle",
            files["bundle"],
            "--keys",
            files["keys"],
            "--checkpoint",
            files["checkpoint"],
            "--key-history",
            path,
            "--require-anchor",
        )
        == 0
    )
