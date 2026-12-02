"""The append function's body check accepts exactly what ``BODY_PATTERN`` does.

The function checks an entry body's layout in parts (``BODY_PREFIX_PATTERN``,
the last ``BODY_COMMITMENTS_MARK`` and ``BODY_SUFFIX_PATTERN``, and the
bounds as lengths), not with the whole pattern and its groups, which is slow
in PostgreSQL. Here the check as it was, the whole pattern matched with
``regexp_match`` followed by the same JSON checks, runs as a temporary
function next to the append function, over the bodies of the other tests,
the bodies of the specification's vectors, edge cases and mutations of
them; both must accept, refuse or fail on the same bodies. Python's ``re``
must match ``BODY_PATTERN`` where PostgreSQL does, with the same groups.
"""

from __future__ import annotations

import base64
import json
import random
import re
import uuid
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg, ledger
from audit_trail.integrity._canonical import canonical
from audit_trail.ledger import ChainConfig, Head, LedgerTables
from audit_trail.ledger._entry import BODY_KEYS
from audit_trail.ledger._migrations import BODY_PATTERN
from audit_trail.ledger._schema import APPEND_ENTRIES_FUNCTION
from tests.db.test_ledger_append import (
    BAD_BODIES,
    CHAIN,
    GOOD,
    NON_CANONICAL_BODIES,
    body,
    call_append,
    padding_bits_set,
)

VECTORS = Path(__file__).parents[2] / "docs" / "spec" / "vectors" / "ledger"

# The check as the append function ran it before it was split, verbatim but
# for returning instead of raising.
OLD_CHECK = """
CREATE FUNCTION pg_temp.old_body_check(p_body bytea) RETURNS boolean
LANGUAGE plpgsql AS $old$
DECLARE
    v_text text := convert_from(p_body, 'UTF8');
    v_body jsonb := v_text::jsonb;
    v_parts text[];
BEGIN
    v_parts := regexp_match(v_text, '@body_pattern@');
    IF v_parts IS NULL THEN
        RETURN false;
    END IF;
    IF coalesce(
        jsonb_typeof(v_body -> 'attributes') <> 'object'
        OR (SELECT count(*) FROM jsonb_object_keys(v_body)) <> @body_key_count@
        OR (
            SELECT count(*)
            FROM jsonb_object_keys(('{"a":' || v_parts[1] || '}')::jsonb)
        ) <> 1
        OR (SELECT count(*) FROM regexp_matches(v_parts[2], ':', 'g'))
            <> (SELECT count(*) FROM jsonb_object_keys(v_body -> 'commitments')),
        true
    ) THEN
        RETURN false;
    END IF;
    RETURN true;
END
$old$
""".replace("@body_pattern@", BODY_PATTERN).replace(
    "@body_key_count@", str(len(BODY_KEYS))
)

# What the append function may refuse after its body check passed.
AFTER_THE_CHECK = (
    "the payload rows do not match the commitments",
    "is longer than",  # the actor, than MAX_ACTOR_LENGTH
    "out of range",  # a declared_at like February 30
)

Outcome = tuple[str, ...]


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
    return built


@pytest.fixture
def chain(engine: Engine, tables: LedgerTables) -> Head:
    with engine.begin() as conn:
        return ledger.create_chain(conn, tables, CHAIN, ChainConfig(("RETENTION",)))


def raw_of(value: Any) -> bytes:
    return value if isinstance(value, bytes) else canonical(value)


def encode(members: dict[str, Any], **dumps: Any) -> bytes:
    """A body's text as json.dumps writes it: any order, escapes, spacing."""
    options: dict[str, Any] = {"separators": (",", ":"), "ensure_ascii": False}
    return json.dumps(members, **{**options, **dumps}).encode()


def fixture_bodies() -> Iterator[bytes]:
    """The bodies the append tests send."""
    for param in BAD_BODIES:
        for value in param.values[0]:  # type: ignore[union-attr]
            yield raw_of(value)
    for param in NON_CANONICAL_BODIES:
        yield param.values[0]  # type: ignore[misc]


def vector_bodies() -> Iterator[bytes]:
    """Every entry body in the specification's ledger vectors."""
    for path in sorted(VECTORS.glob("*.zip")):
        with zipfile.ZipFile(path) as bundle:
            for name in ("entries.jsonl", "context.jsonl"):
                if name not in bundle.namelist():
                    continue
                for line in bundle.read(name).decode().splitlines():
                    if line:
                        yield base64.b64decode(json.loads(line)["body"])


def commitment_of(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


def edge_bodies() -> Iterator[bytes]:
    """Bodies at the edges of every part of the layout."""
    good = body(commitments={"name": GOOD})
    yield canonical(good)
    yield canonical(body())
    # Actors: escapes, quotes, non-ASCII, the lengths around the limit, long.
    for actor in (
        "",
        'a "quoted" \\ żółw\n',
        '","attributes":{}',
        "\\",
        '\\"',
        "x" * 1024,
        "x" * 1025,
        "ż" * 1024,
        "ż" * 1025,
        "x" * 200_000,
        "\u2028\U0001f600",
        ',"commitments":{',
    ):
        yield canonical(body(actor=actor))
        yield encode(body(actor=actor), ensure_ascii=True)
    yield canonical(body(actor=None)).replace(b'"actor":null', b'"actor":nul')
    yield canonical(body(actor=None)).replace(b'"actor":null', b'"actor":true')
    # Attributes that look like the layout around them.
    lookalike = {
        "commitments": {"name": GOOD},
        "declared_at": "2026-12-02T10:00:00.000000Z",
        "id": str(uuid.uuid4()),
        "type": "ledger.erased",
        "type_version": 1,
    }
    attribute_sets: list[dict[str, Any]] = [
        {"b": {"a": 1, **lookalike}, "s": '","commitments":{}}'},
        {"x": 1, "commitments": {}},
        {"commitments": {"name": GOOD}, "declared_at": "x"},
        {"a": {"commitments": {}}},
        lookalike,
        {"s": ',"commitments":{' * 50},
        {"x": ["a" * 100] * 2_000},
        {"ż": "żółw", "\n": "\u0001"},
        {"deep": [[[[[[[[[[{}]]]]]]]]]]},
        {},
    ]
    for attributes in attribute_sets:
        yield canonical(body(attributes=attributes))
        yield canonical(body(attributes=attributes, commitments={"name": GOOD}))
    # Whitespace and line breaks where JSON allows them.
    text_ = canonical(good).decode()
    for old, new in (
        ('"attributes":{}', '"attributes":{\n}'),
        ('"attributes":{}', '"attributes":\n{}'),
        ('"attributes":{}', '"attributes":{} '),
        ('"attributes":{}', '"attributes": {}'),
        ('"attributes":{}', '"attributes":{\r\n\t}'),
    ):
        yield text_.replace(old, new).encode()
    yield (text_ + "\n").encode()
    yield (text_ + " ").encode()
    yield ("\n" + text_).encode()
    yield (" " + text_).encode()
    # Group names and commitments around their bounds.
    for group in ("a" * 63, "a" * 64, "a" * 65, "a" * 200, "a_9", "A", "9a", "ż", "_a"):
        yield canonical(body(commitments={group: GOOD}))
    for value in (
        GOOD[:-1],
        GOOD + "=",
        "A" + GOOD,
        GOOD[1:],
        padding_bits_set(GOOD),
        GOOD.replace("=", "="),
        "",
        "=",
        "A" * 42 + "A=",
        "A" * 41 + "A=",
        "A" * 43 + "A=",
        "A" * 400 + "A=",
    ):
        yield canonical(body(commitments={"name": value}))
    many = {f"g{n}": commitment_of(n * 4) for n in range(60)}
    yield canonical(body(commitments=many))
    yield canonical(body(commitments={"a": GOOD, "b": GOOD}))
    twice = canonical(body(commitments={"a": GOOD})).decode()
    yield twice.replace(f'"a":"{GOOD}"', f'"a":"{GOOD}","a":"{GOOD}"').encode()
    yield twice.replace(f'"a":"{GOOD}"', f'"a":"{GOOD}",').encode()
    yield twice.replace(f'"a":"{GOOD}"', f'"a" :"{GOOD}"').encode()
    # Types and type versions around their bounds.
    for type_ in (
        "a" * 127,
        "a" * 128,
        "a" * 129,
        "a" * 300,
        "a.b-c_d",
        "1a",
        "aé",
        "",
    ):
        yield canonical(body(type=type_))
    for version in (
        1,
        9,
        10,
        999_999_999,
        1_000_000_000,
        10**30,
        0,
        -1,
        1.5,
        "1",
        True,
        None,
    ):
        yield canonical(body(type_version=version))
    raw = canonical(body()).decode()
    for old, new in (
        ('"type_version":1}', '"type_version":01}'),
        ('"type_version":1}', '"type_version":1 }'),
        ('"type_version":1}', '"type_version":1}\n'),
        ('"type_version":1}', '"type_version":1}}'),
        ('"type_version":1}', '"type_version":1'),
        ('"type_version":1}', '"type_version":\u0661}'),
    ):
        yield raw.replace(old, new).encode()
    # Declared times and ids.
    for declared_at in (
        "2026-02-30T10:00:00.000000Z",
        "2026-13-01T10:00:00.000000Z",
        "0000-01-01T00:00:00.000000Z",
        "2026-12-02T10:00:00.0000000Z",
        "2026-12-02T10:00:00.00000Z",
        "2026-12-02 10:00:00.000000Z",
        "2026-12-02T10:00:00.000000z",
        "\u0661\u0660\u0662\u0666-12-02T10:00:00.000000Z",
    ):
        yield canonical(body(declared_at=declared_at))
    ids = (str(uuid.uuid4()).upper(), "0" * 32, str(uuid.uuid4()) + "0", "\u0660" * 8)
    for id_ in ids:
        yield canonical(body(id=id_))
    # Missing, extra, repeated and reordered members.
    complete = body(commitments={"name": GOOD})
    for key in complete:
        yield canonical({k: v for k, v in complete.items() if k != key})
        yield encode({key: complete[key], **complete})
        yield encode({**complete, key: complete[key], "zz": 1})
    yield encode(dict(reversed(complete.items())))
    for cut in range(0, len(canonical(complete)), 7):
        yield canonical(complete)[:cut]
    yield from (b"", b"{}", b"null", b"[]", b'"x"', b"\xff", b"\xc3")


def mutations(seeds: list[bytes], count: int) -> Iterator[bytes]:
    """Random edits of the seeds: deletions, insertions, copies, swaps."""
    rng = random.Random(20261202)
    tokens = [
        '"',
        "\\",
        ",",
        ":",
        "{",
        "}",
        "[",
        "]",
        "\n",
        " ",
        "ż",
        "0",
        "=",
        "A",
        ',"commitments":{',
        ',"type":"x"',
        '"attributes":',
        '"a":1,',
        "\\u0022",
    ]
    for _ in range(count):
        value = rng.choice(seeds).decode()
        for _ in range(rng.randint(1, 3)):
            at = rng.randrange(len(value) + 1)
            kind = rng.randrange(4)
            if kind == 0 and value:
                value = value[:at] + value[at + 1 :]
            elif kind == 1:
                value = value[:at] + rng.choice(tokens) + value[at:]
            elif kind == 2:
                end = min(len(value), at + rng.randint(1, 40))
                value = value[:at] + value[at:end] + value[at:]
            else:
                other = rng.randrange(len(value) + 1)
                low, high = sorted((at, other))
                value = value[high:] + value[low:high] + value[:low]
        yield value.encode()


def member_mutations(count: int) -> Iterator[bytes]:
    """Bodies that stay JSON, with one member's name or value edited."""
    rng = random.Random(1202)
    edits = ["", "a", "A", "0", "9", "=", "+", "/", "-", ".", "_", " ", '"', "\\"]
    edits += ["\n", "ż", "}", "{", ":", ",", ',"commitments":{', "Z", "T"]

    def edit(value: str) -> str:
        at = rng.randrange(len(value) + 1)
        cut = rng.choice((0, 0, 1, 2))
        return value[:at] + rng.choice(edits) + value[at + cut :]

    for _ in range(count):
        members: dict[str, Any] = body(
            actor=rng.choice((None, "u1", 'a"b')),
            attributes=rng.choice(({}, {"n": 1}, {"commitments": {}})),
            commitments=rng.choice(({}, {"name": GOOD}, {"a": GOOD, "b": GOOD})),
        )
        key = rng.choice(list(members))
        value = members[key]
        if isinstance(value, str):
            members[key] = edit(value)
        elif isinstance(value, int):
            members[key] = rng.choice((value * 10, value * 10**9, -value, str(value)))
        elif isinstance(value, dict) and value and rng.randrange(2):
            name = rng.choice(list(value))
            if isinstance(value[name], str) and rng.randrange(2):
                value[name] = edit(value[name])
            else:
                value[edit(name)] = value.pop(name)
        else:
            members[edit(key)] = members.pop(key)
        if rng.randrange(4) == 0:
            names = list(members)
            rng.shuffle(names)
            members = {name: members[name] for name in names}
        yield encode(members, ensure_ascii=bool(rng.randrange(2)))


def corpus() -> list[bytes]:
    seeds = [canonical(body(commitments={"name": GOOD})), canonical(body())]
    found = [*fixture_bodies(), *vector_bodies(), *edge_bodies()]
    seeds += [b for b in found if len(b) < 2_000 and b.isascii()]
    edited = [*mutations(seeds, 1_000), *member_mutations(1_000)]
    return list(dict.fromkeys([*found, *edited]))


def outcome(conn: Connection, run: Callable[[], object]) -> Outcome:
    """What ``run`` gives in a savepoint: accepted, refused or an error."""
    savepoint = conn.begin_nested()
    try:
        accepted = run()
    except DBAPIError as error:
        message = str(error.orig).splitlines()[0]
        if "is not an entry body" in message:
            return ("refused",)
        return ("error", getattr(error.orig, "sqlstate", None) or "", message)
    finally:
        savepoint.rollback()
    return ("accepted",) if accepted else ("refused",)


def new_outcome(conn: Connection, tables: LedgerTables, raw: bytes) -> Outcome:
    """The append function's, refusals after its body check counted as passes."""

    def run() -> bool:
        call_append(conn, tables, [raw], function=APPEND_ENTRIES_FUNCTION)
        return True

    found = outcome(conn, run)
    if found[0] == "error" and any(part in found[2] for part in AFTER_THE_CHECK):
        return ("accepted",)
    return found


def old_outcome(conn: Connection, raw: bytes) -> Outcome:
    """The old check's."""

    def run() -> bool:
        return bool(
            conn.execute(
                text("SELECT pg_temp.old_body_check(:body)"), {"body": raw}
            ).scalar_one()
        )

    return outcome(conn, run)


def test_the_split_check_accepts_what_the_whole_pattern_did(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    bodies = corpus()
    seen: dict[Outcome, int] = {}
    with engine.connect() as conn:
        _pg.execute_ddl(conn, OLD_CHECK)
        for raw in bodies:
            old = old_outcome(conn, raw)
            new = new_outcome(conn, tables, raw)
            assert new == old, raw[:300]
            seen[old[:2]] = seen.get(old[:2], 0) + 1
        conn.rollback()
    # The corpus reaches every outcome, and both checks in earnest.
    assert seen[("accepted",)] > 100
    assert seen[("refused",)] > 300
    assert sum(n for o, n in seen.items() if o[0] == "error") > 100


def test_python_matches_the_layout_as_postgresql_does(engine: Engine) -> None:
    texts = []
    for raw in corpus():
        try:
            decoded = raw.decode()
        except UnicodeDecodeError:
            continue
        if "\x00" not in decoded:
            texts.append(decoded)
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT regexp_match(t, CAST(:pattern AS text)) "
                "FROM unnest(CAST(:texts AS text[])) WITH ORDINALITY AS u (t, i) "
                "ORDER BY i"
            ),
            {"pattern": BODY_PATTERN, "texts": texts},
        ).scalars()
        matched = 0
        for text_, groups in zip(texts, rows, strict=True):
            match = re.fullmatch(BODY_PATTERN, text_, re.DOTALL)
            assert (list(match.groups()) if match else None) == groups, text_[:300]
            matched += match is not None
    assert matched > 100
