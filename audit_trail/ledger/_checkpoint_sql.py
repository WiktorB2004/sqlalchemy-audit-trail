"""The SQL of the record-checkpoint function, as a template.

``_migrations`` renders it with the markers it fills for every ledger
function. The function takes the body of the ``ledger.checkpoint`` entry,
whose ``attributes`` are ``{"note": <signed note>}``, and reads the head
from the note text itself, so the entry always holds the note it checked.

It cannot check signatures; ``record_checkpoint`` does before it calls the
function, and ``verify`` does after. What it checks, under the chain's
lock, after restore detection:

1. the body is a ``ledger.checkpoint`` entry with no commitments whose
   attributes are only the note;
2. the note reads as ``LedgerCheckpoint.from_note`` reads it (see "The
   note" below): an origin ``<host origin>/<chain>/i<n>``, a size in
   decimal, a root of 32 bytes in canonical base64, an optional journal
   line, extension lines and signature lines, each in its form;
3. the same note is not recorded already after the size it names; if it
   is, that entry is returned, with ``created`` false, and nothing is
   appended;
4. the size is at most the chain's;
5. ``n`` is the chain's incarnation, and the entry at the size is in it:
   a head from before an incarnation started is refused;
6. the root is the root of the tree of that size, folded from the stored
   nodes of its frontier.

Then it appends the entry through ``audit_ledger_append_entries``.

The note
--------

``verify`` fails a ``ledger.checkpoint`` entry whose note
``LedgerCheckpoint.from_note`` refuses, and ``prepare_checkpoint`` refuses
to run while the chain has a failure, so a note the function let through
and the reader refused would stop checkpoints for good. The function
therefore refuses every note the reader refuses, by the same rules:

- the note ends in a newline and has no control character but newline;
  after its last blank line come 1 to ``MAX_SIGNATURES`` signature lines,
  each an em dash, a space, a key name without ``+`` or white space, a
  space and canonical base64 of more than 4 bytes;
- the origin's host part is 1 to ``MAX_ORIGIN_LENGTH`` printable ASCII
  characters without space or ``+``, not ending in ``/``;
- a fourth line starting with ``sqlalchemy-audit-trail/`` (after case
  folding) is the journal line: ``JOURNAL_CONTEXT``, a space and the
  canonical base64 of 32 bytes;
- every other line is an extension line (``check_extension``): not
  empty, not only white space, at most ``MAX_EXTENSION_LENGTH`` bytes, no
  control, format, surrogate, private-use or unassigned code point, line
  or paragraph separator, or invisible letter, and not starting with
  ``sqlalchemy-audit-trail/`` after case folding.

SQL has no Unicode categories or case folding, so the character classes
and the folding of the prefix are computed here, from the ``unicodedata``
of the Python that renders the function, and written into it as
constants. A code point that Python assigned later than the one that ran
``create_ledger_tables`` is refused by the function as unassigned; running
it again with the newer Python updates the classes.
"""

from __future__ import annotations

import functools
import unicodedata

from audit_trail.integrity._checkpoint import (
    _REFUSED,
    INVISIBLE_LETTERS,
    MAX_EXTENSION_LENGTH,
    RESERVED_PREFIX,
)
from audit_trail.integrity._note import DASH, MAX_SIGNATURES
from audit_trail.ledger._checkpoint import MAX_ORIGIN_LENGTH
from audit_trail.ledger._journal import JOURNAL_CONTEXT

_SURROGATES = range(0xD800, 0xE000)

# Canonical base64: whole quads, then a last group whose padding bits are 0.
_QUAD = "[A-Za-z0-9+/]{4}"
_TWO_BYTES = "[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]="
_ONE_BYTE = "[A-Za-z0-9+/][AQgw]=="


def _escape(code: int) -> str:
    """A code point as a PostgreSQL regular expression escape."""
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def _ranges(codes: list[int]) -> str:
    """The inside of a bracket expression matching exactly ``codes``."""
    parts: list[str] = []
    start = previous = None
    for code in [*sorted(codes), None]:
        if code is not None and previous is not None and code == previous + 1:
            previous = code
            continue
        if start is not None and previous is not None:
            parts.append(
                _escape(start)
                if start == previous
                else f"{_escape(start)}-{_escape(previous)}"
            )
        start = previous = code
    return "".join(parts)


def _overlaps_prefix(folded: str) -> bool:
    """Whether a multi-character folding could make up part of the prefix."""
    return any(
        RESERVED_PREFIX[i:].startswith(folded) or folded.startswith(RESERVED_PREFIX[i:])
        for i in range(len(RESERVED_PREFIX))
    )


@functools.cache
def note_markers() -> dict[str, str]:
    """The constants the function's checks of the note are written with."""
    refused: list[int] = []
    space: list[int] = []
    fold_from: list[str] = []
    fold_to: list[str] = []
    # Every code point PostgreSQL text can hold: no NUL, no surrogate.
    for code in range(1, 0x110000):
        if code in _SURROGATES:
            continue
        char = chr(code)
        if unicodedata.category(char) in _REFUSED or char in INVISIBLE_LETTERS:
            refused.append(code)
        if char.isspace():
            space.append(code)
        # The prefix is ASCII: a code point that folds to one ASCII letter is
        # translated before lower(); one that folds to several characters
        # cannot make up the prefix, which this checks.
        folded = char.casefold()
        if code > 0x7F and folded != char:
            if len(folded) == 1 and folded.isascii():
                fold_from.append(char)
                fold_to.append(folded)
            elif len(folded) > 1 and _overlaps_prefix(folded):  # pragma: no cover
                raise AssertionError(f"{char!r} folds to a part of the prefix")
    base64 = f"(?:(?:{_QUAD}){{2,}}(?:{_TWO_BYTES}|{_ONE_BYTE})?|{_QUAD}{_TWO_BYTES})"
    return {
        "note_refused": _ranges(refused),
        "note_space": _ranges(space),
        "note_fold_from": "".join(fold_from),
        "note_fold_to": "".join(fold_to),
        "note_prefix": RESERVED_PREFIX,
        "note_prefix_length": str(len(RESERVED_PREFIX)),
        "note_signature": f"^{DASH} [^+{_ranges(space)}]+ {base64}$",
        "note_max_signatures": str(MAX_SIGNATURES),
        "note_max_extension": str(MAX_EXTENSION_LENGTH),
        "note_max_origin": str(MAX_ORIGIN_LENGTH),
        "journal_context_length": str(len(JOURNAL_CONTEXT)),
    }


# Fills: fn, head, definer, state, entry, node, append_entries,
# detect_restore, checkpoint, and the markers of note_markers().
RECORD_CHECKPOINT = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_body bytea)
RETURNS TABLE (@head@, created boolean)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_body jsonb := convert_from(p_body, 'UTF8')::jsonb;
    v_note text;
    v_split integer;
    v_text text;
    v_signatures text[] := '{}'::text[];
    v_lines text[];
    v_origin text[];
    v_named integer;
    v_size bigint;
    v_claimed bytea;
    v_incarnation integer;
    v_current bigint;
    v_head_incarnation integer;
    v_frontier bytea[] := '{}'::bytea[];
    v_start bigint := 0;
    v_hash bytea;
    v_root bytea;
    v_level integer;
    v_j integer;
BEGIN
    IF coalesce(
        jsonb_typeof(v_body) <> 'object'
        OR v_body ->> 'type' <> '@checkpoint@'
        OR v_body -> 'commitments' <> '{}'::jsonb
        OR jsonb_typeof(v_body -> 'attributes') <> 'object'
        OR (SELECT count(*) FROM jsonb_object_keys(v_body -> 'attributes')) <> 1
        OR jsonb_typeof(v_body -> 'attributes' -> 'note') <> 'string',
        true
    ) THEN
        RAISE EXCEPTION 'ledger: not a @checkpoint@ entry holding a note'
            USING ERRCODE = '22023';
    END IF;
    v_note := v_body -> 'attributes' ->> 'note';
    -- The note as parse_note splits it: the text up to its last blank line,
    -- and the signature lines after it.
    v_split := strpos(reverse(v_note), E'\\n\\n');
    IF v_split = 0 THEN
        v_text := v_note;
    ELSE
        v_text := left(v_note, length(v_note) - v_split);
        v_signatures := string_to_array(
            left(substr(v_note, length(v_note) - v_split + 2), -1), E'\\n'
        );
    END IF;
    v_lines := string_to_array(left(v_text, -1), E'\\n');
    -- The origin ends in /<chain>/i<incarnation>; the chain holds no "/".
    v_origin := regexp_match(v_lines[1], '^([!-*,-~]+)/([^/]+)/i([1-9][0-9]{0,9})$');
    IF coalesce(
        right(v_note, 1) <> E'\\n'
        OR v_note ~ '[\\u0001-\\u0009\\u000b-\\u001f]'
        OR (
            v_split > 0
            AND cardinality(v_signatures) NOT BETWEEN 1 AND @note_max_signatures@
        )
        OR EXISTS (
            SELECT
            FROM unnest(v_signatures) AS s (line)
            WHERE s.line !~ '@note_signature@'
        )
        OR cardinality(v_lines) < 3
        OR char_length(v_origin[1]) > @note_max_origin@
        OR right(v_origin[1], 1) = '/'
        OR v_origin[2] <> p_chain
        OR v_origin[3]::bigint > 2147483647
        OR v_lines[2] !~ '^[1-9][0-9]{0,17}$'
        OR v_lines[3] !~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'
        OR EXISTS (
            SELECT
            FROM unnest(v_lines[4:]) WITH ORDINALITY AS l (line, n)
            WHERE CASE
                -- A fourth line with the package's prefix is the journal line.
                WHEN l.n = 1 AND lower(
                    translate(
                        left(l.line, @note_prefix_length@),
                        '@note_fold_from@', '@note_fold_to@'
                    ) COLLATE "C"
                ) = '@note_prefix@'
                THEN left(l.line, @journal_context_length@ + 1)
                        <> '@journal_context@ '
                    OR substr(l.line, @journal_context_length@ + 2)
                        !~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'
                -- Any other is an extension line.
                ELSE l.line = ''
                    OR octet_length(l.line) > @note_max_extension@
                    OR l.line ~ '[@note_refused@]'
                    OR l.line ~ '^[@note_space@]+$'
                    OR lower(
                        translate(
                            left(l.line, @note_prefix_length@),
                            '@note_fold_from@', '@note_fold_to@'
                        ) COLLATE "C"
                    ) = '@note_prefix@'
            END
        ),
        true
    ) THEN
        RAISE EXCEPTION 'ledger: the note is not a checkpoint of chain %', p_chain
            USING ERRCODE = '22023';
    END IF;
    v_named := v_origin[3]::integer;
    v_size := v_lines[2]::bigint;
    v_claimed := decode(v_lines[3], 'base64');

    -- A restore detected now starts its incarnation first.
    PERFORM @detect_restore@(p_chain);
    SELECT s.incarnation, s.size INTO v_incarnation, v_current
    FROM @state@ AS s
    WHERE s.chain = p_chain
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is no chain named %', p_chain
            USING ERRCODE = 'P0002';
    END IF;

    -- The same note recorded already: under the lock, so a concurrent call
    -- with the same note waits here and then finds the first one's entry.
    SELECT e.incarnation, e.seq, e.leaf_hash
    INTO incarnation, seq, leaf_hash
    FROM @entry@ AS e
    WHERE e.chain = p_chain
        AND e.seq > v_size
        AND e.type = '@checkpoint@'
        AND e.attributes ->> 'note' = v_note
    ORDER BY e.seq
    LIMIT 1;
    IF FOUND THEN
        size := NULL;
        root := NULL;
        created := false;
        RETURN NEXT;
        RETURN;
    END IF;

    IF v_size > v_current THEN
        RAISE EXCEPTION 'ledger: the checkpoint names size %, above the chain''s %',
            v_size, v_current
            USING ERRCODE = '55000';
    END IF;
    SELECT e.incarnation INTO v_head_incarnation
    FROM @entry@ AS e
    WHERE e.chain = p_chain AND e.seq = v_size;
    IF v_named <> v_incarnation OR v_head_incarnation IS DISTINCT FROM v_incarnation
    THEN
        RAISE EXCEPTION 'ledger: the checkpoint names incarnation % at size %; the '
            'chain is in incarnation %, which a head from before it started cannot '
            'name', v_named, v_size, v_incarnation
            USING ERRCODE = '55000';
    END IF;

    -- The root of the tree of v_size: one stored node per set bit of the
    -- size, largest first, then folded from the right.
    FOR v_level IN REVERSE 62 .. 0 LOOP
        IF (v_size >> v_level) & 1 = 1 THEN
            v_hash := NULL;
            IF v_level = 0 THEN
                SELECT e.leaf_hash INTO v_hash
                FROM @entry@ AS e
                WHERE e.chain = p_chain AND e.seq = v_start + 1;
            ELSE
                SELECT n.hash INTO v_hash
                FROM @node@ AS n
                WHERE n.chain = p_chain
                    AND n.level = v_level
                    AND n.index = v_start >> v_level;
            END IF;
            IF v_hash IS NULL THEN
                RAISE EXCEPTION 'ledger: chain % has no stored node (%, %)',
                    p_chain, v_level, v_start >> v_level
                    USING ERRCODE = '55000';
            END IF;
            v_frontier := v_frontier || v_hash;
            v_start := v_start + (1::bigint << v_level);
        END IF;
    END LOOP;
    v_root := v_frontier[cardinality(v_frontier)];
    FOR v_j IN REVERSE cardinality(v_frontier) - 1 .. 1 LOOP
        v_root := sha256(decode('01', 'hex') || v_frontier[v_j] || v_root);
    END LOOP;
    IF v_root <> v_claimed THEN
        RAISE EXCEPTION 'ledger: the checkpoint''s root is not the root of chain % '
            'at size %', p_chain, v_size
            USING ERRCODE = '55000';
    END IF;

    RETURN QUERY
    SELECT a.*, true
    FROM @append_entries@(
        p_chain, ARRAY[p_body], '{}'::integer[], '{}'::text[], '{}'::bytea[],
        '{}'::bytea[]
    ) AS a;
END
$ledger$
"""
