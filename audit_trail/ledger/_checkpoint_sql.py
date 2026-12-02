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
2. the note text starts with an origin ending ``/<chain>/i<n>``, a size in
   decimal and a root of 32 bytes in canonical base64;
3. the same note is not recorded already after the size it names; if it
   is, that entry is returned, with ``created`` false, and nothing is
   appended;
4. the size is at most the chain's;
5. ``n`` is the chain's incarnation, and the entry at the size is in it:
   a head from before an incarnation started is refused;
6. the root is the root of the tree of that size, folded from the stored
   nodes of its frontier.

Then it appends the entry through ``audit_ledger_append_entries``.
"""

from __future__ import annotations

# Fills: fn, head, definer, state, entry, node, append_entries,
# detect_restore, checkpoint.
RECORD_CHECKPOINT = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_body bytea)
RETURNS TABLE (@head@, created boolean)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_body jsonb := convert_from(p_body, 'UTF8')::jsonb;
    v_note text;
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
    v_lines := string_to_array(v_note, E'\\n');
    -- The origin ends in /<chain>/i<incarnation>; the chain holds no "/".
    v_origin := regexp_match(v_lines[1], '^(.+)/([^/]+)/i([1-9][0-9]{0,9})$');
    IF coalesce(
        cardinality(v_lines) < 4
        OR v_origin[2] <> p_chain
        OR v_origin[3]::bigint > 2147483647
        OR v_lines[2] !~ '^[1-9][0-9]{0,17}$'
        OR v_lines[3] !~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$',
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
