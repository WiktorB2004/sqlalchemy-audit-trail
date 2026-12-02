"""The SQL of the record-restore function, as a template.

``_migrations`` renders it with the markers it fills for every ledger
function. ``record_restore`` (``_restore``) checks the checkpoint's
signatures, the journal against the checkpoint and the consistency proofs
in Python, then calls it. It cannot check signatures; what it checks, under
the chain's lock, after restore detection:

1. the note starts with an origin ending ``/<chain>/i<n>``, a size and a
   root, as the record-checkpoint function reads them; a journal given must
   hash to the commitment of the note's journal line, and name the chain
   and the note's size;
2. the same note is not explained already: a ``ledger.restored`` holding it
   in the current incarnation is returned, with ``created`` false, and
   nothing is appended or erased;
3. the restored size: the current incarnation, when an append started it
   (``ledger.incarnation_started``) and it holds no ``ledger.restored``
   yet, is the one this restore explains, also when a
   ``ledger.maintenance`` entry explains it already, and the restored size
   is the ``seq`` before its first entry; otherwise the function starts a
   new incarnation itself and the restored size is the one given, or the
   chain's size;
4. ``n`` is below the incarnation explained: the checkpoint is of the
   history from before the restore;
5. the proven-shared prefix: a checkpoint at or below the restored size
   must have the root of the stored tree of its size, and is proven
   whole; one above it is proven up to the size given, at most the
   restored size, whose root must be the stored tree's, and the proof
   steps must end at the note's size and root;
6. a checkpoint at or below the restored size with a journal line must
   commit to the journal of the chain's receipts up to its size, built here
   in its canonical form; so a journal given with it erases nothing the
   chain does not show erased already;
7. every erasure of the journal whose target is in the proven prefix names
   the entry stored at its ``seq`` (id and incarnation), not of a package
   type; those whose target still has payload and no receipt are erased
   again.

Then it appends ``ledger.restored``, carrying the journal when the
checkpoint is above the restored size, and one ``ledger.erased`` receipt per
erasure applied again, marked with the ``reapplies`` attribute, in one call
of ``audit_ledger_append_entries``, so they are consecutive.
"""

from __future__ import annotations

# Fills: fn, head, definer, state, entry, payload, node, append_entries,
# detect_restore, package_body, restored, erased, incarnation_started,
# journal_context, proof_pattern, reason_code_pattern, reserved_prefix,
# reserved_length, uuid_pattern.
RECORD_RESTORE = """
CREATE OR REPLACE FUNCTION @fn@(
    p_chain text,
    p_note text,
    p_journal text,
    p_restored_size bigint,
    p_proven_size bigint,
    p_proven_root bytea,
    p_proof text,
    p_actor text
)
RETURNS TABLE (@head@, created boolean)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_lines text[];
    v_origin text[];
    v_named integer;
    v_size bigint;
    v_claimed bytea;
    v_commitment bytea;
    v_journal jsonb;
    v_incarnation integer;
    v_current bigint;
    v_start bigint;
    v_start_type text;
    v_explained integer;
    v_starts boolean;
    v_restored bigint;
    v_proven bigint := 0;
    v_proven_root bytea;
    v_proof text := '[]';
    v_lost text := 'null';
    v_carried text := 'null';
    v_held text;
    v_last bigint;
    v_step record;
    v_frontier bytea[] := '{}'::bytea[];
    v_offset bigint := 0;
    v_hash bytea;
    v_root bytea;
    v_level integer;
    v_j integer;
    v_item record;
    v_found record;
    v_erased text[];
    v_reapply jsonb := '[]'::jsonb;
    v_type text;
    v_actor text := coalesce(to_json(p_actor)::text, 'null');
    v_attributes text;
    v_time timestamptz;
    v_bodies bytea[];
BEGIN
    v_lines := string_to_array(p_note, E'\\n');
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
    IF v_lines[4] ~ '^@journal_context@ [A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$' THEN
        v_commitment := decode(split_part(v_lines[4], ' ', 2), 'base64');
    END IF;

    IF p_journal IS NOT NULL THEN
        IF v_commitment IS NULL THEN
            RAISE EXCEPTION 'ledger: the checkpoint commits to no journal'
                USING ERRCODE = '55000';
        END IF;
        IF sha256(
            convert_to('@journal_context@', 'UTF8') || decode('00', 'hex')
            || convert_to(p_journal, 'UTF8')
        ) <> v_commitment THEN
            RAISE EXCEPTION 'ledger: the journal is not the one the checkpoint '
                'commits to'
                USING ERRCODE = '55000';
        END IF;
        v_journal := p_journal::jsonb;
        IF coalesce(
            v_journal ->> 'chain' <> p_chain
            OR (v_journal ->> 'size')::bigint <> v_size
            OR jsonb_typeof(v_journal -> 'erasures') <> 'array',
            true
        ) THEN
            RAISE EXCEPTION 'ledger: the journal is not of chain % at size %',
                p_chain, v_size
                USING ERRCODE = '22023';
        END IF;
    END IF;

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

    -- The same note explained this incarnation already: under the lock, so
    -- a concurrent call with the same note waits here and then finds it.
    SELECT e.incarnation, e.seq, e.leaf_hash
    INTO incarnation, seq, leaf_hash
    FROM @entry@ AS e
    WHERE e.chain = p_chain
        AND e.incarnation = v_incarnation
        AND e.type = '@restored@'
        AND e.attributes ->> 'checkpoint' = p_note
    ORDER BY e.seq
    LIMIT 1;
    IF FOUND THEN
        size := NULL;
        root := NULL;
        created := false;
        RETURN NEXT;
        RETURN;
    END IF;

    -- The incarnation this restore explains, and the size it restored.
    SELECT e.seq, e.type INTO v_start, v_start_type
    FROM @entry@ AS e
    WHERE e.chain = p_chain AND e.incarnation = v_incarnation
    ORDER BY e.seq
    LIMIT 1;
    IF v_start_type = '@incarnation_started@' AND v_start > 1 AND NOT EXISTS (
        SELECT
        FROM @entry@ AS e
        WHERE e.chain = p_chain
            AND e.incarnation = v_incarnation
            AND e.type = '@restored@'
    ) THEN
        v_restored := v_start - 1;
        v_explained := v_incarnation;
        v_starts := false;
        IF p_restored_size IS DISTINCT FROM NULL
            AND p_restored_size <> v_restored
        THEN
            RAISE EXCEPTION 'ledger: the restore was detected at seq %, so the '
                'restored size is %, not %', v_start, v_restored, p_restored_size
                USING ERRCODE = '55000';
        END IF;
    ELSE
        v_restored := coalesce(p_restored_size, v_current);
        v_explained := v_incarnation + 1;
        v_starts := true;
        IF v_restored < 1 OR v_restored > v_current THEN
            RAISE EXCEPTION 'ledger: a restored size of % is not in [1, %]',
                v_restored, v_current
                USING ERRCODE = '55000';
        END IF;
    END IF;
    IF v_named >= v_explained THEN
        RAISE EXCEPTION 'ledger: the checkpoint names incarnation %, not one from '
            'before the restore that incarnation % explains', v_named, v_explained
            USING ERRCODE = '55000';
    END IF;

    -- The proven-shared prefix.
    IF v_size <= v_restored THEN
        -- The chain still holds the checkpoint's size: its stored tree of
        -- that size must be the checkpoint's, in the incarnation it names.
        IF NOT EXISTS (
            SELECT
            FROM @entry@ AS e
            WHERE e.chain = p_chain AND e.seq = v_size AND e.incarnation = v_named
        ) THEN
            RAISE EXCEPTION 'ledger: the entry at the checkpoint''s size % is not '
                'in incarnation %', v_size, v_named
                USING ERRCODE = '55000';
        END IF;
        v_proven := v_size;
        v_proven_root := v_claimed;
    ELSE
        v_lost := format('[%s,%s]', v_restored + 1, v_size);
        -- The receipts of the lost range are gone: the entry carries the
        -- journal, for verify to check the re-applied receipts against.
        v_carried := coalesce(to_json(p_journal)::text, 'null');
        v_proven := coalesce(p_proven_size, 0);
        IF v_proven < 0 OR v_proven > v_restored THEN
            RAISE EXCEPTION 'ledger: a proven size of % is not in [0, %], the '
                'restored size; if the restore went below where the proof '
                'starts, pass the proof steps of older kits through proof=',
                v_proven, v_restored
                USING ERRCODE = '55000';
        END IF;
        IF v_proven > 0 THEN
            IF coalesce(
                octet_length(p_proven_root) <> 32
                OR p_proof !~ '@proof_pattern@',
                true
            ) THEN
                RAISE EXCEPTION 'ledger: not a proven root and proof'
                    USING ERRCODE = '22023';
            END IF;
            -- Steps up from the proven size, the last at the note's head.
            v_last := v_proven;
            FOR v_step IN
                SELECT x.value, x.ordinality
                FROM jsonb_array_elements(p_proof::jsonb) WITH ORDINALITY AS x
                ORDER BY x.ordinality
            LOOP
                IF (v_step.value ->> 'size')::bigint <= v_last THEN
                    RAISE EXCEPTION 'ledger: the proof''s sizes do not go up'
                        USING ERRCODE = '22023';
                END IF;
                v_last := (v_step.value ->> 'size')::bigint;
                v_root := decode(v_step.value ->> 'root', 'base64');
            END LOOP;
            IF v_last <> v_size OR v_root IS DISTINCT FROM v_claimed THEN
                RAISE EXCEPTION 'ledger: the proof does not end at the '
                    'checkpoint''s head'
                    USING ERRCODE = '22023';
            END IF;
            v_proven_root := p_proven_root;
            v_proof := p_proof;
        END IF;
    END IF;

    -- The root of the stored tree of the proven size: one stored node per
    -- set bit of the size, largest first, then folded from the right.
    IF v_proven > 0 THEN
        FOR v_level IN REVERSE 62 .. 0 LOOP
            IF (v_proven >> v_level) & 1 = 1 THEN
                v_hash := NULL;
                IF v_level = 0 THEN
                    SELECT e.leaf_hash INTO v_hash
                    FROM @entry@ AS e
                    WHERE e.chain = p_chain AND e.seq = v_offset + 1;
                ELSE
                    SELECT n.hash INTO v_hash
                    FROM @node@ AS n
                    WHERE n.chain = p_chain
                        AND n.level = v_level
                        AND n.index = v_offset >> v_level;
                END IF;
                IF v_hash IS NULL THEN
                    RAISE EXCEPTION 'ledger: chain % has no stored node (%, %)',
                        p_chain, v_level, v_offset >> v_level
                        USING ERRCODE = '55000';
                END IF;
                v_frontier := v_frontier || v_hash;
                v_offset := v_offset + (1::bigint << v_level);
            END IF;
        END LOOP;
        v_root := v_frontier[cardinality(v_frontier)];
        FOR v_j IN REVERSE cardinality(v_frontier) - 1 .. 1 LOOP
            v_root := sha256(decode('01', 'hex') || v_frontier[v_j] || v_root);
        END LOOP;
        IF v_root <> v_proven_root AND v_size <= v_restored AND v_starts THEN
            RAISE EXCEPTION 'ledger: the root of chain % at size % is not the '
                'checkpoint''s. The restore may not have been detected: if '
                'entries were appended after it, pass restored_size, the size '
                'the restore brought the chain back to', p_chain, v_proven
                USING ERRCODE = '55000';
        ELSIF v_root <> v_proven_root THEN
            RAISE EXCEPTION 'ledger: the root of chain % at size % is not the '
                'proven one', p_chain, v_proven
                USING ERRCODE = '55000';
        END IF;
    END IF;

    -- At or below the restored size the chain holds every receipt up to the
    -- checkpoint's size: the journal line must commit to the journal of
    -- them, written as the canonical JSON of a ledger journal.
    IF v_size <= v_restored AND v_commitment IS NOT NULL THEN
        SELECT format(
            '{"chain":%s,"erasures":[%s],"size":%s,"v":1}',
            to_json(p_chain)::text,
            coalesce(string_agg(format(
                '{"entry_id":"%s","incarnation":%s,"reason_code":%s,'
                '"receipt":%s,"receipt_id":"%s","seq":%s}',
                e.attributes ->> 'entry_id',
                e.attributes ->> 'incarnation',
                to_json(e.attributes ->> 'reason_code')::text,
                e.seq,
                e.entry_id,
                e.attributes ->> 'seq'
            ), ',' ORDER BY e.seq), ''),
            v_size
        )
        INTO v_held
        FROM @entry@ AS e
        WHERE e.chain = p_chain
            AND e.type = '@erased@'
            AND e.seq <= v_size
            AND (e.attributes - 'reapplies')
                ?& ARRAY['entry_id', 'incarnation', 'reason_code', 'seq']
            AND (SELECT count(*) FROM jsonb_object_keys(e.attributes)) = CASE
                WHEN e.attributes ? 'reapplies' THEN 5 ELSE 4
            END
            AND e.attributes ->> 'entry_id' ~ '^@uuid_pattern@$'
            AND e.attributes ->> 'incarnation' ~ '^-?(0|[1-9][0-9]*)$'
            AND e.attributes ->> 'seq' ~ '^-?(0|[1-9][0-9]*)$'
            AND jsonb_typeof(e.attributes -> 'incarnation') = 'number'
            AND jsonb_typeof(e.attributes -> 'seq') = 'number'
            AND jsonb_typeof(e.attributes -> 'reason_code') = 'string';
        IF sha256(
            convert_to('@journal_context@', 'UTF8') || decode('00', 'hex')
            || convert_to(v_held, 'UTF8')
        ) <> v_commitment THEN
            RAISE EXCEPTION 'ledger: the checkpoint commits to another journal '
                'than the chain''s receipts up to its size %', v_size
                USING ERRCODE = '55000';
        END IF;
    END IF;

    -- The erasures to apply again: only targets in the proven prefix.
    IF v_journal IS NOT NULL THEN
        SELECT coalesce(array_agg(e.attributes ->> 'entry_id'), '{}'::text[])
        INTO v_erased
        FROM @entry@ AS e
        WHERE e.chain = p_chain AND e.type = '@erased@';
        FOR v_item IN
            SELECT *
            FROM jsonb_to_recordset(v_journal -> 'erasures') AS x (
                entry_id text, incarnation integer, reason_code text,
                receipt bigint, receipt_id text, seq bigint
            )
            ORDER BY x.receipt
        LOOP
            IF coalesce(v_item.seq > v_proven OR v_item.seq < 1, true) THEN
                CONTINUE;
            END IF;
            IF coalesce(
                v_item.entry_id !~ '^@uuid_pattern@$'
                OR v_item.receipt_id !~ '^@uuid_pattern@$'
                OR v_item.reason_code !~ '@reason_code_pattern@'
                OR lower(left(v_item.reason_code, @reserved_length@))
                    = '@reserved_prefix@',
                true
            ) THEN
                RAISE EXCEPTION 'ledger: the journal holds a malformed erasure'
                    USING ERRCODE = '22023';
            END IF;
            SELECT e.entry_id, e.incarnation, e.type INTO v_found
            FROM @entry@ AS e
            WHERE e.chain = p_chain AND e.seq = v_item.seq;
            IF NOT FOUND
                OR v_found.entry_id::text <> v_item.entry_id
                OR v_found.incarnation <> v_item.incarnation
            THEN
                RAISE EXCEPTION 'ledger: the journal names entry % at seq %, which '
                    'the proven prefix does not hold', v_item.entry_id, v_item.seq
                    USING ERRCODE = '55000';
            END IF;
            IF lower(v_found.type) LIKE '@reserved_prefix@%' THEN
                RAISE EXCEPTION 'ledger: the journal erases the package''s entry %',
                    v_item.entry_id
                    USING ERRCODE = '55000';
            END IF;
            -- Erased already: a receipt names it, or it has no payload left.
            IF v_item.entry_id = ANY (v_erased) OR NOT EXISTS (
                SELECT FROM @payload@ AS p
                WHERE p.chain = p_chain AND p.seq = v_item.seq
            ) THEN
                CONTINUE;
            END IF;
            v_erased := v_erased || v_item.entry_id;
            v_reapply := v_reapply || jsonb_build_array(to_jsonb(v_item));
        END LOOP;
    END IF;

    IF v_starts THEN
        -- Detection was off or missed the restore: this entry starts the
        -- incarnation it explains.
        UPDATE @state@ AS s SET incarnation = v_explained WHERE s.chain = p_chain;
    END IF;

    -- Canonical JSON: keys sorted, no whitespace.
    v_type := '@restored@';
    v_attributes := format(
        '{"checkpoint":%s,"incarnation":%s,"journal":%s,"lost":%s,"proof":%s,'
        '"proven":%s,"reapplied":%s,"restored_size":%s}',
        to_json(p_note)::text,
        v_explained,
        v_carried,
        v_lost,
        v_proof,
        CASE
            WHEN v_proven = 0 THEN 'null'
            ELSE format(
                '{"root":"%s","size":%s}', encode(v_proven_root, 'base64'), v_proven
            )
        END,
        jsonb_array_length(v_reapply),
        v_restored
    );
    v_time := clock_timestamp();
    v_bodies := ARRAY[@package_body@];
    v_type := '@erased@';
    FOR v_item IN
        SELECT *
        FROM jsonb_to_recordset(v_reapply) AS x (
            entry_id text, incarnation integer, reason_code text, receipt bigint,
            receipt_id text, seq bigint
        )
        ORDER BY x.receipt
    LOOP
        DELETE FROM @payload@ AS p WHERE p.chain = p_chain AND p.seq = v_item.seq;
        v_attributes := format(
            '{"entry_id":"%s","incarnation":%s,"reapplies":"%s","reason_code":%s,'
            '"seq":%s}',
            v_item.entry_id,
            v_item.incarnation,
            v_item.receipt_id,
            to_json(v_item.reason_code)::text,
            v_item.seq
        );
        v_bodies := v_bodies || @package_body@;
    END LOOP;

    RETURN QUERY
    SELECT a.*, true
    FROM @append_entries@(
        p_chain, v_bodies, '{}'::integer[], '{}'::text[], '{}'::bytea[],
        '{}'::bytea[]
    ) AS a;
END
$ledger$
"""
