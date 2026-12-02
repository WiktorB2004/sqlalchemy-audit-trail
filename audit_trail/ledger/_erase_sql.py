"""The SQL of the erase and change-config functions, as templates.

``_migrations`` renders them with the markers it fills for every ledger
function. Both lock the chain's state row before they read the config, as
the append function does, so an erasure and a config change are ordered
with the appends.

The precondition
----------------

A chain's config may name a precondition function, ``name`` or
``schema.name`` (``PRECONDITION_PATTERN``); a bare name is looked up in the
ledger's schema. The name is never pasted into SQL: the erase function
splits it into its parts, quotes each with ``format('%I')``, resolves the
exact signature ``(text, uuid, text)`` with ``to_regprocedure``, and calls
it with the chain, the entry id and the reason code as bound parameters.
The parts are taken as written, as quoted identifiers are, so a name with
capitals must match the function's name in those capitals.

The function must return ``boolean``, not a set, and be owned by the
ledger owner. It is called from inside the erase function, so a ``SECURITY
INVOKER`` function runs as the ledger owner: one another role owns could be
changed by that role to run anything as the owner. Accepting another role's
``SECURITY DEFINER`` function would not close that, since its owner could
make it an invoker function between the check and the call.

It must also set its own ``search_path``, ending in ``pg_temp`` (``SET
search_path = pg_catalog, pg_temp``, say). The caller's temporary schema is
searched first for tables unless the path lists it, so a function with
``SET search_path = audit``, or none, reading an unqualified ``legal_hold``
would read a temporary table the eraser made under that name. The rule is
read from the function's ``proconfig``: the setting's last name must be
``pg_temp``. The create and change-config functions refuse a precondition
whose function exists and breaks the rule; the erase function checks it
again at every call, since the function can be created or replaced later.
Anything but ``true`` refuses the erasure.
"""

from __future__ import annotations

# Fills: fn, head, definer, state, entry, payload, config, append_entries,
# schema_literal, erased, precondition_path_ok, precondition_path_message.
ERASE = """
CREATE OR REPLACE FUNCTION @fn@(
    p_chain text,
    p_entry_id uuid,
    p_reason text,
    p_body bytea
)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_body jsonb := convert_from(p_body, 'UTF8')::jsonb;
    v_reason_codes text[];
    v_protected_types text[];
    v_precondition text;
    v_seq bigint;
    v_incarnation integer;
    v_type text;
    v_commitments integer;
    v_parts text[];
    v_schema text;
    v_function text;
    v_proc regprocedure;
    v_allowed boolean;
BEGIN
    -- The chain's lock, before the config is read: a config change waits
    -- here too, so the erasure runs under the config it checks.
    PERFORM FROM @state@ AS s WHERE s.chain = p_chain FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is no chain named %', p_chain
            USING ERRCODE = 'P0002';
    END IF;
    SELECT c.reason_codes, c.protected_types, c.precondition
    INTO v_reason_codes, v_protected_types, v_precondition
    FROM @config@ AS c
    WHERE c.chain = p_chain;

    IF coalesce(NOT (p_reason = ANY (v_reason_codes)), true) THEN
        RAISE EXCEPTION 'ledger: % is not a reason code of chain %', p_reason, p_chain
            USING ERRCODE = '55000';
    END IF;

    SELECT e.seq, e.incarnation, e.type, (
        SELECT count(*)
        FROM jsonb_object_keys(convert_from(e.body, 'UTF8')::jsonb -> 'commitments')
    )::integer
    INTO v_seq, v_incarnation, v_type, v_commitments
    FROM @entry@ AS e
    WHERE e.chain = p_chain AND e.entry_id = p_entry_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: chain % has no entry %', p_chain, p_entry_id
            USING ERRCODE = 'P0002';
    END IF;
    IF lower(v_type) LIKE 'ledger.%' THEN
        RAISE EXCEPTION 'ledger: entries of the package''s type % are not erased',
            v_type
            USING ERRCODE = '55000';
    END IF;
    IF v_type = ANY (v_protected_types) THEN
        RAISE EXCEPTION 'ledger: entries of type % are protected in chain %',
            v_type, p_chain
            USING ERRCODE = '55000';
    END IF;
    IF v_commitments = 0 THEN
        RAISE EXCEPTION 'ledger: entry % has no payload to erase', p_entry_id
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (
        SELECT FROM @payload@ AS p WHERE p.chain = p_chain AND p.seq = v_seq
    ) THEN
        RAISE EXCEPTION 'ledger: entry % is erased already', p_entry_id
            USING ERRCODE = '55000';
    END IF;

    -- The receipt names the target and the reason code, nothing else.
    IF coalesce(
        jsonb_typeof(v_body) <> 'object'
        OR v_body ->> 'type' <> '@erased@'
        OR v_body -> 'attributes' <> jsonb_build_object(
            'entry_id', p_entry_id::text,
            'incarnation', v_incarnation,
            'reason_code', p_reason,
            'seq', v_seq
        )
        OR v_body -> 'commitments' <> '{}'::jsonb,
        true
    ) THEN
        RAISE EXCEPTION 'ledger: not the @erased@ entry of this erasure'
            USING ERRCODE = '22023';
    END IF;

    IF v_precondition IS NOT NULL THEN
        -- Never pasted into SQL: each part is quoted with %I, the exact
        -- signature resolved, and the arguments bound.
        v_parts := regexp_match(v_precondition, '^(?:([^.]+)[.])?([^.]+)$');
        v_schema := coalesce(v_parts[1], '@schema_literal@');
        v_function := v_parts[2];
        v_proc := to_regprocedure(
            format('%I.%I(text, uuid, text)', v_schema, v_function)
        );
        IF v_proc IS NULL THEN
            RAISE EXCEPTION
                'ledger: there is no precondition function %.%(text, uuid, text)',
                v_schema, v_function
                USING ERRCODE = '55000';
        END IF;
        IF NOT EXISTS (
            SELECT
            FROM pg_catalog.pg_proc AS f
            WHERE f.oid = v_proc
                AND f.prorettype = 'pg_catalog.bool'::pg_catalog.regtype
                AND NOT f.proretset
                AND pg_catalog.pg_get_userbyid(f.proowner) = current_user
        ) THEN
            RAISE EXCEPTION
                'ledger: the precondition function % must return boolean and be '
                'owned by %',
                v_proc, current_user
                USING ERRCODE = '55000';
        END IF;
        IF NOT @precondition_path_ok@ THEN
            RAISE EXCEPTION '@precondition_path_message@', v_proc
                USING ERRCODE = '55000';
        END IF;
        EXECUTE format('SELECT %I.%I($1, $2, $3)', v_schema, v_function)
            INTO v_allowed
            USING p_chain, p_entry_id, p_reason;
        IF v_allowed IS NOT TRUE THEN
            RAISE EXCEPTION 'ledger: the precondition % refused the erasure of %',
                v_proc, p_entry_id
                USING ERRCODE = '55000';
        END IF;
    END IF;

    DELETE FROM @payload@ AS p WHERE p.chain = p_chain AND p.seq = v_seq;
    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, ARRAY[p_body], '{}'::integer[], '{}'::text[], '{}'::bytea[],
        '{}'::bytea[]
    );
END
$ledger$
"""

# Fills what ERASE does, check_config and config_changed.
CHANGE_CONFIG = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_config jsonb, p_body bytea)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_body jsonb := convert_from(p_body, 'UTF8')::jsonb;
    v_detect boolean;
BEGIN
    PERFORM FROM @state@ AS s WHERE s.chain = p_chain FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is no chain named %', p_chain
            USING ERRCODE = 'P0002';
    END IF;
@check_config@
    IF coalesce(
        jsonb_typeof(v_body) <> 'object'
        OR v_body ->> 'type' <> '@config_changed@'
        OR v_body -> 'attributes' <> p_config
        OR v_body -> 'commitments' <> '{}'::jsonb,
        true
    ) THEN
        RAISE EXCEPTION 'ledger: not a @config_changed@ entry with the config'
            USING ERRCODE = '22023';
    END IF;
    SELECT c.detect_restores INTO v_detect FROM @config@ AS c WHERE c.chain = p_chain;
    IF v_detect IS DISTINCT FROM (p_config ->> 'detect_restores')::boolean THEN
        RAISE EXCEPTION 'ledger: detect_restores is set when a chain is created'
            USING ERRCODE = '55000';
    END IF;

    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, ARRAY[p_body], '{}'::integer[], '{}'::text[], '{}'::bytea[],
        '{}'::bytea[]
    );
    -- Still under the lock: the entry just appended is the chain's last.
    UPDATE @config@ AS c
    SET reason_codes = ARRAY(
            SELECT jsonb_array_elements_text(p_config -> 'reason_codes')
        ),
        protected_types = ARRAY(
            SELECT jsonb_array_elements_text(p_config -> 'protected_types')
        ),
        precondition = p_config ->> 'precondition',
        recorded_seq = (SELECT s.size FROM @state@ AS s WHERE s.chain = p_chain)
    WHERE c.chain = p_chain;
END
$ledger$
"""
