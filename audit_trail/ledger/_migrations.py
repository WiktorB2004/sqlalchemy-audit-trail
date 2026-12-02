"""DDL of the ledger: its tables, the definer functions and the grants.

Nothing here imports Alembic; in a migration::

    from audit_trail import ledger

    tables = ledger.build_ledger_tables(schema="audit")

    def upgrade() -> None:
        ledger.create_ledger_tables(op.get_bind(), tables)

    def downgrade() -> None:
        ledger.drop_ledger_tables(op.get_bind(), tables)

Every create statement is idempotent: running ``create_ledger_tables`` again
replaces the functions with this version's and leaves the tables as they
are.

Ownership
---------

Run the DDL as the role that will own the ledger, in a schema that role
owns and in which no other role has ``CREATE``. ``CREATE TABLE IF NOT
EXISTS`` keeps a table of that name that is already there, so a table
another role created first would be adopted, and a role that may create in
the schema could add objects there that the functions would find.
``create_ledger_statements`` therefore ends the table statements with a
check that refuses a table owned by anyone but ``current_user``, a schema
owned by anyone else, and a schema in which another role, or ``PUBLIC``,
has ``CREATE``.

What the append function checks
--------------------------------

The functions read a body with ``::jsonb``, which keeps the last of
duplicate keys, so before trusting it the inner append function matches
the body text against the exact layout ``encode_entry`` writes: the seven
members once each, in order and without whitespace, ``type_version`` a
plain positive integer, ``declared_at`` in the ``YYYY-MM-DDTHH:MM:SS.ffffffZ``
form with no leap second or ``24:00``, each commitment 44 characters of
canonical base64 (no whitespace, zero padding bits), and no group
committed twice. Those checks are cheap and close the gap between what
the columns say and what the leaf hashes. They do not prove that the
``attributes``, the ``actor`` string or the payload values are canonical
(sorted keys, no duplicate keys inside, the canonical escapes and
numbers): that is the verifier's job, which re-encodes the stored bytes.

Restore detection
-----------------

When the chain's config has ``detect_restores`` on, every append first
calls ``audit_ledger_detect_restore``, which takes the chain's lock, reads
the setting under it, and compares the identity stored on the state row
with the one ``audit_ledger_cluster_identity`` observes: the system
identifier (``pg_control_system()``), the WAL timeline (the first 8 hex
digits of ``pg_walfile_name(pg_current_wal_lsn())``; the checkpoint's
timeline lags a promotion by seconds), the state table's OID and the
server's major version. The first rule that matches applies:

1. The state table's OID changed: a new incarnation, cause
   ``new_cluster`` if the system identifier changed too, else
   ``recreated`` (a dump restored into the same cluster).
2. The system identifier changed and the major version is higher
   (``pg_upgrade``): a ``ledger.cluster_changed`` entry and no new
   incarnation, whatever the timeline did (``pg_upgrade`` starts the new
   cluster's own).
3. The system identifier changed: a new incarnation, cause
   ``new_cluster`` (``pg_createsubscriber`` on a standby, say).
4. The timeline changed: a new incarnation, cause ``new_timeline``
   (point-in-time recovery, a promoted standby).
5. Otherwise nothing.

A new incarnation increments ``incarnation`` and appends
``ledger.incarnation_started`` as its first entry, before the caller's
entries; the sequence and the tree go on. The stored identity is updated
in the same call, whatever the rule. A chain whose only entry is its
``ledger.chain_started`` has nothing to protect: its identity is updated,
and nothing is appended.

The database cannot see a rollback of a VM or file-system snapshot, a
file-level copy started without archive recovery, or a data-only restore
into the existing tables, and a restore followed by ``pg_upgrade`` before
the next append shows only as ``ledger.cluster_changed``. Compare the
chain with the newest external checkpoint after one.

Rule 2 assumes the new system identifier comes from ``pg_upgrade``. A
data-only restore of an older dump into a fresh cluster of a higher major
version, its ledger tables created by the same migrations, matches it too:
a fresh cluster gives out OIDs in the same order, so the state table gets
its old OID back. The entries written after the dump are then gone with
only a ``ledger.cluster_changed`` to show for it. A verifier therefore notes
each ``ledger.cluster_changed`` as an unconfirmed upgrade until the owner
appends ``ledger.upgrade_confirmed`` naming it, with
``audit_ledger_confirm_upgrade`` (``confirm_upgrade``), after checking the
chain against a checkpoint taken just before the upgrade. Appends go on
meanwhile.

A standby cannot append or create a chain: its transactions are read-only,
and ``pg_walfile_name`` refuses to run during recovery as well. A standby
promoted to a primary appends again, in a new incarnation (rule 4).
"""

from __future__ import annotations

import re

from sqlalchemy import Connection, Table
from sqlalchemy.dialects.postgresql.base import PGDialect
from sqlalchemy.schema import CreateIndex, CreateTable

from audit_trail import _pg
from audit_trail.integrity._commit import COMMIT_CONTEXT, SALT_LENGTH
from audit_trail.ledger import (
    _checkpoint_sql,
    _entry,
    _erase_sql,
    _journal,
    _restore_sql,
    _schema,
)
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._schema import LedgerTables

# With the "named" paramstyle a "%" in a name is not doubled.
_DIALECT = PGDialect(paramstyle="named")  # type: ignore[no-untyped-call]
_PREPARER = _DIALECT.identifier_preparer


def _bare(pattern: str) -> str:
    """A ``^...$`` pattern without its anchors, to embed in a longer one."""
    assert pattern.startswith("^")
    assert pattern.endswith("$")
    return pattern[1:-1]


# A JSON string token: no unescaped quote or backslash inside.
_JSON_STRING = r'"(?:[^"\\]|\\.)*"'
# 32 bytes in standard base64: 43 characters, the last with its two
# padding bits zero, and one "=".
_COMMITMENT = "[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]="
_COMMITMENT_MEMBER = f'"{_bare(_schema.GROUP_PATTERN)}":"{_COMMITMENT}"'
_DECLARED_AT = (
    "[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    "T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9][.][0-9]{6}Z"
)
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# The consistency proof steps of a ledger.restored entry, in canonical JSON:
# {"path":[<b64>,...],"root":<b64>,"size":<n>}, one or more. The brackets
# are matched as classes, so the pattern needs no backslash.
_B64_32 = f'"{_COMMITMENT}"'
_PROOF_STEP = (
    f'[{{]"path":[[](?:{_B64_32}(?:,{_B64_32})*)?[]],"root":{_B64_32},'
    '"size":[1-9][0-9]{0,17}[}]'
)
PROOF_PATTERN = f"^[[]{_PROOF_STEP}(?:,{_PROOF_STEP})*[]]$"
"""The layout of the ``proof`` the record-restore function stores."""

BODY_PATTERN = (
    f'^[{{]"actor":(?:null|{_JSON_STRING}),"attributes":(.*),'
    f'"commitments":[{{]((?:{_COMMITMENT_MEMBER}(?:,{_COMMITMENT_MEMBER})*)?)[}}],'
    f'"declared_at":"{_DECLARED_AT}","id":"{_UUID}",'
    f'"type":"{_bare(_schema.TYPE_PATTERN)}","type_version":[1-9][0-9]{{0,8}}[}}]$'
)
"""The layout of an entry body's text, which the append function checks.

The members are the ones ``encode_entry`` writes, in its order, without
whitespace. The groups capture the ``attributes`` text and the text inside
the ``commitments`` braces.

The function does not run this pattern: matched with its groups by
PostgreSQL, it costs about a millisecond a body. It checks the same layout
in parts, the prefix and the suffix around the attributes, each without
groups and the suffix without bounded quantifiers, and the bounds as
lengths. The tests check that both accept the same bodies."""


def _unbounded(pattern: str) -> str:
    """A pattern with each ``{0,n}`` quantifier made ``*``."""
    return re.sub(r"[{]0,[0-9]+[}]", "*", pattern)


_TYPE_LENGTH = 128
_GROUP_LENGTH = 64
_COMMITMENT_LENGTH = 44
_TYPE_VERSION_DIGITS = 9
assert _schema.TYPE_PATTERN.endswith(f"{{0,{_TYPE_LENGTH - 1}}}$")
assert _schema.GROUP_PATTERN.endswith(f"{{0,{_GROUP_LENGTH - 1}}}$")

BODY_PREFIX_PATTERN = f'^[{{]"actor":(?:null|{_JSON_STRING}),"attributes":'
"""What comes before the ``attributes`` value, as ``BODY_PATTERN`` has it.

A JSON string ends at its first unescaped quote, so at most one prefix of a
text matches."""

BODY_COMMITMENTS_MARK = ',"commitments":{'
"""The text between the ``attributes`` value and the commitments.

In a body that has the layout, it is the last place this text occurs: the
part after it holds no other quote followed by ``commitments``. Its quote
cannot be inside a JSON string, where a quote follows a backslash."""

_COMMITMENT_SHAPE = "[A-Za-z0-9+/]*[AEIMQUYcgkosw048]="
_MEMBER_SHAPE = f'"{_unbounded(_bare(_schema.GROUP_PATTERN))}":"{_COMMITMENT_SHAPE}"'
BODY_SUFFIX_PATTERN = (
    f"^(?:{_MEMBER_SHAPE}(?:,{_MEMBER_SHAPE})*)?[}}],"
    f'"declared_at":"{_DECLARED_AT}","id":"{_UUID}",'
    f'"type":"{_unbounded(_bare(_schema.TYPE_PATTERN))}","type_version":[1-9][0-9]*[}}]$'
)
"""What follows ``BODY_COMMITMENTS_MARK`` in ``BODY_PATTERN``, with the
lengths of the group names, commitments, type and type version left to be
checked apart: at most 64, exactly 44, at most 128 characters and at most 9
digits."""

_HEAD_COLUMNS = (
    "incarnation integer, seq bigint, leaf_hash bytea, size bigint, root bytea"
)

# Every ledger function runs as its owner, with a search path that a caller
# cannot use to shadow a built-in; every table it names is schema-qualified.
_DEFINER = """LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp"""

_APPEND_ENTRIES = """
CREATE OR REPLACE FUNCTION @fn@(
    p_chain text,
    p_bodies bytea[],
    p_payload_entries integer[],
    p_payload_groups text[],
    p_payload_salts bytea[],
    p_payload_values bytea[]
)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_count integer := coalesce(cardinality(p_bodies), 0);
    v_payloads integer := coalesce(cardinality(p_payload_entries), 0);
    v_commitments integer := 0;
    v_incarnation integer;
    v_size bigint;
    v_first bigint;
    v_frontier bytea[];
    v_time timestamptz;
    v_time_us bigint;
    v_text text;
    v_prefix text;
    v_suffix text;
    v_attributes text;
    v_members text;
    v_body jsonb;
    v_leaf bytea;
    v_hash bytea;
    v_root bytea;
    v_level integer;
    v_i integer;
    v_j integer;
BEGIN
    IF v_count = 0 THEN
        RETURN;
    END IF;
    IF coalesce(cardinality(p_payload_groups), 0) <> v_payloads
        OR coalesce(cardinality(p_payload_salts), 0) <> v_payloads
        OR coalesce(cardinality(p_payload_values), 0) <> v_payloads
    THEN
        RAISE EXCEPTION 'ledger: the payload arrays differ in length'
            USING ERRCODE = '22023';
    END IF;

    -- The chain's lock: every append to the chain waits here, under the
    -- caller's lock_timeout, until the transaction holding it ends. The
    -- detect function takes it first, and may append the package's entry
    -- for a restore it detects (through this function) before the bodies.
    PERFORM @detect_restore@(p_chain);
    SELECT s.incarnation, s.size, s.frontier
    INTO v_incarnation, v_size, v_frontier
    FROM @state@ AS s
    WHERE s.chain = p_chain
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is no chain named %', p_chain
            USING ERRCODE = 'P0002';
    END IF;
    v_first := v_size + 1;
    -- One time for the whole call. An earlier time than the previous
    -- append's is stored as it is: the verifier notes it, nothing refuses it.
    v_time := clock_timestamp();
    v_time_us := (extract(epoch FROM v_time) * 1000000)::bigint;

    FOR v_i IN 1 .. v_count LOOP
        v_text := convert_from(p_bodies[v_i], 'UTF8');
        v_body := v_text::jsonb;
        -- The text has the members encode_entry writes, once each, in its
        -- order (BODY_PATTERN): the prefix and the suffix are matched
        -- exactly, and what is left between them must be the one attributes
        -- value. Were other members hidden there, wrapping it as the value
        -- of a key that is not a body key would give an object of more than
        -- one key (or the body an eighth key). The suffix starts after the
        -- last commitments mark, the only place it can start; neither part
        -- is matched with groups or bounded quantifiers, which make
        -- PostgreSQL's matcher slow, and the bounds are checked as lengths.
        v_prefix := substring(v_text FROM '@body_prefix_pattern@');
        v_suffix := split_part(v_text, '@body_commitments_mark@', -1);
        -- Without the mark, the suffix is the whole text: too long.
        IF v_prefix IS NULL
            OR char_length(v_prefix) + @body_commitments_mark_length@
                + char_length(v_suffix) > char_length(v_text)
            OR v_suffix !~ '@body_suffix_pattern@'
        THEN
            RAISE EXCEPTION 'ledger: body % is not an entry body', v_i
                USING ERRCODE = '22023';
        END IF;
        v_attributes := substr(
            v_text,
            char_length(v_prefix) + 1,
            char_length(v_text) - char_length(v_prefix)
                - @body_commitments_mark_length@ - char_length(v_suffix)
        );
        -- No commitment holds a brace: the first one closes them.
        v_members := split_part(v_suffix, '}', 1);
        IF coalesce(
            jsonb_typeof(v_body -> 'attributes') <> 'object'
            OR (SELECT count(*) FROM jsonb_object_keys(v_body)) <> @body_key_count@
            OR (
                SELECT count(*)
                FROM jsonb_object_keys(('{"a":' || v_attributes || '}')::jsonb)
            ) <> 1
            -- No group committed twice: as many members in the text as keys.
            OR char_length(v_members) - char_length(replace(v_members, ':', ''))
                <> (SELECT count(*) FROM jsonb_object_keys(v_body -> 'commitments'))
            -- The suffix is the end of the text, so these are its values.
            OR char_length(v_body ->> 'type') > @type_length@
            OR char_length(v_body ->> 'type_version') > @type_version_digits@
            OR EXISTS (
                SELECT
                FROM jsonb_each_text(v_body -> 'commitments') AS c (key, value)
                WHERE char_length(c.key) > @group_length@
                    OR char_length(c.value) <> @commitment_length@
            ),
            true
        ) THEN
            RAISE EXCEPTION 'ledger: body % is not an entry body', v_i
                USING ERRCODE = '22023';
        END IF;
        IF char_length(v_body ->> 'actor') > @max_actor_length@ THEN
            RAISE EXCEPTION 'ledger: the actor of body % is longer than % characters',
                v_i, @max_actor_length@
                USING ERRCODE = '22023';
        END IF;
        v_commitments := v_commitments + (
            SELECT count(*) FROM jsonb_object_keys(v_body -> 'commitments')
        )::integer;

        v_size := v_size + 1;
        v_leaf := sha256(
            decode('00', 'hex')
            || convert_to(
                '@leaf_context@' || E'\\n' || p_chain || E'\\n'
                || v_incarnation::text || E'\\n' || v_size::text || E'\\n'
                || v_time_us::text || E'\\n',
                'UTF8'
            )
            || p_bodies[v_i]
        );

        -- The frontier holds one perfect subtree per set bit of the size,
        -- largest first. The new leaf, at index v_size - 1, closes one
        -- subtree per trailing 1 bit of that index; each is stored as node
        -- (level, index), the hash of the leaves
        -- [index * 2^level, (index + 1) * 2^level).
        v_hash := v_leaf;
        v_level := 0;
        WHILE ((v_size - 1) >> v_level) & 1 = 1 LOOP
            v_hash := sha256(
                decode('01', 'hex') || v_frontier[cardinality(v_frontier)] || v_hash
            );
            v_frontier := v_frontier[1 : cardinality(v_frontier) - 1];
            v_level := v_level + 1;
            INSERT INTO @node@ (chain, level, index, hash)
            VALUES (p_chain, v_level, (v_size - 1) >> v_level, v_hash);
        END LOOP;
        v_frontier := v_frontier || v_hash;

        v_root := v_frontier[cardinality(v_frontier)];
        FOR v_j IN REVERSE cardinality(v_frontier) - 1 .. 1 LOOP
            v_root := sha256(decode('01', 'hex') || v_frontier[v_j] || v_root);
        END LOOP;

        INSERT INTO @entry@ (
            chain, seq, incarnation, entry_id, type, type_version, declared_at,
            actor, appended_at, attributes, body, leaf_hash
        ) VALUES (
            p_chain, v_size, v_incarnation, (v_body ->> 'id')::uuid,
            v_body ->> 'type', (v_body ->> 'type_version')::integer,
            (v_body ->> 'declared_at')::timestamptz, v_body ->> 'actor', v_time,
            v_body -> 'attributes', p_bodies[v_i], v_leaf
        );

        incarnation := v_incarnation;
        seq := v_size;
        leaf_hash := v_leaf;
        size := v_size;
        root := v_root;
        RETURN NEXT;
    END LOOP;

    -- Every payload row matches its entry's commitment, and with the
    -- primary key and the count, every commitment has exactly one row.
    IF v_payloads <> v_commitments THEN
        RAISE EXCEPTION 'ledger: the payload rows do not match the commitments'
            USING ERRCODE = '22023';
    END IF;
    IF EXISTS (
        SELECT
        FROM unnest(
            p_payload_entries, p_payload_groups, p_payload_salts, p_payload_values
        ) AS u (e, g, s, v)
        WHERE coalesce(
            u.e < 1 OR u.e > v_count
            OR u.g !~ '@group_pattern@'
            OR octet_length(u.s) <> @salt_length@
            OR jsonb_typeof(convert_from(u.v, 'UTF8')::jsonb) IS NULL
            OR decode(
                convert_from(p_bodies[u.e], 'UTF8')::jsonb -> 'commitments' ->> u.g,
                'base64'
            ) <> sha256(
                convert_to('@commit_context@', 'UTF8') || decode('00', 'hex')
                || set_byte(
                    decode('00', 'hex'), 0, octet_length(convert_to(u.g, 'UTF8'))
                )
                || convert_to(u.g, 'UTF8') || u.s || u.v
            ),
            true
        )
    ) THEN
        RAISE EXCEPTION 'ledger: the payload rows do not match the commitments'
            USING ERRCODE = '22023';
    END IF;
    INSERT INTO @payload@ (chain, seq, group_name, salt, value)
    SELECT p_chain, v_first + u.e - 1, u.g, u.s, u.v
    FROM unnest(
        p_payload_entries, p_payload_groups, p_payload_salts, p_payload_values
    ) AS u (e, g, s, v);

    UPDATE @state@ AS s
    SET size = v_size,
        root = v_root,
        frontier = v_frontier,
        last_appended_at = v_time
    WHERE s.chain = p_chain;
    RETURN;
END
$ledger$
"""

_APPEND = """
CREATE OR REPLACE FUNCTION @fn@(
    p_chain text,
    p_bodies bytea[],
    p_payload_entries integer[],
    p_payload_groups text[],
    p_payload_salts bytea[],
    p_payload_values bytea[]
)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
BEGIN
    IF coalesce(cardinality(p_bodies), 0) > @max_batch@ THEN
        RAISE EXCEPTION 'ledger: at most @max_batch@ entries in one append call'
            USING ERRCODE = '54000';
    END IF;
    IF EXISTS (
        SELECT
        FROM unnest(p_bodies) AS b (body)
        WHERE lower(convert_from(b.body, 'UTF8')::jsonb ->> 'type') LIKE 'ledger.%'
    ) THEN
        RAISE EXCEPTION 'ledger: entry types starting with "ledger." are the package''s'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, p_bodies, p_payload_entries, p_payload_groups, p_payload_salts,
        p_payload_values
    );
END
$ledger$
"""

_CREATE_CHAIN = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_config jsonb, p_body bytea)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_body jsonb := convert_from(p_body, 'UTF8')::jsonb;
    v_detect boolean;
    v_system_identifier bigint;
    v_timeline bigint;
    v_table_oid bigint;
    v_server_major integer;
BEGIN
    IF coalesce(p_chain !~ '@chain_pattern@', true) THEN
        RAISE EXCEPTION 'ledger: a chain name must match %', '@chain_pattern@'
            USING ERRCODE = '22023';
    END IF;
@check_config@
    IF coalesce(
        jsonb_typeof(v_body) <> 'object'
        OR v_body ->> 'type' <> '@chain_started@'
        OR v_body -> 'attributes' <> p_config
        OR v_body -> 'commitments' <> '{}'::jsonb,
        true
    ) THEN
        RAISE EXCEPTION 'ledger: not a @chain_started@ entry with the config'
            USING ERRCODE = '22023';
    END IF;
    v_detect := (p_config ->> 'detect_restores')::boolean;
    IF v_detect THEN
        -- This fails where the identity functions cannot be called, which
        -- the config must then say by turning detection off.
        SELECT i.system_identifier, i.timeline, i.table_oid, i.server_major
        INTO v_system_identifier, v_timeline, v_table_oid, v_server_major
        FROM @cluster_identity@() AS i;
    END IF;

    INSERT INTO @state@ (
        chain, incarnation, size, root, frontier, system_identifier, timeline,
        table_oid, server_major
    ) VALUES (
        p_chain, @first_incarnation@, 0, sha256(''::bytea), '{}'::bytea[],
        v_system_identifier, v_timeline, v_table_oid, v_server_major
    )
    -- A concurrent create of the same name waits here for the other
    -- transaction, then finds the chain there.
    ON CONFLICT (chain) DO NOTHING;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is a chain named % already', p_chain
            USING ERRCODE = '42710';
    END IF;
    INSERT INTO @config@ (
        chain, reason_codes, protected_types, precondition, detect_restores,
        recorded_seq
    ) VALUES (
        p_chain,
        ARRAY(SELECT jsonb_array_elements_text(p_config -> 'reason_codes')),
        ARRAY(SELECT jsonb_array_elements_text(p_config -> 'protected_types')),
        p_config ->> 'precondition',
        v_detect,
        1
    );
    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, ARRAY[p_body], '{}'::integer[], '{}'::text[], '{}'::bytea[],
        '{}'::bytea[]
    );
END
$ledger$
"""

# The body of a package entry the functions write themselves, from v_actor
# (a JSON string or null), v_attributes (canonical JSON text), v_type and
# v_time: the layout encode_entry writes, with no commitments, the time as
# declared_at and a random id.
_PACKAGE_BODY = """convert_to(
        '{"actor":' || v_actor || ',"attributes":' || v_attributes
        || ',"commitments":{},"declared_at":"'
        || to_char(v_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        || '","id":"' || gen_random_uuid()::text || '","type":"' || v_type
        || '","type_version":1}',
        'UTF8'
    )"""

_CLUSTER_IDENTITY = """
CREATE OR REPLACE FUNCTION @fn@()
RETURNS TABLE (
    system_identifier bigint, timeline bigint, table_oid bigint, server_major integer
)
@definer@
AS $ledger$
#variable_conflict use_column
BEGIN
    -- pg_walfile_name refuses to run during recovery: on a standby, which
    -- cannot append anyway, this fails.
    RETURN QUERY
    SELECT
        (SELECT c.system_identifier FROM pg_control_system() AS c),
        -- The first 8 hex digits of a WAL file name are its timeline.
        ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::bigint,
        to_regclass('@state_name@')::oid::bigint,
        current_setting('server_version_num')::integer / 10000;
END
$ledger$
"""

_DETECT_RESTORE = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text)
RETURNS void
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_size bigint;
    v_incarnation integer;
    v_detect boolean;
    v_old_system bigint;
    v_old_timeline bigint;
    v_old_oid bigint;
    v_old_major integer;
    v_system bigint;
    v_timeline bigint;
    v_oid bigint;
    v_major integer;
    v_cause text;
    v_type text;
    v_actor text := 'null';
    v_attributes text;
    v_time timestamptz;
BEGIN
    -- The chain's lock, which the append that called this goes on holding.
    SELECT s.size, s.incarnation, s.system_identifier, s.timeline, s.table_oid,
        s.server_major
    INTO v_size, v_incarnation, v_old_system, v_old_timeline, v_old_oid,
        v_old_major
    FROM @state@ AS s
    WHERE s.chain = p_chain
    FOR UPDATE;
    IF NOT FOUND THEN
        -- The append that called this says so.
        RETURN;
    END IF;
    -- The setting is read, and may change, only under the lock.
    SELECT c.detect_restores INTO v_detect
    FROM @config@ AS c
    WHERE c.chain = p_chain;
    IF NOT coalesce(v_detect, false) THEN
        RETURN;
    END IF;
    SELECT i.system_identifier, i.timeline, i.table_oid, i.server_major
    INTO v_system, v_timeline, v_oid, v_major
    FROM @cluster_identity@() AS i;
    IF (v_old_system, v_old_timeline, v_old_oid, v_old_major)
        IS NOT DISTINCT FROM (v_system, v_timeline, v_oid, v_major)
    THEN
        RETURN;
    END IF;

    -- The first rule that matches. A chain whose only entry is its
    -- ledger.chain_started has nothing to protect: its identity is only
    -- updated. So is an identity not stored before.
    IF v_size > 1 AND v_old_system IS NOT NULL THEN
        IF v_oid <> v_old_oid THEN
            v_cause := CASE
                WHEN v_system <> v_old_system THEN '@new_cluster@'
                ELSE '@recreated@'
            END;
        ELSIF v_system <> v_old_system AND v_major > v_old_major THEN
            -- pg_upgrade, which copies the data files as they are. The
            -- timeline is ignored: the new cluster starts its own.
            v_type := '@cluster_changed@';
        ELSIF v_system <> v_old_system THEN
            v_cause := '@new_cluster@';
        ELSIF v_timeline <> v_old_timeline THEN
            v_cause := '@new_timeline@';
        END IF;
    END IF;
    IF v_cause IS NOT NULL THEN
        v_incarnation := v_incarnation + 1;
        v_type := '@incarnation_started@';
    END IF;
    UPDATE @state@ AS s
    SET incarnation = v_incarnation,
        system_identifier = v_system,
        timeline = v_timeline,
        table_oid = v_oid,
        server_major = v_major
    WHERE s.chain = p_chain;
    IF v_type IS NULL THEN
        RETURN;
    END IF;

    -- Canonical JSON: keys sorted, the system identifier a string.
    v_attributes := format(
        '{%s"from":%s,"to":%s}',
        CASE WHEN v_cause IS NULL THEN '' ELSE format('"cause":"%s",', v_cause) END,
        format(
            '{"server_major":%s,"system_identifier":"%s","table_oid":%s,"timeline":%s}',
            v_old_major, v_old_system, v_old_oid, v_old_timeline
        ),
        format(
            '{"server_major":%s,"system_identifier":"%s","table_oid":%s,"timeline":%s}',
            v_major, v_system, v_oid, v_timeline
        )
    );
    v_time := clock_timestamp();
    -- The stored identity matches now, so the detect call of this append
    -- has nothing to do.
    PERFORM *
    FROM @append_entries@(
        p_chain, ARRAY[@package_body@], '{}'::integer[], '{}'::text[],
        '{}'::bytea[], '{}'::bytea[]
    );
END
$ledger$
"""

_RECORD_MAINTENANCE = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_reason text, p_actor text)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_incarnation integer;
    v_type text := '@maintenance@';
    -- to_json quotes a string as the canonical encoding does.
    v_actor text := coalesce(to_json(p_actor)::text, 'null');
    v_attributes text;
    v_time timestamptz;
BEGIN
    IF coalesce(
        p_reason !~ '@reason_code_pattern@'
        OR lower(left(p_reason, @reserved_length@)) = '@reserved_prefix@',
        true
    ) THEN
        RAISE EXCEPTION 'ledger: a reason code must match % and not start with %',
            '@reason_code_pattern@', '@reserved_prefix@'
            USING ERRCODE = '22023';
    END IF;
    -- A restore detected now starts its incarnation first, so the entry
    -- names the incarnation it explains.
    PERFORM @detect_restore@(p_chain);
    SELECT s.incarnation INTO v_incarnation
    FROM @state@ AS s
    WHERE s.chain = p_chain
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is no chain named %', p_chain
            USING ERRCODE = 'P0002';
    END IF;
    v_attributes := format('{"incarnation":%s,"reason":"%s"}', v_incarnation, p_reason);
    v_time := clock_timestamp();
    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, ARRAY[@package_body@], '{}'::integer[], '{}'::text[],
        '{}'::bytea[], '{}'::bytea[]
    );
END
$ledger$
"""

_CONFIRM_UPGRADE = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_seq bigint, p_actor text)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_type text := '@upgrade_confirmed@';
    -- to_json quotes a string as the canonical encoding does.
    v_actor text := coalesce(to_json(p_actor)::text, 'null');
    v_attributes text;
    v_time timestamptz;
    v_target_type text;
    v_target_id uuid;
    v_target_incarnation integer;
BEGIN
    -- A cluster change detected now is written first, so the entry at
    -- p_seq is read as the append will find the chain.
    PERFORM @detect_restore@(p_chain);
    PERFORM FROM @state@ AS s WHERE s.chain = p_chain FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: there is no chain named %', p_chain
            USING ERRCODE = 'P0002';
    END IF;
    SELECT e.type, e.entry_id, e.incarnation
    INTO v_target_type, v_target_id, v_target_incarnation
    FROM @entry@ AS e
    WHERE e.chain = p_chain AND e.seq = p_seq;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger: chain % has no entry at seq %', p_chain, p_seq
            USING ERRCODE = '55000';
    END IF;
    IF v_target_type <> '@cluster_changed@' THEN
        RAISE EXCEPTION 'ledger: the entry at seq % is %, not @cluster_changed@',
            p_seq, v_target_type
            USING ERRCODE = '55000';
    END IF;
    IF EXISTS (
        SELECT
        FROM @entry@ AS e
        WHERE e.chain = p_chain
            AND e.type = '@upgrade_confirmed@'
            AND e.attributes ->> 'entry_id' = v_target_id::text
    ) THEN
        RAISE EXCEPTION 'ledger: the cluster change at seq % is confirmed already',
            p_seq
            USING ERRCODE = '55000';
    END IF;
    v_attributes := format(
        '{"entry_id":"%s","incarnation":%s,"seq":%s}',
        v_target_id, v_target_incarnation, p_seq
    );
    v_time := clock_timestamp();
    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, ARRAY[@package_body@], '{}'::integer[], '{}'::text[],
        '{}'::bytea[], '{}'::bytea[]
    );
END
$ledger$
"""

_RECORD_BUNDLE_MANIFEST = """
CREATE OR REPLACE FUNCTION @fn@(p_chain text, p_digest bytea, p_actor text)
RETURNS TABLE (@head@)
@definer@
AS $ledger$
#variable_conflict use_column
DECLARE
    v_type text := '@bundle_manifest@';
    -- to_json quotes a string as the canonical encoding does.
    v_actor text := coalesce(to_json(p_actor)::text, 'null');
    v_attributes text;
    v_time timestamptz;
BEGIN
    IF coalesce(length(p_digest) <> 32, true) THEN
        RAISE EXCEPTION 'ledger: a bundle manifest digest is 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    -- 32 bytes are 44 characters of base64: no line break.
    v_attributes := format('{"sha256":"%s"}', encode(p_digest, 'base64'));
    v_time := clock_timestamp();
    RETURN QUERY
    SELECT * FROM @append_entries@(
        p_chain, ARRAY[@package_body@], '{}'::integer[], '{}'::text[],
        '{}'::bytea[], '{}'::bytea[]
    );
END
$ledger$
"""


# The checks of a config "p_config", as ChainConfig makes them; the create
# and change-config functions both include them.
_CHECK_CONFIG = """
    IF coalesce(
        jsonb_typeof(p_config) <> 'object'
        OR NOT p_config ?& ARRAY[
            'detect_restores', 'precondition', 'protected_types', 'reason_codes'
        ]
        OR (SELECT count(*) FROM jsonb_object_keys(p_config)) <> 4
        OR jsonb_typeof(p_config -> 'detect_restores') <> 'boolean'
        OR jsonb_typeof(p_config -> 'precondition') NOT IN ('string', 'null')
        OR jsonb_typeof(p_config -> 'protected_types') <> 'array'
        OR jsonb_typeof(p_config -> 'reason_codes') <> 'array'
        OR EXISTS (
            SELECT
            FROM jsonb_array_elements(
                (p_config -> 'protected_types') || (p_config -> 'reason_codes')
            ) AS x (value)
            WHERE jsonb_typeof(x.value) <> 'string'
        ),
        true
    ) THEN
        RAISE EXCEPTION 'ledger: not a chain config' USING ERRCODE = '22023';
    END IF;
    -- The checks of ChainConfig, on the values (their types are checked).
    IF coalesce(
        EXISTS (
            SELECT
            FROM jsonb_array_elements_text(p_config -> 'reason_codes') AS r (value)
            WHERE r.value !~ '@reason_code_pattern@'
                OR lower(left(r.value, @reserved_length@)) = '@reserved_prefix@'
        )
        OR EXISTS (
            SELECT
            FROM jsonb_array_elements_text(p_config -> 'protected_types') AS t (value)
            WHERE t.value !~ '@type_pattern@'
        )
        OR (
            SELECT count(*) <> count(DISTINCT r.value)
            FROM jsonb_array_elements_text(p_config -> 'reason_codes') AS r (value)
        )
        OR (
            SELECT count(*) <> count(DISTINCT t.value)
            FROM jsonb_array_elements_text(p_config -> 'protected_types') AS t (value)
        )
        OR (p_config ->> 'precondition') !~ '@precondition_pattern@',
        false
    ) THEN
        RAISE EXCEPTION 'ledger: not a chain config' USING ERRCODE = '22023';
    END IF;
    -- A precondition function that exists already is held to the search
    -- path rule now; the erase function checks it again at every call.
    IF p_config ->> 'precondition' IS NOT NULL THEN
        DECLARE
            v_named text[] := regexp_match(
                p_config ->> 'precondition', '^(?:([^.]+)[.])?([^.]+)$'
            );
            v_proc regprocedure := to_regprocedure(format(
                '%I.%I(text, uuid, text)',
                coalesce(v_named[1], '@schema_literal@'),
                v_named[2]
            ));
        BEGIN
            IF v_proc IS NOT NULL AND NOT @precondition_path_ok@ THEN
                RAISE EXCEPTION '@precondition_path_message@', v_proc
                    USING ERRCODE = '22023';
            END IF;
        END;
    END IF;
"""

# A precondition function's own search path, from its proconfig, must end in
# pg_temp: pg_temp not listed is searched first for tables, so a temporary
# table could stand in for the one it reads. PostgreSQL stores the setting
# as "search_path=" and the names quoted as identifiers, joined by ", ";
# an unquoted pg_temp at the end is the last name, never part of a quoted
# one, which ends in a double quote. Reads v_proc.
_PRECONDITION_PATH_OK = """EXISTS (
                SELECT
                FROM pg_catalog.pg_proc AS f,
                    unnest(f.proconfig) AS c (setting)
                WHERE f.oid = v_proc
                    AND c.setting ~ '^search_path=(.*, )?pg_temp$'
            )"""

_PRECONDITION_PATH_MESSAGE = (
    "ledger: the precondition function % must set its own search_path ending "
    "in pg_temp, such as SET search_path = pg_catalog, pg_temp"
)


def _name(tables: LedgerTables, name: str) -> str:
    return f"{_PREPARER.quote_schema(tables.schema)}.{_PREPARER.quote(name)}"


def _table(table: Table) -> str:
    assert table.schema is not None
    return f"{_PREPARER.quote_schema(table.schema)}.{_PREPARER.quote(table.name)}"


def function_name(tables: LedgerTables, function: str) -> str:
    """The quoted, schema-qualified name of a ledger function."""
    return _name(tables, function)


_MARKER = re.compile("@([a-z_]+)@")


def _render(template: str, tables: LedgerTables, fn: str) -> str:
    state_name = _table(tables.state)
    # The config checks hold markers of their own, so they go in first.
    template = template.replace("@check_config@", _CHECK_CONFIG)
    values = {
        "fn": _name(tables, fn),
        "head": _HEAD_COLUMNS,
        "definer": _DEFINER,
        "entry": _table(tables.entry),
        "state": state_name,
        "state_name": state_name.replace("'", "''"),
        "payload": _table(tables.payload),
        "node": _table(tables.node),
        "config": _table(tables.config),
        "append_entries": _name(tables, _schema.APPEND_ENTRIES_FUNCTION),
        "cluster_identity": _name(tables, _schema.CLUSTER_IDENTITY_FUNCTION),
        "detect_restore": _name(tables, _schema.DETECT_RESTORE_FUNCTION),
        "package_body": _PACKAGE_BODY,
        "incarnation_started": _entry.INCARNATION_STARTED,
        "cluster_changed": _entry.CLUSTER_CHANGED,
        "maintenance": _entry.MAINTENANCE,
        "upgrade_confirmed": _entry.UPGRADE_CONFIRMED,
        "new_cluster": _entry.NEW_CLUSTER,
        "recreated": _entry.RECREATED,
        "new_timeline": _entry.NEW_TIMELINE,
        "body_keys": ", ".join(f"'{key}'" for key in _entry.BODY_KEYS),
        "body_key_count": str(len(_entry.BODY_KEYS)),
        "type_pattern": _schema.TYPE_PATTERN,
        "group_pattern": _schema.GROUP_PATTERN,
        "chain_pattern": _schema.CHAIN_PATTERN,
        "reason_code_pattern": _schema.REASON_CODE_PATTERN,
        "precondition_pattern": _schema.PRECONDITION_PATTERN,
        "reserved_prefix": _schema.RESERVED_PREFIX,
        "reserved_length": str(len(_schema.RESERVED_PREFIX)),
        "body_prefix_pattern": BODY_PREFIX_PATTERN,
        "body_suffix_pattern": BODY_SUFFIX_PATTERN,
        "body_commitments_mark": BODY_COMMITMENTS_MARK,
        "body_commitments_mark_length": str(len(BODY_COMMITMENTS_MARK)),
        "type_length": str(_TYPE_LENGTH),
        "type_version_digits": str(_TYPE_VERSION_DIGITS),
        "group_length": str(_GROUP_LENGTH),
        "commitment_length": str(_COMMITMENT_LENGTH),
        "salt_length": str(SALT_LENGTH),
        "leaf_context": _entry.LEAF_CONTEXT.decode(),
        "commit_context": COMMIT_CONTEXT.decode(),
        "chain_started": _entry.CHAIN_STARTED,
        "first_incarnation": str(_schema.FIRST_INCARNATION),
        "schema_literal": tables.schema.replace("'", "''"),
        "precondition_path_ok": _PRECONDITION_PATH_OK,
        "precondition_path_message": _PRECONDITION_PATH_MESSAGE,
        "max_batch": str(_schema.MAX_BATCH),
        "max_actor_length": str(_schema.MAX_ACTOR_LENGTH),
        "erased": _entry.ERASED,
        "config_changed": _entry.CONFIG_CHANGED,
        "checkpoint": _entry.CHECKPOINT,
        "bundle_manifest": _entry.BUNDLE_MANIFEST,
        "restored": _entry.RESTORED,
        "journal_context": _journal.JOURNAL_CONTEXT,
        "proof_pattern": PROOF_PATTERN,
        "uuid_pattern": _UUID,
        **_checkpoint_sql.note_markers(),
    }
    # One pass, so an "@" in a substituted name is never read as a marker.
    return _MARKER.sub(lambda match: values[match.group(1)], template).strip()


def _compile(element: CreateTable | CreateIndex) -> str:
    return str(element.compile(dialect=_DIALECT)).strip()


def _tables(tables: LedgerTables) -> tuple[Table, ...]:
    # In the order the foreign keys need.
    return (tables.state, tables.entry, tables.payload, tables.node, tables.config)


_FUNCTIONS = (
    (_schema.APPEND_ENTRIES_FUNCTION, _schema.APPEND_ARGUMENTS, _APPEND_ENTRIES),
    (_schema.APPEND_FUNCTION, _schema.APPEND_ARGUMENTS, _APPEND),
    (_schema.CREATE_CHAIN_FUNCTION, _schema.CREATE_CHAIN_ARGUMENTS, _CREATE_CHAIN),
    (_schema.ERASE_FUNCTION, _schema.ERASE_ARGUMENTS, _erase_sql.ERASE),
    (
        _schema.CHANGE_CONFIG_FUNCTION,
        _schema.CHANGE_CONFIG_ARGUMENTS,
        _erase_sql.CHANGE_CONFIG,
    ),
    (
        _schema.CLUSTER_IDENTITY_FUNCTION,
        _schema.CLUSTER_IDENTITY_ARGUMENTS,
        _CLUSTER_IDENTITY,
    ),
    (
        _schema.DETECT_RESTORE_FUNCTION,
        _schema.DETECT_RESTORE_ARGUMENTS,
        _DETECT_RESTORE,
    ),
    (
        _schema.RECORD_MAINTENANCE_FUNCTION,
        _schema.RECORD_MAINTENANCE_ARGUMENTS,
        _RECORD_MAINTENANCE,
    ),
    (
        _schema.RECORD_CHECKPOINT_FUNCTION,
        _schema.RECORD_CHECKPOINT_ARGUMENTS,
        _checkpoint_sql.RECORD_CHECKPOINT,
    ),
    (
        _schema.RECORD_BUNDLE_MANIFEST_FUNCTION,
        _schema.RECORD_BUNDLE_MANIFEST_ARGUMENTS,
        _RECORD_BUNDLE_MANIFEST,
    ),
    (
        _schema.RECORD_RESTORE_FUNCTION,
        _schema.RECORD_RESTORE_ARGUMENTS,
        _restore_sql.RECORD_RESTORE,
    ),
    (
        _schema.CONFIRM_UPGRADE_FUNCTION,
        _schema.CONFIRM_UPGRADE_ARGUMENTS,
        _CONFIRM_UPGRADE,
    ),
)


def _owner_check(tables: LedgerTables) -> str:
    names = ", ".join(
        "'" + _table(table).replace("'", "''") + "'" for table in _tables(tables)
    )
    schema = tables.schema.replace("'", "''")
    return f"""DO $ledger$
DECLARE
    v_owner text;
    v_creators text;
BEGIN
    IF EXISTS (
        SELECT
        FROM pg_catalog.pg_class AS c
        WHERE c.oid IN (
            SELECT pg_catalog.to_regclass(n) FROM unnest(ARRAY[{names}]) AS n
        )
            AND pg_catalog.pg_get_userbyid(c.relowner) <> current_user
    ) THEN
        RAISE EXCEPTION 'ledger: a ledger table is owned by another role than %',
            current_user
            USING ERRCODE = '42501';
    END IF;
    -- Whoever owns the schema, or may create in it, can put objects there
    -- that the ledger owner's functions would find.
    SELECT pg_catalog.pg_get_userbyid(n.nspowner),
        (
            SELECT string_agg(
                CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                ELSE pg_catalog.quote_ident(pg_catalog.pg_get_userbyid(a.grantee))
                END,
                ', ' ORDER BY a.grantee
            )
            FROM pg_catalog.aclexplode(
                coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
            ) AS a
            WHERE a.privilege_type = 'CREATE' AND a.grantee <> n.nspowner
        )
    INTO v_owner, v_creators
    FROM pg_catalog.pg_namespace AS n
    WHERE n.nspname = '{schema}';
    IF v_owner <> current_user THEN
        RAISE EXCEPTION 'ledger: schema % is owned by %, not by %, which installs '
            'the ledger', '{schema}', v_owner, current_user
            USING ERRCODE = '42501',
            HINT = 'Install the ledger as the owner of its schema.';
    END IF;
    IF v_creators IS NOT NULL THEN
        RAISE EXCEPTION 'ledger: other roles have CREATE on schema %: %',
            '{schema}', v_creators
            USING ERRCODE = '42501',
            HINT = 'Revoke it: REVOKE CREATE ON SCHEMA ... FROM ...; only the '
                'ledger owner may create objects in its schema.';
    END IF;
END
$ledger$"""


def create_ledger_statements(tables: LedgerTables) -> list[str]:
    """DDL creating the ledger tables and functions.

    The schema (``IF NOT EXISTS``), the five tables and their indexes (``IF
    NOT EXISTS``), a check that ``current_user`` owns each table and the
    schema and that no other role may create in the schema, and the
    ``SECURITY DEFINER`` functions (``CREATE OR REPLACE``), each with
    ``EXECUTE`` revoked from ``PUBLIC``:

    - ``audit_ledger_append(chain, bodies, payload_entries, payload_groups,
      payload_salts, payload_values)``, which ``append`` calls, and which
      refuses the package's ``ledger.`` types;
    - ``audit_ledger_append_entries``, with the same arguments, which does
      the work for it and for the package's own entries;
    - ``audit_ledger_create_chain(chain, config, body)``, which
      ``create_chain`` calls;
    - ``audit_ledger_erase(chain, entry_id, reason, body)``, which ``erase``
      calls;
    - ``audit_ledger_change_config(chain, config, body)``, which
      ``change_config`` calls;
    - ``audit_ledger_cluster_identity()``, which reads the cluster identity;
    - ``audit_ledger_detect_restore(chain)``, which every append calls
      first (see "Restore detection");
    - ``audit_ledger_record_maintenance(chain, reason, actor)``, which
      ``record_maintenance`` calls;
    - ``audit_ledger_record_checkpoint(chain, body)``, which
      ``record_checkpoint`` calls;
    - ``audit_ledger_record_bundle_manifest(chain, digest, actor)``, which
      ``record_bundle_manifest`` calls.
    - ``audit_ledger_record_restore(chain, note, journal, restored_size,
      proven_size, proven_root, proof, actor)``, which ``record_restore``
      calls;
    - ``audit_ledger_confirm_upgrade(chain, seq, actor)``, which
      ``confirm_upgrade`` calls.

    The role that runs them owns the tables and the functions, and the
    functions write as that role; grant the application what
    ``ledger_grant_statements`` lists. Run them in a schema that role owns,
    where no other role has ``CREATE``: a table another role created there
    first would be kept by ``IF NOT EXISTS``, and a role that may create
    there could add objects the functions would find. The check refuses a
    table another role owns, a schema another role owns, and a schema in
    which another role, or ``PUBLIC``, has ``CREATE``. Superusers, and roles
    that are members of the owner, are not checked.

    Args:
        tables: The ledger tables, from ``build_ledger_tables``.

    Returns:
        The statements, in order, without trailing semicolons.
    """
    statements = [
        f"CREATE SCHEMA IF NOT EXISTS {_PREPARER.quote_schema(tables.schema)}"
    ]
    for table in _tables(tables):
        statements.append(_compile(CreateTable(table, if_not_exists=True)))
        statements.extend(
            _compile(CreateIndex(index, if_not_exists=True))
            for index in sorted(table.indexes, key=lambda i: str(i.name))
        )
    statements.append(_owner_check(tables))
    for function, arguments, template in _FUNCTIONS:
        statements.append(_render(template, tables, function))
        statements.append(
            f"REVOKE ALL ON FUNCTION {_name(tables, function)}({arguments}) FROM PUBLIC"
        )
    return statements


def drop_ledger_statements(tables: LedgerTables) -> list[str]:
    """DDL dropping the ledger functions and tables; the schema is kept.

    Args:
        tables: The ledger tables.

    Returns:
        The statements, in order, without trailing semicolons.
    """
    statements = [
        f"DROP FUNCTION IF EXISTS {_name(tables, function)}({arguments})"
        for function, arguments, _template in reversed(_FUNCTIONS)
    ]
    statements.extend(
        f"DROP TABLE IF EXISTS {_table(table)}" for table in reversed(_tables(tables))
    )
    return statements


def ledger_grant_statements(
    tables: LedgerTables, role: str, *, erase: bool = False
) -> list[str]:
    """The grants an application role needs to append to the ledger and read it.

    ``USAGE`` on the schema, ``SELECT`` on the five tables and ``EXECUTE`` on
    ``audit_ledger_append``, ``audit_ledger_record_checkpoint`` and
    ``audit_ledger_record_bundle_manifest``. No
    ``INSERT``, ``UPDATE`` or ``DELETE``: the role writes only through the
    functions, so it can append new entries but not change, reorder or
    delete existing ones. The record-checkpoint function appends only a
    ``ledger.checkpoint`` entry naming a head of the stored tree; it cannot
    check the note's signatures, which ``record_checkpoint`` and ``verify``
    do. The bundle-manifest function appends only a
    ``ledger.bundle_manifest`` entry holding a digest. Creating a chain,
    changing its config, recording maintenance, recording a restore or
    confirming an upgrade needs the owner of the functions, or ``EXECUTE``
    on ``audit_ledger_create_chain``, ``audit_ledger_change_config``,
    ``audit_ledger_record_maintenance``, ``audit_ledger_record_restore`` or
    ``audit_ledger_confirm_upgrade`` granted separately.

    The statements also revoke ``EXECUTE`` on every other ledger function
    and, unless ``erase`` is set, ``audit_ledger_erase`` from the role, in
    case default privileges (``ALTER DEFAULT PRIVILEGES ... GRANT EXECUTE ON
    FUNCTIONS``) granted it when the functions were created, and every
    privilege on the five tables before granting ``SELECT``, in case default
    privileges on tables granted ``INSERT``, ``UPDATE``, ``DELETE``,
    ``TRUNCATE`` or ``TRIGGER`` (a trigger on a ledger table would run inside
    the functions, as their owner). The ledger has no sequences.

    Run them as the owner of the ledger tables, after
    ``create_ledger_tables``.

    Args:
        tables: The ledger tables.
        role: The application role.
        erase: Also grant ``EXECUTE`` on ``audit_ledger_erase``, so that the
            application erases itself, with no eraser role. Without it,
            these statements revoke what ``ledger_eraser_grant_statements``
            granted the same role.

    Returns:
        The statements, without trailing semicolons.
    """
    grantee = _PREPARER.quote(role)
    names = ", ".join(_table(table) for table in _tables(tables))
    append = _name(tables, _schema.APPEND_FUNCTION)
    statements = _revoke_statements(tables, grantee)
    if not erase:
        statements.append(_erase_privilege(tables, grantee, grant=False))
    statements += [
        f"REVOKE ALL ON {names} FROM {grantee}",
        f"GRANT USAGE ON SCHEMA {_PREPARER.quote_schema(tables.schema)} TO {grantee}",
        f"GRANT SELECT ON {names} TO {grantee}",
        f"GRANT EXECUTE ON FUNCTION {append}({_schema.APPEND_ARGUMENTS}) TO {grantee}",
        f"GRANT EXECUTE ON FUNCTION {_record_checkpoint(tables)} TO {grantee}",
        f"GRANT EXECUTE ON FUNCTION {_record_bundle_manifest(tables)} TO {grantee}",
    ]
    if erase:
        statements.append(_erase_privilege(tables, grantee, grant=True))
    return statements


def ledger_eraser_grant_statements(tables: LedgerTables, role: str) -> list[str]:
    """The grants of an optional eraser role, which may only erase.

    ``USAGE`` on the schema, ``SELECT`` on ``audit_ledger_entry`` (``erase``
    reads the entry's ``incarnation`` and ``seq`` for the receipt) and
    ``EXECUTE`` on ``audit_ledger_erase``. Nothing else: the role cannot
    append, record a checkpoint, delete payload rows itself, or change the
    config. Like
    ``ledger_grant_statements``, the statements first revoke ``EXECUTE`` on
    the other functions it must not call, and every privilege on the five
    tables, which default privileges may have granted.

    The eraser role is optional: ``ledger_grant_statements(...,
    erase=True)`` lets the application role erase instead.

    Args:
        tables: The ledger tables.
        role: The eraser role.

    Returns:
        The statements, without trailing semicolons.
    """
    grantee = _PREPARER.quote(role)
    names = ", ".join(_table(table) for table in _tables(tables))
    append = _name(tables, _schema.APPEND_FUNCTION)
    return [
        *_revoke_statements(tables, grantee),
        f"REVOKE EXECUTE ON FUNCTION {append}({_schema.APPEND_ARGUMENTS}) "
        f"FROM {grantee}",
        f"REVOKE EXECUTE ON FUNCTION {_record_checkpoint(tables)} FROM {grantee}",
        f"REVOKE EXECUTE ON FUNCTION {_record_bundle_manifest(tables)} FROM {grantee}",
        f"REVOKE ALL ON {names} FROM {grantee}",
        f"GRANT USAGE ON SCHEMA {_PREPARER.quote_schema(tables.schema)} TO {grantee}",
        f"GRANT SELECT ON {_table(tables.entry)} TO {grantee}",
        _erase_privilege(tables, grantee, grant=True),
    ]


def ledger_reader_grant_statements(tables: LedgerTables, role: str) -> list[str]:
    """The grants of a read-only role, such as a verifier or an auditor.

    ``USAGE`` on the schema and ``SELECT`` on the five tables: enough for
    ``verify``, the proofs, ``prepare_checkpoint``, ``erasure_journal`` and
    ``export_bundle``, which only read. Nothing else: the role cannot
    append, record a checkpoint or a bundle manifest, erase, create a chain
    or change its config, or write a row itself. Like
    ``ledger_grant_statements``, the statements first revoke ``EXECUTE`` on
    every ledger function, and every privilege on the five tables, which
    default privileges may have granted.

    Run them as the owner of the ledger tables, after
    ``create_ledger_tables``.

    Args:
        tables: The ledger tables.
        role: The read-only role.

    Returns:
        The statements, without trailing semicolons.
    """
    grantee = _PREPARER.quote(role)
    names = ", ".join(_table(table) for table in _tables(tables))
    append = _name(tables, _schema.APPEND_FUNCTION)
    return [
        *_revoke_statements(tables, grantee),
        f"REVOKE EXECUTE ON FUNCTION {append}({_schema.APPEND_ARGUMENTS}) "
        f"FROM {grantee}",
        f"REVOKE EXECUTE ON FUNCTION {_record_checkpoint(tables)} FROM {grantee}",
        f"REVOKE EXECUTE ON FUNCTION {_record_bundle_manifest(tables)} FROM {grantee}",
        _erase_privilege(tables, grantee, grant=False),
        f"REVOKE ALL ON {names} FROM {grantee}",
        f"GRANT USAGE ON SCHEMA {_PREPARER.quote_schema(tables.schema)} TO {grantee}",
        f"GRANT SELECT ON {names} TO {grantee}",
    ]


def _revoke_statements(tables: LedgerTables, grantee: str) -> list[str]:
    """Revoke the functions no role but the owner calls."""
    return [
        f"REVOKE EXECUTE ON FUNCTION {_name(tables, function)}({arguments}) "
        f"FROM {grantee}"
        for function, arguments in (
            (_schema.APPEND_ENTRIES_FUNCTION, _schema.APPEND_ARGUMENTS),
            (_schema.CREATE_CHAIN_FUNCTION, _schema.CREATE_CHAIN_ARGUMENTS),
            (_schema.CHANGE_CONFIG_FUNCTION, _schema.CHANGE_CONFIG_ARGUMENTS),
            (_schema.CLUSTER_IDENTITY_FUNCTION, _schema.CLUSTER_IDENTITY_ARGUMENTS),
            (_schema.DETECT_RESTORE_FUNCTION, _schema.DETECT_RESTORE_ARGUMENTS),
            (
                _schema.RECORD_MAINTENANCE_FUNCTION,
                _schema.RECORD_MAINTENANCE_ARGUMENTS,
            ),
            (_schema.RECORD_RESTORE_FUNCTION, _schema.RECORD_RESTORE_ARGUMENTS),
            (_schema.CONFIRM_UPGRADE_FUNCTION, _schema.CONFIRM_UPGRADE_ARGUMENTS),
        )
    ]


def _record_checkpoint(tables: LedgerTables) -> str:
    name = _name(tables, _schema.RECORD_CHECKPOINT_FUNCTION)
    return f"{name}({_schema.RECORD_CHECKPOINT_ARGUMENTS})"


def _record_bundle_manifest(tables: LedgerTables) -> str:
    name = _name(tables, _schema.RECORD_BUNDLE_MANIFEST_FUNCTION)
    return f"{name}({_schema.RECORD_BUNDLE_MANIFEST_ARGUMENTS})"


def _erase_privilege(tables: LedgerTables, grantee: str, *, grant: bool) -> str:
    erase = f"{_name(tables, _schema.ERASE_FUNCTION)}({_schema.ERASE_ARGUMENTS})"
    if grant:
        return f"GRANT EXECUTE ON FUNCTION {erase} TO {grantee}"
    return f"REVOKE EXECUTE ON FUNCTION {erase} FROM {grantee}"


def create_ledger_sql(tables: LedgerTables) -> str:
    """``create_ledger_statements`` as one SQL script."""
    return "".join(f"{statement};\n" for statement in create_ledger_statements(tables))


@explains_permissions
def create_ledger_tables(connection: Connection, tables: LedgerTables) -> None:
    """Execute ``create_ledger_statements`` on ``connection``.

    Runs in the connection's current transaction; the caller commits.
    Running it again replaces the functions and keeps the tables.

    Args:
        connection: Connection to run on, such as Alembic's ``op.get_bind()``.
        tables: The ledger tables, from ``build_ledger_tables``.
    """
    for statement in create_ledger_statements(tables):
        _pg.execute_ddl(connection, statement)


@explains_permissions
def drop_ledger_tables(connection: Connection, tables: LedgerTables) -> None:
    """Execute ``drop_ledger_statements`` on ``connection``.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
    """
    for statement in drop_ledger_statements(tables):
        _pg.execute_ddl(connection, statement)
