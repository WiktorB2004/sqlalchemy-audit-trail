# Ledger format, version 1

This page specifies the ledger: the entries `audit_trail.ledger` appends, their leaves and tree, the package's own entry types, checkpoints and erasure journals, the checks `ledger.verify()` makes, and the bundle of stream type `"ledger"` that `ledger.export_bundle()` writes and `verify_bundle()` checks without the database. With it and the [test vectors](#test-vectors), a verifier can be written in another language.

The canonical JSON encoding and the commitments are specified in the [canonical encoding spec](canonical.md), signed notes, key ids, key histories, host files and the manifest in the [bundle format spec](bundle-v1.md). This page relies on both and does not repeat them.

## Conventions

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) when, and only when, they appear in capitals. `SHA-256`, `||`, `canonical(v)`, base64, timestamps, JSON, numbers and integers are as in the [bundle format spec](bundle-v1.md#conventions), with these rules for the ledger:

- A **timestamp** is read only in exactly the form `YYYY-MM-DDTHH:MM:SS.ffffffZ`, of a real date of the proleptic Gregorian calendar from year 0001, an hour up to 23 and a minute and a second up to 59. Text in any other form, even one naming the same instant (`+00:00` for `Z`, fewer fraction digits, a space before or after), is not a timestamp. A ledger reader MUST NOT be more lenient, unlike the reference reader of audit bundles.
- An **integer** has no fraction and no exponent: `1.0` and `1e0` are numbers that are not integers. An integer this page reads, a field of a bundle record or an attribute of a package entry, MUST fit a signed 64-bit integer, from −2<sup>63</sup> to 2<sup>63</sup> − 1. One outside that range makes the bundle malformed, or fails the entry with `MALFORMED_ENTRY`, as a value that is not an integer would. Integers in the attributes of other entries are not read, and may be of any size. Nor does the rule bind the integers inside the text of a carried `journal` or the text of a `system_identifier`.
- A **UUID** is 32 hexadecimal digits in groups of 8, 4, 4, 4 and 12 joined by `-`, in either case, without braces or a prefix. It is canonical in lowercase.
- **base64** is read strictly, as the bundle format spec says: only the alphabet and `=` padding, a length that is a multiple of 4. It is canonical when it is what encoding the decoded bytes gives, that is, when the unused bits of its last character are zero.

LF is the byte `0x0A`. **Failing** means adding a finding of a failure kind to the report, and **noting** adding a finding of a note kind; neither stops the verification.

## Chains and entries

A ledger holds named **chains**. A chain name matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`: it holds no space, line break or `/`. Each chain is a log of **entries** numbered by `seq`, gapless from 1, in **incarnations** numbered from 1: a restore of the database starts a new one, and the sequence and the tree go on across it.

### The body

An entry's **body** is the canonical encoding of a JSON object with exactly these members:

| Member | Value |
|---|---|
| `actor` | Text, or `null`: the principal that submitted the entry |
| `attributes` | An object: the fields never erased. The package checks only that they encode canonically |
| `commitments` | An object from group name to base64 of 32 bytes: one commitment per erasable payload group |
| `declared_at` | A timestamp: the time the writer declares |
| `id` | A UUID, lowercase and hyphenated: the entry id, stable before the entry is appended |
| `type` | Text matching `^[A-Za-z][A-Za-z0-9_.-]{0,127}$`. Types starting with `ledger.`, in any case, are the package's |
| `type_version` | An integer from 1 to 999999999 |

A group name matches `^[a-z][a-z0-9_]{0,63}$`. The body is stored as written, byte for byte; the queryable columns of the entry table are copies of it.

Each member is **of its type** when it is the JSON value the table names, in the forms of the [conventions](#conventions): `actor` a string or `null`, `attributes` and `commitments` objects, each key of `commitments` a group name and each commitment a string that decodes as base64 to 32 bytes, `declared_at` a timestamp, `id` a UUID, `type` a string matching its pattern, `type_version` an integer in its range. The body is read as UTF-8 JSON text; an object with a key twice keeps its last value, and `NaN`, `Infinity` and `-Infinity` read as numbers that are not integers. A body that is not UTF-8, not JSON, or not an object with exactly these members, each of its type, is **malformed**. A body that is not malformed is **canonical** when it is byte for byte `canonical` of the value it parses to, its `id` is in lowercase and each commitment is canonical base64; a value that has no canonical encoding (a string holding U+0000, say) is not canonical.

### Payload and commitments

Each payload group's value `v` is stored apart from the body, as `canonical(v)` with a fresh 16-byte salt, and the body commits to it as an integrity commitment does ([commitments](canonical.md#commitments)) over the stored bytes:

```text
SHA-256("sqlalchemy-audit-trail/commit/v1" || 0x00 || u8(len(group)) || group || salt || canonical(v))
```

Erasing an entry deletes its payload rows, value and salt. The commitment stays in the body, so the leaf does not change.

### The leaf and the tree

The **leaf input** of an entry is

```text
"sqlalchemy-audit-trail/ledger-entry/v1" LF chain LF incarnation LF seq LF append_time LF body
```

where `chain` is the chain name, `incarnation`, `seq` and `append_time` are decimal ASCII integers without leading zeros, `append_time` in microseconds since 1970-01-01T00:00:00Z, with a `-` sign when it is negative (a time before 1970) and no sign otherwise, and `body` the stored body bytes. The append time is the time the append function read under the chain's lock. The **leaf hash** is the RFC 6962 leaf, `SHA-256(0x00 || leaf input)`.

A chain's **tree** is the RFC 6962 Merkle tree of its leaf hashes in `seq` order, `seq` 1 being leaf 0. Node `(level, index)` is the tree hash of leaves `[index * 2^level, (index + 1) * 2^level)`, level 0 being the leaf hash. The **head** of size `n` is `(n, root)`, the root of the tree of the first `n` entries; a new incarnation shares the tree with the one before it. Inclusion and consistency proofs are those of RFC 9162, section 2.1; the [Merkle vectors](https://github.com/WiktorB2004/sqlalchemy-audit-trail/tree/main/docs/spec/vectors/merkle) give roots, frontiers and proofs.

## Package entry types

Each package entry has no commitments and `type_version` 1. The entries the database functions write themselves (`ledger.incarnation_started`, `ledger.cluster_changed`, `ledger.maintenance`, `ledger.bundle_manifest`, `ledger.restored` and `ledger.upgrade_confirmed`) have a `declared_at` not after their append time; the first two have a `null` actor.

| Type | Attributes | Written by |
|---|---|---|
| `ledger.chain_started` | The chain's config, whole: `detect_restores` (boolean), `precondition` (text or `null`), `protected_types` (array of types), `reason_codes` (array of reason codes, none starting with `ledger.` in any case), as `ChainConfig.as_dict()` gives it. Exactly entry 1 | `create_chain` |
| `ledger.config_changed` | A whole config as above, with the `detect_restores` of the config before it | `change_config` |
| `ledger.erased` | `entry_id`, `incarnation` and `seq` of the erased entry, and its `reason_code`; a [re-applied receipt](#restores) has a fifth, `reapplies` | `erase`, `record_restore` |
| `ledger.incarnation_started` | `cause` (`new_cluster`, `recreated` or `new_timeline`), `from` and `to`, two cluster identities. The first entry of an incarnation | restore detection |
| `ledger.cluster_changed` | `from` and `to`, two cluster identities that show a `pg_upgrade` | restore detection |
| `ledger.maintenance` | `incarnation`, the one it was appended in, and `reason`, a reason code | `record_maintenance` |
| `ledger.upgrade_confirmed` | `entry_id`, `incarnation` and `seq` of the `ledger.cluster_changed` entry it confirms | `confirm_upgrade` |
| `ledger.checkpoint` | `note`: a signed [checkpoint](#checkpoints) of a head of the chain | `record_checkpoint` |
| `ledger.bundle_manifest` | `sha256`: canonical base64 of the 32-byte [host-files digest](#the-host-files-digest) of a bundle | `record_bundle_manifest` |
| `ledger.restored` | `checkpoint`, `incarnation`, `restored_size`, `journal`, `lost`, `proven`, `proof` and `reapplied`: see [restores](#restores) | `record_restore` |

A cluster identity is `{"server_major": integer, "system_identifier": decimal text, "table_oid": integer, "timeline": integer}`. The system identifier is the text of an integer: an optional `-` sign, then `0` or digits without a leading zero. Two identities are compared as the integers they name, so `"-0"` and `"0"` are the same system identifier. Restore detection compares the identity stored before with the one observed and applies the first rule that matches: the table OID changed, cause `new_cluster` when the system identifier changed too, else `recreated`; the system identifier changed and the major version is higher, `ledger.cluster_changed`; the system identifier changed, `new_cluster`; the timeline changed, `new_timeline`. A reason code matches `^[A-Za-z][A-Za-z0-9_.-]{0,63}$`.

The `ledger.cluster_changed` rule assumes that a new system identifier with a higher major version and the same table OID is a `pg_upgrade`, which keeps the data files. A data-only restore of an older dump into a fresh cluster of a higher major version, its ledger tables created by the same migrations, gives the same identities: a fresh cluster gives out OIDs in the same order. The entries written after the dump are then lost with no new incarnation. So a `ledger.cluster_changed` stays **unconfirmed** until a `ledger.upgrade_confirmed` entry names it: the chain's owner appends one after checking the chain against a checkpoint taken just before the upgrade. Appends go on either way. `confirm_upgrade` refuses an entry that is not a `ledger.cluster_changed` and one confirmed already.

### Restores

A restore brings a chain back to an earlier size, the **restored size** `R`. A signed [checkpoint](#checkpoints) kept off the database may name a larger size `C`: the entries from `R + 1` to `C` are the **lost range**, their receipts lost with them, and the restored payload rows bring back what those receipts erased. `record_restore` appends `ledger.restored` and, in the same call, one re-applied receipt per erasure it applies again, consecutive after it.

`ledger.restored` has exactly these attributes:

| Attribute | Value |
|---|---|
| `checkpoint` | The signed checkpoint note of the history the restore lost part of, of size `C` |
| `incarnation` | The incarnation the entry explains: its own |
| `restored_size` | `R`, an integer |
| `journal` | When `C > R`, the text of the checkpoint's [erasure journal](#erasure-journals) in its canonical form, as `record_restore` was given it, or `null` when none was; when `C <= R`, `null` |
| `lost` | `[R + 1, C]` when `C > R`, else `null` |
| `proven` | The **proven-shared prefix**, `{"root": base64 of 32 bytes, "size": m}` with `m` at least 1, or `null` when nothing is proven |
| `proof` | The **proof steps**, an array of `{"path": [base64 of 32 bytes, ...], "root": base64 of 32 bytes, "size": integer}` |
| `reapplied` | The number of re-applied receipts that follow it, at least 0 |

**The incarnation.** When restore detection started the current incarnation with `ledger.incarnation_started` and it holds no `ledger.restored` yet, `ledger.restored` explains that incarnation, and `R` is the `seq` before its first entry. A `ledger.maintenance` entry already in the incarnation does not change this: it explains the incarnation too, and `ledger.restored` still explains it rather than starting another. Otherwise (the incarnation was not started by restore detection, or holds a `ledger.restored` already) `ledger.restored` starts a new incarnation itself, as its first entry, and `R` is the size the host gives, or the chain's size before the entry. So an incarnation holds at most one `ledger.restored`, and one that explains it rather than starting it is in an incarnation that a `ledger.incarnation_started` started. An entry of type `ledger.restored` takes its incarnation even when its body or attributes are malformed: a `ledger.restored` after it may not explain that incarnation.

**The proven-shared prefix.** The first `m` entries are proven to be the first `m` of the checkpoint's tree:

- when `C <= R`, the stored tree of size `C` has the checkpoint's root: `proven` is `{"root": the checkpoint's root, "size": C}`, `proof` is empty and `lost` is `null`;
- when `C > R`, the nodes a consistency proof up to `C` needs were lost with the entries, so the database proves nothing by itself: `proven` is `null` and `proof` empty, unless the host gives consistency proofs taken before the restore. Then `m <= R`, `proven.root` is the stored tree's root at `m`, and the steps lead from `(m, proven.root)` to `(C, checkpoint root)`: each step's `size` is above the size before it, its `path` is an RFC 9162 consistency proof from the size and root before it to its own `size` and `root`, and the last step is the checkpoint's size and root. The roots of the steps are trusted only through the proofs: the stored root at `m` and the signed root at `C` are the anchors.

**Re-applied receipts.** For each erasure of the checkpoint's [journal](#erasure-journals) whose target `seq` is in the proven prefix, and whose target still has payload and no receipt, the payload rows are deleted and a `ledger.erased` receipt appended with the erasure's `entry_id`, `incarnation`, `seq` and `reason_code`, and `reapplies`, the entry id (a UUID, lowercase and hyphenated) of the receipt it applies again. The chain's current config is not asked: the erasure was checked under the config of then.

**The committed journal.** The re-applied receipts are trusted only through the checkpoint, so a verifier checks them against the journal it commits to, as far as the chain shows it. When `C <= R`, the chain still holds every receipt up to `C`: the journal is the journal of those receipts, and the journal line MUST state its commitment; `record_restore` refuses a checkpoint whose line does not, so nothing is applied again there that the chain does not show erased already. When `C > R`, the receipts of the lost range are gone, and the entry carries the journal it was given: it MUST have the commitment of the journal line, name the chain and `C`, and its erasures with a `receipt` up to the proven size MUST be the journal of the chain's receipts up to that size. Its erasures with a `receipt` above the proven size cannot be checked against the chain: they are trusted through the checkpoint's signatures alone. So, given the keys to trust, a restore's checkpoint without a trusted signature fails (below).

## Checkpoints

A checkpoint is a [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint) carried as a signed note:

```text
<host origin>/<chain>/i<incarnation>
<size>
<base64 root>
[sqlalchemy-audit-trail/ledger-journal/v1 <base64 journal commitment>]
[extension lines]
```

- The **origin** names the host, the chain and the incarnation. The host origin is 1 to 200 printable ASCII characters without space or `+`, not ending in `/`; the chain holds no `/`, so the last two `/` split the origin. The incarnation is a decimal integer from 1 to 2<sup>31</sup> − 1 without leading zeros.
- The **size** is a decimal integer of at least 1 without leading zeros, and the **root** the canonical base64 of the 32-byte root of the tree of that size.
- The **journal line**, optional, states the commitment of the [erasure journal](#erasure-journals) of the size. It is a field of the package, not an extension line.
- **Extension lines** belong to the host, under the rules a writer of integrity's extension lines follows ([checkpoints](bundle-v1.md#checkpoints)): none is empty or only whitespace, holds a refused code point or an invisible letter, or starts with `sqlalchemy-audit-trail/` in any case, compared after Unicode case folding. A ledger reader applies the same rules, not the looser ones integrity's reader keeps for checkpoints 0.5.0 signed: a note with a line a writer refuses is not a checkpoint. Unassigned code points are those of the Unicode version the reader knows.

A note's signatures are checked as the bundle format spec says ([signed notes](bundle-v1.md#signed-notes)), and each key against its window in a key history at the checkpoint's size.

### Restore kits

A **restore kit** keeps together what [`record_restore`](#restores) needs of one checkpoint and the restored database may have lost: the signed note, its journal and consistency proofs taken while the nodes existed. The host keeps it off the database, next to the backups; `prepare_checkpoint` and `record_checkpoint` return the proof from the newest `ledger.checkpoint` entry at or below the checkpoint's size, or from a size the host gives. Its text is JSON, written as `canonical` JSON, with exactly these members:

| Member | Value |
|---|---|
| `checkpoint` | The signed checkpoint note |
| `journal` | The members of the canonical form of the [journal](#erasure-journals) the note's journal line commits to, or `null` when it has none |
| `proof` | The steps, in order: `{"new_root": base64, "new_size": integer, "old_root": base64, "old_size": integer, "path": [base64, ...]}`, each hash of 32 bytes |
| `v` | `1` |

A kit is well formed when the journal is present exactly when the note has a journal line, is of the note's chain and size, and has the commitment the line states; and the steps go up from a size of at least 1, each starts at the size and root where the one before ends, its path is an RFC 9162 consistency proof between its own two roots, and the last ends at the note's size and root. Nothing in a kit is trusted for being there: `record_restore` checks the note's signatures, and the steps from the restored tree's root at the first `old_size` to the note's root, as [restores](#restores) say; the roots between are anchored only through the proofs.

## Erasure journals

The journal of size `n` lists every `ledger.erased` receipt that is itself one of the first `n` entries, its own `seq` at most `n`, all incarnations together. The `seq` of the entry a receipt erases does not count: a receipt at `n + 1` erasing an entry at or below `n` is not in the journal of size `n`. Its canonical form is

```text
canonical({"chain": chain, "erasures": [item, ...], "size": n, "v": 1})
```

with one item per receipt, sorted by `receipt`: `{"entry_id", "incarnation", "reason_code", "receipt", "receipt_id", "seq"}`, where `receipt` and `receipt_id` are the receipt's `seq` and entry id and the others its attributes. A re-applied receipt is listed as any other; the item does not carry `reapplies`. A receipt whose attributes are not exactly the four of a receipt, and maybe `reapplies`, is left out. The **commitment** is `SHA-256("sqlalchemy-audit-trail/ledger-journal/v1" || 0x00 || form)`.

## Verification

### What is checked

A verifier reads the entries in `seq` order and checks, for each entry:

1. **Sequence.** `seq` follows the one before (`SEQ_GAP`, with the first `seq` missing), and the entries stop at the size the run is bounded by (`SEQ_GAP`). A ledger bundle verifier stops at the first missing `seq` (see [verifying a ledger bundle](#verifying-a-ledger-bundle)); a database verifier reads on.
2. **Body.** It is not [malformed](#the-body) (`MALFORMED_ENTRY`), and it is canonical (`NON_CANONICAL`). A malformed body is not checked further: steps 5 and 6 skip it, and its type counts as none.
3. **Start.** Entry 1 is `ledger.chain_started` (`CHAIN_START_MISSING`). The chain starts in incarnation 1 and the incarnation goes up by one only at a `ledger.incarnation_started` or `ledger.restored` entry; a `ledger.incarnation_started` always starts one (`INCARNATION_MISMATCH`). An append time earlier than the entry before's is noted (`CLOCK_BACK`).
4. **Leaf.** The leaf hash of the leaf input is the stored leaf hash (`LEAF_MISMATCH`). The tree is built from the leaf hashes computed, not the stored ones.
5. **Payload.** Each payload row's commitment is the body's for its group, the group is one the body commits to, the salt is 16 bytes (`COMMITMENT_MISMATCH`), and the value is canonical (`NON_CANONICAL`). A committed group without a row needs a `ledger.erased` receipt naming the entry (noted `ERASED`), or fails with `PAYLOAD_MISSING`.
6. **Package entries**, by type:
    - every one of a type this page lists has no commitments and `type_version` 1, and, for those the functions write, the actor and `declared_at` above (`MALFORMED_ENTRY`);
    - a config entry holds a whole config; `ledger.chain_started` is entry 1 only; `ledger.config_changed` keeps `detect_restores` (`MALFORMED_ENTRY`). A config entry that holds a whole config becomes the chain's config, also when it fails for another reason, such as changing `detect_restores`;
    - a receipt has exactly its four attributes, or those and `reapplies`: `entry_id` a UUID in lowercase, `incarnation` and `seq` integers, `reason_code` a string, `reapplies` a UUID in lowercase (`MALFORMED_ENTRY`). Its **target** is the entry at its `seq`, which MUST be below the receipt's own; it names an earlier entry with that entry's id and incarnation, not of a package type nor of a type the config protects, whose body commits to payload and that has no payload row left, that no earlier receipt named by the same `entry_id`, with a reason code the config allows (`RECEIPT_MISMATCH`). When its target exists, has its `entry_id`, and no earlier receipt named that `entry_id`, the target is noted `ERASED` (its `seq` and `entry_id`) and its missing payload is explained; so it is wherever the target is, before the run or the scope too, and also when the receipt fails for another reason. A re-applied receipt (one with `reapplies`) is not checked against the config's protected types and reason codes, but MUST be one of the receipts the `ledger.restored` before it announced, its target `seq` MUST be at most that entry's proven size, 0 when `proven` is `null`, and the [committed journal](#restores) of that entry MUST hold an erasure whose `receipt_id` is its `reapplies`, with its `entry_id`, `incarnation`, `seq` and `reason_code`; with no committed journal, no receipt may be re-applied (`RECEIPT_MISMATCH`);
    - `ledger.incarnation_started` and `ledger.cluster_changed` have exactly their attributes and two identities; the cause, or the `pg_upgrade`, is what restore detection gives for them; their `from` is the `to` of the identity entry before (`MALFORMED_ENTRY`), counting only one that has exactly its attributes and two identities. `ledger.cluster_changed` is noted `CLUSTER_CHANGED`;
    - `ledger.upgrade_confirmed` has exactly its three attributes, `entry_id` a UUID in lowercase, `incarnation` and `seq` integers (`MALFORMED_ENTRY`). Its **target** is the entry at its `seq`, read as a receipt's target is, which MUST be below its own; it is a `ledger.cluster_changed` with that `entry_id` and incarnation, and no earlier `ledger.upgrade_confirmed` of the run confirmed it (`MALFORMED_ENTRY`). A confirmation that fails confirms nothing, and does not keep a later one from confirming;
    - `ledger.maintenance` has exactly its attributes, its incarnation the one it was appended in (`MALFORMED_ENTRY`); it explains that incarnation, and a `ledger.restored` later in the same incarnation explains it too, without starting another (see [the incarnation](#restores));
    - `ledger.checkpoint` has exactly a `note` that reads as a checkpoint (`MALFORMED_ENTRY`); its origin names the chain and the entry's incarnation, its size is in that incarnation and below the entry's `seq`, its root is the tree's at that size, by a consistency proof to the tree read so far, and its journal line states the commitment of the journal of the receipts up to its size (`CHECKPOINT_MISMATCH`). Every signature of a known key verifies (`BAD_SIGNATURE`) inside its window (`KEY_NOT_VALID`, `KEY_COMPROMISED`); a checkpoint with no signature of a known key is noted `UNCHECKED_SIGNATURES`;
    - `ledger.bundle_manifest` has exactly `sha256`, canonical base64 of 32 bytes (`MALFORMED_ENTRY`);
    - `ledger.restored` has exactly its attributes, each of its type: a `checkpoint` that reads as a checkpoint, integers `incarnation`, `restored_size` and `reapplied` (at least 0), a `journal` of `null` or the canonical text of a journal, a `lost` of `null` or two integers, a `proven` of `null` or a size of at least 1 and a root, and steps of a size, a root and a path (`MALFORMED_ENTRY`). Then, with `C` the size of its checkpoint and `R` its `restored_size` (`RESTORE_MISMATCH`): the checkpoint's origin names the chain and an incarnation below the entry's; `incarnation` is the entry's own; when the entry starts its incarnation, `1 <= R < seq`, else a `ledger.incarnation_started` started the incarnation, the incarnation holds no `ledger.restored` before the entry, and `R` is the `seq` before the first entry of the incarnation; `lost` is `[R + 1, C]` when `C > R`, else `null`; when `C <= R`, `proven` is `C` and the checkpoint's root and `proof` is empty; when `C > R`, a `null` `proven` has an empty `proof`, and otherwise its size is at most `R` and the steps lead from it to the checkpoint as [restores](#restores) say; a proven root of a size below the entry's `seq` is the tree's at that size, by a consistency proof to the tree read so far; when `C <= R`, `journal` is `null` and a journal line states the commitment of the journal of the receipts up to `C`; when `C > R`, a `journal` that is not `null` is the one the journal line commits to, of the chain at `C`, and lists the receipts up to the proven size as the chain holds them; and the `reapplied` entries after it are re-applied receipts, before the run ends. Its signatures are checked as a `ledger.checkpoint`'s (`BAD_SIGNATURE`, `KEY_NOT_VALID`, `KEY_COMPROMISED`, `UNCHECKED_SIGNATURES`), except that when the verifier is given both trusted keys and a key history, or signatures are required, a checkpoint with no signature of a trusted key fails with `RESTORE_MISMATCH` instead of being noted, and that when it is given trusted keys alone, a checkpoint with no signature at all fails with `RESTORE_MISMATCH` too: `record_restore` never records one. "No signature of a trusted key" is the condition a `ledger.checkpoint` is noted `UNCHECKED_SIGNATURES` under: no signature line of a key the verifier is given. A signature of a trusted key outside its window in the key history is a signature of a trusted key: it fails with `KEY_NOT_VALID` or `KEY_COMPROMISED` only. It explains its incarnation;
    - a `ledger.` type the verifier does not know is noted `UNKNOWN_TYPE`, and nothing more is checked of it as a package entry.

At the end, an incarnation that a `ledger.incarnation_started` of the entries read started and no `ledger.maintenance` or `ledger.restored` explains is noted `UNEXPLAINED_INCARNATION` (an incarnation started before the run is not: a bundle's `context.jsonl` carries no `ledger.maintenance`, so whether one explains it cannot be told), and a `ledger.cluster_changed` of the run that no `ledger.upgrade_confirmed` of the run confirms is noted `UNCONFIRMED_UPGRADE` (its `seq` and `entry_id`): the report stays valid, with notes. A second confirmation is caught only when the run reads both; a run after an earlier head, or a bundle's scope, may hold the second alone. A database verifier also compares the stored nodes, the state row and the config table with what it rebuilt, and checks the trusted checkpoints it is given against the stored tree, after their signatures as a bundle verifier's step 5 says: each names the chain, is at most the size the run is bounded by (`TRUNCATED`), and its root is the stored tree's at its size, in the incarnation its origin names, by the stored frontier of its size and a consistency proof from the stored nodes (`CHAIN_MISMATCH`). The report is `ANCHORED` when one matches, and the entries after the largest one that matched are noted `UNANCHORED_TAIL`.

### Findings

| Kind | Failure or note | Raised when | Fields | In a bundle |
|---|---|---|---|---|
| `SEQ_GAP` | Failure | Entries are missing, in the middle or at the end | `seq` | Yes |
| `LEAF_MISMATCH` | Failure | A stored leaf hash is not the leaf of the entry | `seq`, `entry_id` | Yes |
| `MALFORMED_ENTRY` | Failure | A body, or a package entry, is not in its form | `seq`, `entry_id` | Yes |
| `NON_CANONICAL` | Failure | A body or a payload value is not its canonical encoding | `seq`, `entry_id`, `group` | Yes |
| `COLUMN_MISMATCH` | Failure | A queryable column is not the body's | `seq`, `entry_id` | No |
| `COMMITMENT_MISMATCH` | Failure | A payload row does not match its commitment | `seq`, `entry_id`, `group` | Yes |
| `PAYLOAD_MISSING` | Failure | A committed group has no row and no receipt | `seq`, `entry_id` | Yes |
| `RECEIPT_MISMATCH` | Failure | A receipt does not match its target or the config | `seq`, `entry_id` | Yes |
| `CHAIN_START_MISSING` | Failure | Entry 1 is not `ledger.chain_started` | `seq`, `entry_id` | Yes |
| `INCARNATION_MISMATCH` | Failure | An incarnation is not started by its entry | `seq`, `entry_id` | Yes |
| `NODE_MISMATCH` | Failure | A stored node is missing or wrong | `level`, `index` | No |
| `ROOT_MISMATCH` | Failure | The state row's root is not the entries' | none | No |
| `STATE_MISMATCH` | Failure | The state row's frontier or last append time is not the entries' | none | No |
| `CONFIG_MISMATCH` | Failure | The config table is not the newest config entry's | none | No |
| `TRUNCATED` | Failure | An earlier head, or a trusted checkpoint, is above the entries read | `seq` | Yes |
| `CHAIN_MISMATCH` | Failure | An earlier head, a trusted checkpoint or a context entry is not of the tree | `seq` | Yes |
| `CHECKPOINT_MISMATCH` | Failure | A `ledger.checkpoint` entry does not match the chain | `seq`, `entry_id` | Yes |
| `BAD_SIGNATURE` | Failure | A signature of a known key does not verify | `seq`, and `entry_id` for an entry's checkpoint | Yes |
| `KEY_NOT_VALID` | Failure | A key signed outside its window | `seq`, and `entry_id` for an entry's checkpoint | Yes |
| `KEY_COMPROMISED` | Failure | A key signed at or after `compromised_from` | `seq`, and `entry_id` for an entry's checkpoint | Yes |
| `RESTORE_MISMATCH` | Failure | A `ledger.restored` entry does not match the chain, its checkpoint or the re-applied receipts after it | `seq`, `entry_id` | Yes |
| `MANIFEST_MISMATCH` | Failure | A bundle entry does not match the manifest, or the manifest is not of the hash given | none | Only |
| `UNKNOWN_KEY` | Failure | A checkpoint given is signed only by unknown keys | `seq` | Yes |
| `CLOCK_BACK` | Note | An entry was appended earlier than the one before | `seq`, `entry_id` | Yes |
| `ERASED` | Note | A receipt explains an entry's missing payload | `seq`, `entry_id` | Yes |
| `UNEXPLAINED_INCARNATION` | Note | No `ledger.maintenance` or `ledger.restored` explains an incarnation | `seq` | Yes |
| `CLUSTER_CHANGED` | Note | A `ledger.cluster_changed` entry | `seq`, `entry_id` | Yes |
| `UNCONFIRMED_UPGRADE` | Note | No `ledger.upgrade_confirmed` confirms a `ledger.cluster_changed` entry | `seq`, `entry_id` | Yes |
| `UNKNOWN_TYPE` | Note | A package type this verifier does not check | `seq`, `entry_id` | Yes |
| `UNCHECKED_SIGNATURES` | Note | A checkpoint entry has no signature of a known key | `seq`, `entry_id` | Yes |
| `OUT_OF_SCOPE` | Note | A bundle cannot check something outside its scope | `seq`, and `entry_id` for a receipt, `count` for re-applied receipts | Only |
| `UNANCHORED` | Note | A host file is under a manifest that is not anchored | none | Only |
| `UNANCHORED_TAIL` | Note | Entries come after the newest trusted checkpoint that matched | `seq`, `count` | Yes |

A finding about an entry names it by `seq` and `entry_id`. In a bundle, the `entry_id` is read from the body: its `id` when the body is a JSON object whose `id` is a UUID, written in lowercase, even when the body is otherwise malformed; else the zero UUID, `00000000-0000-0000-0000-000000000000`. A database verifier gives the stored column. The signature findings of a checkpoint inside a `ledger.checkpoint` or `ledger.restored` entry have that entry's `seq` and `entry_id`; those of a checkpoint given or of a line of `checkpoints.jsonl` have the checkpoint's size as `seq` and no `entry_id`; those of the manifest are as the bundle format spec says (`BAD_SIGNATURE` without `seq`, the others with `last`).

A report holds each finding about an entry, one with an `entry_id`, once: two such findings of the same kind with the same fields are one, whatever their `detail`. So a body that is not canonical for two reasons, or a package entry malformed in two ways, has one finding. A finding without an `entry_id` is reported each time the steps below raise it: once per host file for `UNANCHORED`, say. A finding never holds a stored value or a salt. The order of findings and the wording of their `detail` are not part of the format.

## Bundles of stream type `ledger`

A ledger bundle is a bundle of [version 1](bundle-v1.md) whose `header.json` has `stream_type` `"ledger"`. The zip rules, the `.jsonl` and `.json` rules, the line limit, `keys.json`, the `host/<name>` files and `manifest.note` are those of the bundle format spec, with the chain name as the manifest's `chain`. Its entries MUST be these, in this order:

| # | Entry | Holds |
|---|---|---|
| 1 | `header.json` | The version, the stream type, the chain and the scope |
| 2 | `entries.jsonl` | The entries in scope |
| 3 | `context.jsonl` | Entries outside the scope, or read out of order, that the checks need |
| 4 | `nodes.jsonl` | Hashes of the tree before the scope |
| 5 | `checkpoints.jsonl` | Checkpoints, as signed notes |
| 6 | `keys.json` | Key ids and a key history |
| 7 | `host/<name>` | Zero or more files of the writer |
| 8 | `manifest.note` | The SHA-256 and size of every other entry |

A reader needs random access: it reads `nodes.jsonl`, `context.jsonl` and `checkpoints.jsonl` before `entries.jsonl`.

### `header.json`

| Field | Value |
|---|---|
| `bundle_version` | `1` |
| `stream_type` | `"ledger"` |
| `chain` | The chain name |
| `scope` | `{"first": integer, "last": integer}`: the `seq` of the first and last entry in scope, `1 <= first <= last` |
| `created_at` | A timestamp; a reader does not read it |

The **start** of the scope is `first - 1`.

### Entry records

`entries.jsonl` holds every entry from `first` to `last`, in `seq` order, and `context.jsonl` entries outside it, in `seq` order, one **entry record** per line:

| Field | Value |
|---|---|
| `seq` | Integer, at least 1 |
| `incarnation` | Integer, at least 1 |
| `appended_at` | The append time, a timestamp |
| `body` | base64 of the body bytes as stored |
| `leaf_hash` | base64 of the stored leaf hash; one that is not 32 bytes is not malformed, but not the entry's leaf (`LEAF_MISMATCH`) |
| `payload` | The payload rows still stored, sorted by group, by Unicode code point (group names are ASCII, so this is also the order of UTF-16 code units and of bytes): `{"group": text, "salt": base64, "value": base64 of the stored bytes}` |

The columns a database stores as copies of the body are not carried: a reader takes them from the body.

`context.jsonl` holds:

- when the start is above 0, the entry at the start, the newest `ledger.chain_started` or `ledger.config_changed`, the newest `ledger.incarnation_started`, the newest `ledger.restored`, the newest `ledger.incarnation_started` or `ledger.cluster_changed`, and every `ledger.erased`, each up to the start; and the entry at the size of each checkpoint of `checkpoints.jsonl` below the start;
- the entry each receipt in scope erases, and the entry each `ledger.upgrade_confirmed` in scope names, also when it is in scope: a verifier reads such a target only from `context.jsonl`;
- each receipt after `last` that erases an entry in scope, each re-applied receipt after `last` up to the `seq` of the newest `ledger.restored` up to `last` plus its `reapplied`, and each `ledger.upgrade_confirmed` after `last` that names an entry in scope.

A context entry in scope MUST be byte for byte its line in `entries.jsonl`: the same bytes, the line feed included, so a line that differs only by whitespace or key order is not its line.

### `nodes.jsonl`

When the start is above 0: the hashes of the tree of the start's size that the checks need, as stored, sorted by `(level, index)`, one per line, `{"level": integer, "index": integer, "hash": base64 of 32 bytes}`, each node entirely before the start. They are the frontier of the start (one node per set bit of the start, largest first), the nodes of the inclusion proof of each context entry up to the start in the tree of the start, and the nodes before the start of the consistency proofs from the size of each checkpoint below the start: to the start for those of `checkpoints.jsonl`, to the entry's `seq` for `ledger.checkpoint` entries in scope; and, for each `ledger.restored` entry in scope whose proven size is below the start, those of the consistency proof from the proven size to the entry's `seq`. It is empty when the start is 0.

### `checkpoints.jsonl`

One checkpoint per line: `source`, `"given"` or `"chain"`; `seq`, the `seq` of the `ledger.checkpoint` entry that recorded it, or `null`; `note`, the checkpoint note; `proof`, `null` or `{"from": integer, "path": [base64 of 32 bytes, ...]}`. A writer includes the checkpoints it was given, the newest `ledger.checkpoint` entry up to the start, the newest `ledger.checkpoint` entry up to the start that is trusted when that one is not, and the `ledger.checkpoint` entries after `last` of a size up to `last`. The application role can record unsigned checkpoints, so the newest entry alone could leave the signed one out. Trusted is the writer's judgment from the keys it is given: the reference writer takes a checkpoint whose signatures verify under its verifier, each key in its window of the key history; without a verifier, one with a signature line of a key the key history gives a window at its size; without either, one with a signature line. `source` and `seq` are informative.

A `proof` links the line to another: `from` is the 0-based number of a line of `checkpoints.jsonl` whose checkpoint's size is below this line's, and `path` the RFC 9162 consistency proof from that checkpoint's size and root to this one's. A writer computes them from the chain's stored tree: of the lines whose checkpoint's root is the tree's root at its size, each gets the proof from the first such line of the next smaller size, and the others, those of the smallest such size among them, get `null`; so do the lines whose root is not the tree's. The proofs make a bundle a record of the [restore kits](#restore-kits)' proofs between its checkpoints.

### The host-files digest

The digest a `ledger.bundle_manifest` entry holds is

```text
SHA-256("sqlalchemy-audit-trail/ledger-host-files/v1" || 0x00 || canonical({"chain": chain, "files": [{"name": name, "sha256": base64, "size": integer}, ...]}))
```

over the host files in the order of the zip, not sorted, each with its entry name (`host/...`), the SHA-256 of its bytes and its size: what the manifest lists for them. `export_bundle` writes the host files in order of their names, and `record_bundle_manifest` hashes them in that order, so a bundle written with the same files has the digest recorded; a bundle holding them in another order has another digest.

### Malformed ledger bundles

A ledger bundle is malformed, an error and not a report, when it is malformed as the bundle format spec says for the zip, the lines, the host files, `keys.json` and `manifest.note`, or when:

- `header.json` has another `bundle_version`, a `chain` that is not a chain name (it does not match the [pattern](#chains-and-entries)), or a scope that is not a range of entries;
- an entry record has a field of the wrong type (an `appended_at` that is not a [timestamp](#conventions) in exactly its form among them), or a payload whose groups are not distinct and sorted;
- a record of `entries.jsonl` has a `seq` outside the scope, from `first` to `last`, or not above the one before; a record of `context.jsonl` has a `seq` not above the one before; a context entry in scope is not byte for byte its line in `entries.jsonl`, when `entries.jsonl` has a line of its `seq` (a context entry in scope whose `seq` `entries.jsonl` lacks, after a gap, is not malformed: the run stops at the gap);
- a node is not at a position entirely before the start, is not 32 bytes, or comes twice;
- when the start is above 0, `nodes.jsonl` lacks a node of the start's frontier, or `context.jsonl` lacks the entry at the start;
- a checkpoint record has another `source`, a `seq` that is not an integer or `null`, or a note that is not a ledger checkpoint; or it has no `proof`, or a `proof` that is neither `null` nor an object of exactly an integer `from`, the number of another line whose checkpoint's size is below its own, and a `path` of 32-byte hashes.

### Verifying a ledger bundle

The inputs are those of an audit bundle but retention and the system severity: trusted keys, trusted checkpoints (ledger checkpoints), a key history, *require signatures* (every checkpoint used must be signed), and a manifest hash. A bundle verifier is always given trusted keys, which may be an empty set: the rules for a verifier given no trusted keys do not apply to it, so a `ledger.restored` checkpoint with no signature at all fails with `RESTORE_MISMATCH` also when the set is empty.

1. Read `manifest.note`, `header.json`, `nodes.jsonl`, `context.jsonl` and `checkpoints.jsonl`.
2. When the start is above 0, the tree starts from the frontier of the start; the entry before the scope is the context entry at the start; the config, the start of its incarnation and the last identity are those of the newest context entries above, up to the start, the start of the incarnation being the smaller `seq` of the newest `ledger.incarnation_started` and the newest `ledger.restored` that are in the incarnation of the entry before the scope, or 1. A `ledger.restored` in scope may explain that incarnation only when the newest `ledger.incarnation_started` up to the start is in it and the newest `ledger.restored` up to the start is not. A bundle whose `context.jsonl` holds no config entry up to the start is not malformed: the chain then has no config before the scope and allows no reason code, so a receipt in scope that is not re-applied fails with `RECEIPT_MISMATCH` until a config entry in scope gives a config. When the newest `ledger.restored` up to the start is followed, through the start, only by re-applied receipts of `context.jsonl`, and announced more of them, the scope starts inside its receipts: the rest of the count and its proven size carry into the check of the entries in scope. Each context entry up to the start MUST be in the tree of the start: an inclusion proof from `nodes.jsonl` of its leaf hash, computed from its record, against the frontier's root; otherwise fail with `CHAIN_MISMATCH` (`seq`, `entry_id`).
3. Check the entries of `entries.jsonl` as [above](#what-is-checked), the run bounded by `last`. The run stops at the first gap: when an entry's `seq` is not one above the one before (or above the start, for the first), it and the entries after it are not checked, only read for the form of the bundle, so the one `SEQ_GAP` is the first missing `seq`, and the **entries read** are those before the gap. After a gap the positions in the tree are no longer the `seq`, so nothing after it could be checked against a checkpoint. A receipt's target is read from `context.jsonl`, also when it is in scope: a receipt whose target `seq` `context.jsonl` lacks names no earlier entry (`RECEIPT_MISMATCH`), and its target's missing payload stays unexplained; so is a `ledger.upgrade_confirmed` entry's target (`MALFORMED_ENTRY`). The receipts up to the start, for journals and second receipts, are those of `context.jsonl`. A proof the checks need is built from the nodes the entries in scope close and from `nodes.jsonl`; a node that spans the start is folded from its halves. A `ledger.checkpoint` or `ledger.restored` entry whose consistency proof needs a node the bundle lacks fails with `CHECKPOINT_MISMATCH` or `RESTORE_MISMATCH`: only the trusted checkpoints of step 5 are noted `OUT_OF_SCOPE` for it.
4. A receipt in `context.jsonl` after `last` whose `entry_id` is that of an entry read whose payload is missing explains it with an `OUT_OF_SCOPE` note (`seq` of the entry, `entry_id`): it is outside the tree the bundle shows. The receipt is matched by its `entry_id` alone, a UUID in either case; its `seq` and `incarnation` are not compared. When a `ledger.restored` still awaits re-applied receipts after `last`, and the entries read end at `last`, the consecutive re-applied receipts of `context.jsonl` from `last + 1` on count for it, noted once as `OUT_OF_SCOPE` (`seq`: `last + 1`, `count`: how many) when there is at least one; those it still awaits then fail with `RESTORE_MISMATCH`. When the entries read end before `last`, at a gap, a `ledger.restored` still awaiting receipts fails with `RESTORE_MISMATCH`, and `context.jsonl` is not consulted for it. A `ledger.upgrade_confirmed` in `context.jsonl` after `last` whose `entry_id` and `seq` are those of a `ledger.cluster_changed` read and not confirmed (its `incarnation` is not compared) confirms it with an `OUT_OF_SCOPE` note (`seq` and `entry_id` of the cluster change) instead of `UNCONFIRMED_UPGRADE`.
5. Check the trusted checkpoints: the checkpoints given, those of `checkpoints.jsonl` with a signature line of a trusted key, and the notes of `ledger.checkpoint` entries in scope with one. Findings about the last group are those of step 3; for the others, as listed:
    - a size above `last`: note `OUT_OF_SCOPE` (`seq`: the size), not used;
    - unsigned: used if given and signatures are not required, else fail with `BAD_SIGNATURE` (`seq`) and do not use it; signed: verify the note, `UNKNOWN_KEY` or `BAD_SIGNATURE` (`seq`), and each verified key in its window at the size, `KEY_NOT_VALID` or `KEY_COMPROMISED` (`seq`); a failure means it is not used;
    - another chain in the origin: `CHAIN_MISMATCH` (`seq`);
    - a size below the start: its root must lead to the root of the start by a consistency proof from `nodes.jsonl`; when the bundle lacks a node of it, note `OUT_OF_SCOPE` (`seq`) and do not use it;
    - a size above the last entry read: `TRUNCATED` (`seq`);
    - otherwise its root must be the root of the tree of its size;
    - and the incarnation of the origin must be that of the entry at its size, when the bundle holds it. A root or incarnation that does not match: `CHAIN_MISMATCH` (`seq`).

    A note both given and in `checkpoints.jsonl` is checked once, by its note text, as the bundle format spec says for audit bundles.

    A checkpoint that passes **matches**. The report is `ANCHORED` when one matches. When the last entry read is after the largest size that matched, note `UNANCHORED_TAIL` (`seq`: one after that size, `count`: the entries after it).

    Every `proof` of `checkpoints.jsonl`, of a trusted checkpoint or not, MUST lead from the root of the line it names to the root of its own line by RFC 9162, section 2.1.4.2; otherwise fail with `CHAIN_MISMATCH` (`seq`: the size of its own line).
6. Check `keys.json` and [the manifest](bundle-v1.md#the-manifest-and-its-anchors) as an audit bundle's (`MANIFEST_MISMATCH`, `BAD_SIGNATURE`, `KEY_NOT_VALID`, `KEY_COMPROMISED`). The host files are anchored by a trusted signature of the manifest, by the manifest hash given, or by the log: a `ledger.bundle_manifest` entry in scope whose digest is the [host-files digest](#the-host-files-digest) of the host files read, at a `seq` up to the largest size a trusted checkpoint matched. Otherwise each host file is noted `UNANCHORED`.

The report has `status` (`FAILED` with any failure, else `VALID_WITH_NOTES` with any note, else `VALID`), `anchor`, `verified_to` (the `seq` of the last entry read, or the start when none was), `failures` and `notes`. The reference verifier also returns the head of the entries read and `since`, the start when it is above 0.

### What a ledger bundle verifier cannot check

- The stored columns, nodes, state row and config table: a bundle carries none of them, so it never reports `COLUMN_MISMATCH`, `NODE_MISMATCH`, `ROOT_MISMATCH`, `STATE_MISMATCH` or `CONFIG_MISMATCH`.
- That the context entries before the scope are the newest of their types, or that every receipt before the scope is there: they are proven to be in the tree, not to be all of it. A missing receipt shows only where a journal line commits to it.
- Receipts and upgrade confirmations after the scope: they are outside the tree the bundle shows, so they explain a missing payload, complete the re-applied receipts of a `ledger.restored` in scope, or confirm a cluster change in scope, only as a note.
- That a `ledger.upgrade_confirmed` in scope is the first to name its cluster change, when an earlier one is before the scope.
- The erasures a `ledger.restored` entry's journal lists above its proven size: no verifier can check them against the chain, only through the checkpoint's signatures.
- That the bundle is the real chain, without a trusted checkpoint.

## Stability

This format does not change within the 0.x minor releases after the one it ships in. A change to an encoding or a hash input gets a new domain tag; a change to the bundle layout gets a new bundle version. New package entry types are added as new types: a verifier that does not know one notes `UNKNOWN_TYPE`.

## Reference command line

`python -m audit_trail.integrity verify-bundle FILE --keys KEYFILE` reads the stream type and checks a ledger bundle too, with `--checkpoint` (a ledger checkpoint note), `--key-history`, `--manifest-sha256`, `--require-signatures`, `--require-anchor` and `--json`. `--retention`, `--transaction-retention` and `--system-severity` do not apply to a ledger bundle and exit with 2. A finding's `entry_id` prints as text. This section is informative.

## Test vectors

The vectors are under [`docs/spec/vectors/ledger/`](https://github.com/WiktorB2004/sqlalchemy-audit-trail/tree/main/docs/spec/vectors/ledger), each a bundle, `<name>.zip`, and a JSON file, `<name>.json`, with `description`, `bundle`, `options` (`keys`, `checkpoints`, `key_history`, `require_signatures`, `manifest_sha256`) and `expected` (`status`, `anchor`, `verified_to`, `failures`, `notes`, each finding with its kind and its fields that are not `null`, without `detail`), or `{"malformed": true}` for a bundle a verifier MUST refuse as [malformed](#malformed-ledger-bundles). A verifier passes a vector when it gives the same status, anchor and `verified_to`, and the same failures and notes in any order, each once; or, for a malformed one, when it refuses the bundle. Keys, entry ids, times and salts are fixed and the zip entries stored, so `tests/unit/ledger_vectors.py` (`uv run python -m tests.unit.ledger_vectors`) rebuilds the files byte for byte; a test fails when they differ, when a vector does not give its expected report, or when a kind a ledger bundle verifier reports has no vector.

Most vectors are built from one chain: `ledger.chain_started`, two notes with payload, a `ledger.bundle_manifest` of the host file, a `ledger.checkpoint` of size 4 signed by a trusted key, and a note. The restore vectors are built from a chain restored to size 4 after its history reached size 6, the receipt erasing entry 2 at 5 lost, under a signed checkpoint of size 6 with a journal line: `ledger.restored` at 5 starts incarnation 2 with the proven prefix of size 3 and a consistency proof from 3 to 6 kept before the restore, `ledger.restored` carries the journal, the receipt at 6 re-applies the lost erasure, and a note follows at 7.

| Vector | Shows |
|---|---|
| `valid` | `VALID`, `ANCHORED`: the whole chain, a checkpoint of its last entry given, the host file anchored by the log |
| `valid-range` | `VALID`: entries 3 to 6, from the frontier of size 2 and the context entries |
| `recorded-checkpoint-before-scope` | `ANCHORED`, `UNANCHORED_TAIL`: entry 6 alone, anchored by the checkpoint recorded at 5, of size 4, by a consistency proof from `nodes.jsonl` |
| `checkpoint-proofs` | `VALID`: two checkpoints in `checkpoints.jsonl`, the one of size 6 with the consistency proof from the one of size 4 |
| `checkpoint-proof-mismatch` | `CHAIN_MISMATCH`: that proof altered; both checkpoints still match |
| `manifest-sha256` | `VALID`: another host file, anchored by the manifest hash given |
| `manifest-signed` | `VALID`: another host file, under a manifest a trusted key signed |
| `manifest-mismatch` | `MANIFEST_MISMATCH`, `UNANCHORED`: the host file changed after the manifest |
| `unanchored` | `UNANCHORED`: another host file, under an unsigned manifest |
| `unanchored-tail` | `UNANCHORED_TAIL`: only the checkpoint recorded at 5 |
| `seq-gap` | `SEQ_GAP`: the entries end before the scope |
| `truncated` | `TRUNCATED`, `SEQ_GAP`: a checkpoint given above the entries read |
| `leaf-mismatch` | `LEAF_MISMATCH` |
| `malformed-entry` | `MALFORMED_ENTRY` |
| `non-canonical` | `NON_CANONICAL` |
| `commitment-mismatch` | `COMMITMENT_MISMATCH` |
| `payload-missing` | `PAYLOAD_MISSING` |
| `erased` | `ERASED`: a receipt, and a checkpoint with a journal line |
| `receipt-mismatch` | `RECEIPT_MISMATCH`, `ERASED` |
| `chain-start-missing` | `CHAIN_START_MISSING` |
| `incarnation-mismatch` | `INCARNATION_MISMATCH` |
| `chain-mismatch` | `CHAIN_MISMATCH`, `UNANCHORED_TAIL`: a checkpoint given with another root |
| `checkpoint-mismatch` | `CHECKPOINT_MISMATCH` |
| `bad-signature` | `BAD_SIGNATURE` |
| `key-not-valid` | `KEY_NOT_VALID` |
| `key-compromised` | `KEY_COMPROMISED` |
| `unknown-key` | `UNKNOWN_KEY` |
| `clock-back` | `CLOCK_BACK` |
| `unexplained-incarnation` | `UNEXPLAINED_INCARNATION` |
| `cluster-changed` | `CLUSTER_CHANGED`: a `pg_upgrade` at 2, confirmed by `ledger.upgrade_confirmed` at 3 |
| `unconfirmed-upgrade` | `CLUSTER_CHANGED`, `UNCONFIRMED_UPGRADE`: a `pg_upgrade` at 2 and no confirmation |
| `upgrade-confirmed-range` | `VALID`: entry 3 alone, the confirmation; the cluster change it names is in `context.jsonl` |
| `upgrade-confirmed-after-scope` | `CLUSTER_CHANGED`, `OUT_OF_SCOPE`: entries 1 and 2; the confirmation at 3 follows the scope |
| `upgrade-confirmed-twice` | `MALFORMED_ENTRY`, `CLUSTER_CHANGED`: a second confirmation of the same cluster change |
| `upgrade-confirmed-elsewhere` | `MALFORMED_ENTRY`, `CLUSTER_CHANGED`, `UNCONFIRMED_UPGRADE`: a confirmation naming entry 1, not a `ledger.cluster_changed` |
| `unknown-type` | `UNKNOWN_TYPE` |
| `unchecked-signatures` | `UNCHECKED_SIGNATURES` |
| `out-of-scope` | `OUT_OF_SCOPE`: a receipt after the scope, and a checkpoint given after it |
| `restored` | `ERASED`: a restore, its proven prefix and a re-applied receipt, the whole chain |
| `restored-range` | `ERASED`: entries 5 to 7; the proven prefix ends before the scope, its proof nodes in `nodes.jsonl` |
| `restored-receipt-range` | `ERASED`: entries 6 and 7; the scope starts at the re-applied receipt, the `ledger.restored` entry in `context.jsonl` |
| `restored-receipt-after-scope` | `OUT_OF_SCOPE`, `UNANCHORED_TAIL`: entries 1 to 5; the re-applied receipt follows the scope |
| `restore-mismatch` | `RESTORE_MISMATCH`, `ERASED`: a `ledger.restored` entry with another lost range |
| `restore-forged-journal` | `RESTORE_MISMATCH`, `RECEIPT_MISMATCH`, `ERASED`: a restore under a checkpoint at its restored size whose journal line commits to an erasure the chain's receipts do not hold, and the receipt re-applying it |
| `restore-unsigned` | `RESTORE_MISMATCH`, `ERASED`: the restored chain under an unsigned checkpoint, verified with trusted keys alone |
| `restore-unsigned-history` | `RESTORE_MISMATCH`, `ERASED`: the same, with a key history |
| `restore-unsigned-required` | `RESTORE_MISMATCH`, `ERASED`: the same, with signatures required |
| `restore-unknown-key` | `UNCHECKED_SIGNATURES`, `ERASED`: the restored chain under a checkpoint signed only by an unknown key, without a key history or signatures required |
| `restore-reapplied-elsewhere` | `RECEIPT_MISMATCH`, `ERASED`: a re-applied receipt naming the journal's receipt but erasing another entry |
| `restored-twice` | `RESTORE_MISMATCH`: a second `ledger.restored` explaining an incarnation that restore detection started and the first one explains |
| `id-uppercase` | `NON_CANONICAL`: a body `id` in uppercase; the finding names it in lowercase |
| `non-canonical-twice` | `NON_CANONICAL`: a body with a space and an `id` in uppercase, one finding |
| `type-version-fraction` | `MALFORMED_ENTRY`: a `type_version` of `1.0`, not an integer; the finding names the body's `id` |
| `declared-at-offset` | `MALFORMED_ENTRY`: a `declared_at` ending in `+00:00`, not a timestamp |
| `declared-at-no-fraction` | `MALFORMED_ENTRY`: a `declared_at` without fraction digits |
| `no-encoding` | `NON_CANONICAL`: attributes holding U+0000, with no canonical encoding, and no `COLUMN_MISMATCH` |
| `seq-gap-middle` | `SEQ_GAP`, `TRUNCATED`: entry 3 missing; the run stops at the gap, verified to 2 |
| `entry-after-scope` | Malformed: `entries.jsonl` holds an entry after `last` |
| `context-whitespace` | Malformed: a context line in scope differs from its `entries.jsonl` line by a space |
| `appended-at-space` | Malformed: an `appended_at` with a space before it |
| `checkpoint-reserved-line` | Malformed: a checkpoint of `checkpoints.jsonl` with an extension line starting with `SQLAlchemy-Audit-Trail/` |
| `appended-at-short-fraction` | Malformed: an `appended_at` with three fraction digits |
| `receipt-target-missing` | `RECEIPT_MISMATCH`, `PAYLOAD_MISSING`: the receipt's target is in `entries.jsonl` but not in `context.jsonl` |
| `erased-before-scope` | `ERASED`: entries 3 to 7; the receipt in scope erases entry 2, before the scope |
| `journal-receipt-after-size` | `ERASED`: a checkpoint of size 3 with the empty journal, the receipt at 4 erasing entry 2 |
| `host-files-zip-order` | `VALID`: two host files out of name order in the zip, anchored by a digest over them in zip order |
| `commitment-not-group` | `MALFORMED_ENTRY`: a body committing to `Name`, which is not a group name |
| `restore-unsigned-no-keys` | `RESTORE_MISMATCH`, `ERASED`: the restored chain under an unsigned checkpoint, verified with an empty set of trusted keys |
| `upgrade-confirmed-after-failed` | `MALFORMED_ENTRY`, `CLUSTER_CHANGED`: a cluster change between negative system identifiers; a confirmation naming another incarnation fails, and the next one confirms it |
| `out-of-scope-receipt-id` | `OUT_OF_SCOPE`: a receipt after the scope names an entry read by its entry id and another `seq` |
| `context-in-scope-after-gap` | `SEQ_GAP`, `TRUNCATED`: `context.jsonl` holds entry 2 in scope, `entries.jsonl` lacks it; not malformed |
| `checkpoint-blank-line` | Malformed: a checkpoint of `checkpoints.jsonl` with an extension line of a space only |
| `scope-beyond-64-bits` | Malformed: a scope whose `last` is 2<sup>64</sup> |
| `receipt-seq-beyond-64-bits` | `MALFORMED_ENTRY`: a receipt naming `seq` 2<sup>64</sup> |
| `out-of-scope-receipt-braced-id` | `PAYLOAD_MISSING`: a receipt after the scope names an entry read by its entry id in braces, which is not a UUID |
| `restored-twice-range` | `RESTORE_MISMATCH`: entry 6 alone of `restored-twice`; the first `ledger.restored` is in `context.jsonl` |
| `restored-after-restored-start` | `RESTORE_MISMATCH`: a second `ledger.restored` explaining an incarnation the first one started |
| `identity-after-malformed` | `MALFORMED_ENTRY`, `CLUSTER_CHANGED`, `UNCONFIRMED_UPGRADE`: a `ledger.cluster_changed` with an attribute too many fails, and the next one's `from` is not compared with its `to` |
| `displaced-checkpoint` | `ANCHORED`, `UNANCHORED_TAIL`: entry 7 alone; `checkpoints.jsonl` holds an unsigned checkpoint recorded after the signed one, and the signed one, which anchors |
