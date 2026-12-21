<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 7. SMB2 QUERY_DIRECTORY

**Model:** smb2 · **Size:** large · **Status:** todo

> `quint/README.md` lists QUERY_DIRECTORY as left out of smb2. Ask the
> maintainers before starting.

## What it is

QUERY_DIRECTORY (MS-SMB2 §2.2.33, §3.3.5.18; behaviour in MS-FSA §2.1.5.6.3)
lists a directory through an open directory handle. Every Explorer window and
every `dir` uses it. The request carries:

- an information class: what each entry contains
- a search pattern with wildcards (`*`, `?`, and the DOS wildcards `<`, `>`,
  `"`)
- flags: `RESTART_SCANS`, `RETURN_SINGLE_ENTRY`, `INDEX_SPECIFIED`, `REOPEN`
- an output buffer length

The server keeps a cursor on the handle, so listing a big directory takes
several requests. It ends with `STATUS_NO_MORE_FILES`. A first call that
matches nothing gets `STATUS_NO_SUCH_FILE`.

§2.1.5.6.3 is the section number in the current revision of MS-FSA, and the
cursor table in 7b was checked against it in review of this doc. The other
MS-* section numbers here have not been checked against the documents.

## What the model has today

- **Nothing.** No QUERY_DIRECTORY command in `Cmd`
  (`quint/smb2/smb2_ops.qnt`) and no mention anywhere in `quint/smb2/` or
  `harness/samba/`.
- **What it can build on:**

  | Piece | Where | Use |
  |-------|-------|-----|
  | directory opens (`isDir` in `CCreate`) | `smb2_ops.qnt` | the handle to enumerate |
  | `Open` record, keyed by `FileId` | `smb2_state.qnt` | where a per-handle cursor would live |
  | `ents: Name -> Ino` on a directory inode | `quint/nfs/nfs4_fs.qnt` (the fs core smb2 imports) | the set of names to return |
  | `resolveFid` | `smb2_ops.qnt` | turning a `FidSel` into a handle |
  | `recSize`, `fitCount`, `align4` | `quint/smb2/smb2_notify.qnt` | CHANGE_NOTIFY computes record sizes in bytes and decides how many fit a buffer. The same kind of problem, but **not reusable as is**: `recSize` is in effect a constant (`align4(12 + 2 * 1)`) that relies on every generated name being one character, and directory entries are 8-byte aligned (`BlockAlign(ByteCount, 8)` in MS-FSA §2.1.5.6.3) with a fixed part that differs per information class. |
  | `CNotify`'s `obl` (output buffer length in bytes) | `smb2_ops.qnt` | the convention for a buffer-size field |
  | `smbOpenDir`, in the notify flavours (`stepNotify`, `stepNotifyNs`) | `smb2.qnt` | the handle on ROOT, which is the one populated directory. `stepDir` looks like the natural home and is not: its directory handles come from `smbMkdir` and `smbMkdirExcl`, which create subdirectories of ROOT, and nothing is ever created inside those (the Samba harness refuses a create outside the flat share root). An action there would only ever enumerate empty directories. |

- **A sibling gap in nfs4.** `opReaddir` in `quint/nfs/nfs4_ops.qnt` is
  "single-shot with a large maxcount ... cookie continuation is deferred."
  The cursor problem below is the same problem. Whatever design is chosen
  here should work there too. It may be smaller to do the NFS one first.

## The design problem: order

Servers return entries in no promised order. A model that predicts one
status and one reply per step can't say which names come back from a call
that returns only some of them. Three ways through:

1. **One model step is a full enumeration.** The generator emits "list this
   directory with buffer size N and pattern P". The harness loops
   QUERY_DIRECTORY until `NO_MORE_FILES` and hands back the **set** of names.
   The model predicts that set. Buffer size then only affects how many calls
   the harness makes, which the model doesn't see.
   - Simple, replayable, and catches missing or extra entries.
   - Doesn't test the cursor or the flags.
2. **Per-call steps with a harness-tracked cursor.** The model's reply says
   "some subset of `remaining`, at least one, at most what fits". The harness
   reports back which names came, and a later step's prediction depends on
   it. This needs traces to carry feedback from the server, which the
   current replay design (a fixed trace, replayed) does not do.
3. **Per-call steps, single-entry directories only.** With at most one
   matching name there is no order. Tests the cursor (`first call`, then
   `NO_MORE_FILES`, then `RESTART_SCANS`) without the order problem.

**Suggested: 1 and 3 together.** 1 covers content, 3 covers the cursor.

## What we'll add

Split it up, because one PR for all of this would be huge.

### 7a: full enumeration, one information class

- **Request.** `CQueryDirAll({ fid, pattern, obl })`, pattern fixed to `*`.
- **Reply.** `RQueryDirAll({ st, names: Set[Name] })`.
- **Outcomes.**

  | Condition | Status |
  |-----------|--------|
  | handle unknown or closed | `FILE_CLOSED` |
  | handle is not a directory | `INVALID_PARAMETER` |
  | handle lacks list access | `ACCESS_DENIED` (which axis of `granted`?) |
  | otherwise | `SUCCESS` with the directory's names |

- **`.` and `..`.** Both are returned for a directory that is not the volume
  root, and neither for the root (MS-FSA §2.1.5.6.3). The model must decide
  whether `names` includes them; the harness can strip them if the model
  says so. Measure Samba at a share root and below it.
- **An empty root.** Because the root has no `.` and `..`, the first call on
  an empty root matches nothing and answers `NO_SUCH_FILE`. The model's ROOT
  starts empty, so 7a meets this at once: the harness loop has to treat
  `NO_SUCH_FILE` on the first call as "the empty set", and the model has to
  say which it predicts.
- **Information class.** Start with one. `FileNamesInformation` is the
  simplest; a Windows client mostly uses `FileIdBothDirectoryInformation`.
  With approach 1 the class only affects the harness's parser, so the model
  doesn't have to choose.

### 7b: the cursor, on directories with at most one match

- **State.** Two per-handle flags in `StateDB`: `queried: Set[FileId]`
  (a first query has been made) and `scanDone: Set[FileId]`.
- **Request.** `CQueryDir({ fid, pattern, restart, single, obl })`.
- **Outcomes.**

  | Call | Condition | Status |
  |------|-----------|--------|
  | first, or with `restart` | one name matches | `SUCCESS`, that name |
  | first on this handle | nothing matches | `NO_SUCH_FILE` |
  | with `restart`, on a handle that was already queried | nothing matches | `NO_MORE_FILES` |
  | later, without `restart` | always | `NO_MORE_FILES` |
  | any | `obl` too small for the fixed part of an entry | `INFO_LENGTH_MISMATCH` |
  | any | `obl` too small for the first entry's name | `BUFFER_OVERFLOW` |

  `NO_SUCH_FILE` is for the first query on a handle only: MS-FSA's
  `FirstQuery` is TRUE only while `Open.QueryPattern` is empty, and
  RestartScan does not reset it. So the state is not just "scan done" but
  also "this handle has been queried before".

  The last two rows need exact entry sizes: 8-byte aligned, with the fixed
  part of the chosen information class (see the note on `recSize` above).

- CLOSE must clear the handle's entry.

### 7c: patterns

`*`, `?` and literal names first; the DOS wildcards later. Keep the name
universe small, but include names that only some patterns match. Case
folding depends on the share, so it is a policy constant.

### 7d: concurrent changes

Entries created or removed between calls of one enumeration. The spec is
loose here, so the model has to accept a range of answers. Do this last.

## Harness

`harness/samba/smb2_wire.py` hand-builds every request (see its header), so
this means a new `req_query_directory` and a parser for the chosen entry
structure. For 7a the replayer also needs the loop that collects names
across calls.

## Open questions

- Does the trace format have a precedent for "one model step, several wire
  requests"? If not, 7a needs a small replayer extension. CHANGE_NOTIFY's
  parked requests may be the closest existing case.
- Is `SUCCESS` with partial results and a later `NO_MORE_FILES` ever
  replaced by `BUFFER_OVERFLOW` mid-enumeration on Samba?
- Which `granted` axis stands for `FILE_LIST_DIRECTORY`? The model reduces
  access to `{ r, w, h, d }`.

## Done when

- 7a is modelled, tested and replays against Samba. 7b to 7d are tracked as
  follow-ups.
