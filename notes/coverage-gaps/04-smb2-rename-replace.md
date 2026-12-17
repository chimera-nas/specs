<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 4. SMB2 rename that replaces an existing name

**Model:** smb2 · **Size:** medium · **Status:** todo

> `quint/README.md` lists "rename onto an existing name" as left out of
> smb2, and a comment in the evaluator gives a reason (quoted below). Ask the
> maintainers before starting.

## What it is

An SMB2 rename is a SET_INFO with `FileRenameInformation`. It carries a flag,
`ReplaceIfExists`. When the flag is false, a rename onto an existing name
fails with `STATUS_OBJECT_NAME_COLLISION`. When it is true, the existing file
is replaced, unless something stops it. MS-FSA §2.1.5.14.11 defines both.

The MS-FSA details below are from the model's own comments and from memory.
They have **not** been checked against the document. Read §2.1.5.14.11
before writing any arm.

## What the model has today

All in `quint/smb2/smb2_ops.qnt` unless noted.

- **The request has no replace flag.** `CSetRename({ fid, newdir, newname })`
  in `Cmd`.
- **The evaluator is `doCmdSetRename`.** It models the no-replace case only.
  Its comment: "Modeling the no-replace case keeps the target's
  identity/handles intact -- replacing a still-open directory target is
  exactly what the fs core cannot represent, and MS rename does not replace
  directories anyway."
- **The order of checks is pinned by a deviation.** The source handle must
  hold DELETE (`o.granted.d`), and that check runs before the collision
  check. `devRenameSd4` records that Samba reports the collision first
  (SD-4). Any new arm must keep this order.
- **`collides`** is computed with `fsHasEnt` and `fsChild`: the target name
  exists and is not the file being renamed.
- **The shared fs core already replaces.** `fsRename` in
  `quint/nfs/nfs4_fs.qnt` handles an existing target: it returns `gone` (the
  inode whose last link went) and `orphaned` (unlinked but still pinned by an
  open), and takes a `pinned` set. It refuses directory over non-directory
  (`FsNotdir`), file over directory (`FsIsdir`) and a non-empty directory
  target (`FsNotempty`). `doCmdSetRename` calls it with `pinnedFiles(sdb)`
  and a comment: "target is absent or the same file, so fsRename never
  replaces."
- **On success the evaluator does three more things**, each of which a
  replace has to extend:
  1. breaks leases and oplocks on the **source** (`breakHolders`,
     `breakNotes`, `doBreakOne`)
  2. rewrites `dir` and `name` on every `Open` of the renamed inode
  3. emits CHANGE_NOTIFY events with `stEmitEv`: one event for a
     same-directory rename, two one-sided events across directories

So the filesystem half exists. The work is the SMB half: what happens to
handles, leases and notifications on the **target**.

## Design

### Request

Add `replace: bool` to `CSetRename`. With `replace: false` every existing
trace keeps its meaning.

### Outcomes with `replace: true` and an existing target

Check order: source handle lacks DELETE first (unchanged), then:

| Target is | Condition | Expected status | Confidence |
|-----------|-----------|-----------------|------------|
| the same file (same name, or a hard link to it) | always | `SUCCESS`, nothing changes | check MS-FSA |
| a directory | always | `ACCESS_DENIED` | the model's comment says "MS rename does not replace directories"; status unchecked |
| a file with any open handle | always | `ACCESS_DENIED` | unchecked |
| a file marked delete-pending | always | check MS-FSA | unknown |
| a file with no open handle | always | `SUCCESS`; the target's directory entry is replaced | high |

The third row is what makes this tractable. If a target with open handles
is always refused, then a successful replace never leaves handles pointing
at a dead file, and the objection in the evaluator's comment (about
identity and handles) does not arise for files.

### State changes on a successful replace

- `fsRename` already does the filesystem part. The target loses one link;
  its other hard links survive.
- No `Open` refers to the target (third row), so nothing to rewrite there.
- If the target had a lease held by a **closed** handle's key, check whether
  the model keeps lease state past the last close. If it does, it must be
  dropped.
- Source-side breaks are unchanged.

### Notify

Today a rename emits `EV_RENAMED_FILE` or `EV_RENAMED_DIR` through
`stEmitEv`. A replace also removes a file from the target directory. Whether
a real server reports that as a separate REMOVED record, folds it into the
rename pair, or reports nothing is the kind of thing servers differ on. The
existing deviations SD-10, SD-11 and SD-12 in
`harness/samba/samba_deviations.py` are all CHANGE_NOTIFY differences, so
expect a new one here. Measure Samba before deciding what the model says.

### Generator

The rename action lives in the `stepNs` flavour of `smb2.qnt` (the SD-4
comment in `harness/samba/configs/info.json` says SET_INFO renames are drawn
only by `stepNs`). Draw `replace` there, and bias toward existing targets.

### Self-tests

In `smb2Test.qnt`, one per row of the table, plus:

- a replaced file's second hard link still opens and still has its data
- replace with the source handle lacking DELETE still answers
  `ACCESS_DENIED`, not a target-related status
- SD-4 still fires for `replace: false`

### Harness

`req_set_rename` in `harness/samba/smb2_wire.py` builds the request by hand.
It needs a `replace` argument that sets the `ReplaceIfExists` byte. The arm
in `smb2_replay.py` passes it through.

## Open questions

- Does SD-4 (collision reported before the access check) have a twin for
  replace? With `replace: true` there is no collision to report, so probably
  not, but measure it.
- Does Samba follow MS-FSA for an open target? POSIX rename happily replaces
  an open file, so a server built on POSIX has to add this check itself.
  This is a likely place for a real deviation.
- `FileRenameInformationEx` (POSIX-semantics rename, flag
  `FILE_RENAME_POSIX_SEMANTICS`) allows replacing open files. Out of scope.

## Done when

- Every row of the outcome table has a test, and the `_run` instances
  simulate clean.
- The Samba suite (`ctest -L samba`, Linux only) passes, or any new
  divergence is recorded in `quint/smb2/corpus.schema.json` and
  `harness/samba/samba_deviations.py` with a citation.
