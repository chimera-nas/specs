<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 6. SMB2 QUERY_INFO and SET_INFO classes

**Model:** smb2 · **Size:** medium · **Status:** todo

## What it is

QUERY_INFO (MS-SMB2 §2.2.37, §3.3.5.20) and SET_INFO (§2.2.39, §3.3.5.21)
read and change metadata. Each request names an information class. The file
classes are defined in MS-FSCC §2.4, and their behaviour in MS-FSA. Windows
clients use many of them all the time: standard info for size and link count,
network open info on every open, attribute tag info, stream info,
allocation size, and basic info to set times and attributes.

The MS-* section numbers here have not been checked against the documents.

## What the model has today

All in `quint/smb2/smb2_ops.qnt` unless noted.

**QUERY_INFO: one command, and it is standard info under another name.**

- `CQueryBasic(FidSel)` in `Cmd`, evaluated by `doCmdQueryBasic`.
- Its reply `RQueryBasic` carries an `AttrSnap`:
  `{ ftype, nlink, sizeBlocks, change, deletePending }`.
- Despite the name, the harness sends **FileStandardInformation**, not
  FileBasicInformation: `req_query_standard` in `harness/samba/smb2_wire.py`,
  parsed by `parse_standard_info` (which cites MS-FSCC 2.4.41).
- `check_query` in `harness/samba/smb2_replay.py` already compares four
  fields with the server: `directory`, `nlink`, `deletePending` and the
  end-of-file size. It skips `change` on purpose, since no wire field carries
  a comparable value.
- `doCmdQueryBasic` has two outcomes only: `ST_FILE_CLOSED` for an unknown
  handle, `ST_SUCCESS` otherwise. **It has no access check.**
- The `stepInfo` flavour in `smb2.qnt`, registered through
  `harness/samba/configs/info.json`, is what generates it.

So link count, size, the directory flag and delete-pending are **already
modelled and already replayed**. An earlier version of this doc listed
standard info as the first thing to add. That was wrong.

**SET_INFO: three classes, as separate commands.**

| Command | Class | Evaluator |
|---------|-------|-----------|
| `CSetEof` | FileEndOfFileInformation | `doCmdSetEof` |
| `CSetDisposition` | FileDispositionInformation | `doCmdSetDisposition` |
| `CSetRename` | FileRenameInformation | `doCmdSetRename` |

**Other facts that shape the work:**

- `DesiredAccess` is reduced to four axes: `{ r, w, h, d }`, where `h` is
  "handle/attr". An `Open` record keeps the granted set in `granted`. Any
  new access check has to be expressed on those axes, or the axes have to
  grow.
- The harness also has `req_query_internal` (FileInternalInformation), used
  to learn file identity. It is a harness tool, not a model command.
- No file attributes (read-only, hidden), no allocation size, no filesystem
  or security classes.

## What we'll add

Pick classes by how much behaviour they carry, not by how many there are.

| # | Change | Why it is worth it | Size |
|---|--------|--------------------|------|
| 1 | **Access check on the existing query.** MS-FSA requires `FILE_READ_ATTRIBUTES` for standard info. | A handle opened without it should be refused. Today the model answers `SUCCESS` for every live handle, the same shape of bug the model once had for rename (see the M-20 note in `doCmdSetRename`). Check first whether the `h` axis already implies it for every open the generator makes; if so this is unreachable and can be skipped. | small |
| 2 | **`FileBasicInformation` (set): the read-only attribute.** | Read-only changes what later opens and deletes may do: a delete-on-close open of a read-only file fails with `STATUS_CANNOT_DELETE`. That is real state-dependent behaviour. Timestamps stay abstract. | medium: a new field on the inode or in `StateDB`, and new arms in `doCmdCreate` and `doCmdSetDisposition` |
| 3 | **`FileLinkInformation` (set).** | Creates a hard link, with its own `ReplaceIfExists`. `nlink` is already checked by the replayer, so the effect is observable today. `fsLink` exists in the shared fs core. Pair it with [gap 4](04-smb2-rename-replace.md). | medium |
| 4 | **`FileAllocationInformation` (set).** | Allocation size versus end of file. The shared fs core has `BZero` blocks (allocated, reads as zero), so the state exists. | medium |
| 5 | **Error arms for the info machinery itself:** `STATUS_INVALID_INFO_CLASS`, `STATUS_INFO_LENGTH_MISMATCH`, `STATUS_BUFFER_OVERFLOW` on a short output buffer. | Cheap, stateless, and servers differ here. | small each |
| 6 | **`FileFsSizeInformation` and friends.** | Mostly fixed values. Low priority. | small |

For each:

- a `Cmd` variant, a `Res` variant and a `doCmd...` evaluator
- an action in a step flavour in `smb2.qnt` (`stepInfo` is the natural home)
- tests in `smb2Test.qnt`
- a `req_...` builder in `smb2_wire.py` and an arm in `smb2_replay.py`
- a deviation in `quint/smb2/corpus.schema.json` and
  `harness/samba/samba_deviations.py` if Samba disagrees

### Rename the existing command?

`CQueryBasic` queries standard info. Renaming it to `CQueryStandard` would
make the model say what it does, at the cost of touching every trace and
the chimera replayer that consumes them. Raise it with the maintainers; do
not do it as a drive-by.

## Open questions

- Should these become one generic `CQueryInfo({ cls, ... })` and
  `CSetInfo`, or keep one command per class as now? Generic is closer to the
  wire; per-class matches the current style. Ask the maintainers.
- `smb2_wire.py`'s header says smbprotocol is used "at its RAW layer only"
  and that the module hand-builds each request. So new classes mean
  hand-written packing, as `req_set_rename` does. Budget for that.
- Does the read-only attribute belong on the shared inode
  (`quint/nfs/nfs4_fs.qnt`, also used by nfs4) or in smb2's own `StateDB`?
  The second avoids touching nfs4.

## Done when

- The chosen rows have tests and replay against Samba, and any divergence is
  recorded.
