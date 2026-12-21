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

MS-SMB2 §3.3.5.20.1 (the access and buffer rules for QUERY_INFO on a file)
was checked in review of this doc; the other MS-* section numbers here have
not been checked against the documents.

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
modelled and already replayed**. Standard info is not something to add.

**No access check is missing there.** MS-SMB2 §3.3.5.20.1 requires
`FILE_READ_ATTRIBUTES` for FileBasicInformation, FileAllInformation, the
three pipe classes, FileNetworkOpenInformation and
FileAttributeTagInformation. FileStandardInformation, which is what
`CQueryBasic` sends, is not on that list, so an `ACCESS_DENIED` arm on the
existing query would be wrong. (It would also be unreachable: `access_wire`
in `harness/samba/smb2_replay.py` sets `FILE_READ_ATTRIBUTES` on every open.)
An access check becomes real only with a class that is on the list, such as
a true FileBasicInformation query, and then needs an open made without the
`h` axis.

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
| 1 | **`FileBasicInformation` (set): the read-only attribute.** | Read-only changes what later opens and deletes may do: a delete-on-close open of a read-only file fails with `STATUS_CANNOT_DELETE`. That is real state-dependent behaviour. Timestamps stay abstract. | medium: a new field on the inode or in `StateDB`, and new arms in `doCmdCreate` and `doCmdSetDisposition` |
| 2 | **`FileLinkInformation` (set).** | Creates a hard link, with its own `ReplaceIfExists`. `nlink` is already checked by the replayer, so the effect is observable today. `fsLink` exists in the shared fs core. Pair it with [gap 4](04-smb2-rename-replace.md). | medium |
| 3 | **`FileAllocationInformation` (set).** | Allocation size versus end of file. The shared fs core has `BZero` blocks (allocated, reads as zero), so the state exists. | medium |
| 4 | **Error arms for the info machinery itself:** `STATUS_INVALID_INFO_CLASS`, and `STATUS_INFO_LENGTH_MISMATCH` for an output buffer too short for the class's fixed part (MS-SMB2 §3.3.5.20.1). `STATUS_BUFFER_OVERFLOW` is only for truncated variable-length data, so it cannot come from the one fixed-size class modelled today; it becomes reachable with a class that carries a name, such as FileAllInformation. | Cheap, stateless, and servers differ here. | small each |
| 5 | **`FileFsSizeInformation` and friends.** | Mostly fixed values. Low priority. | small |

For each:

- a `Cmd` variant, a `Res` variant and a `doCmd...` evaluator
- an action in a step flavour in `smb2.qnt` (`stepInfo` is the natural home)
- tests in `smb2Test.qnt`
- a `req_...` builder in `smb2_wire.py` and an arm in `smb2_replay.py`
- if Samba disagrees: a deviation, which is the id with its citation in
  `quint/smb2/corpus.schema.json`, a branch in `smb2_ops.qnt` guarded on it,
  and the id in the cell config's `deviations`. Not an entry in
  `harness/samba/samba_deviations.py`, which now holds only CHANGE_NOTIFY
  differences the model cannot express.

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
