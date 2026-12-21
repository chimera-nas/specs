<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 8. SMB2 IOCTL / FSCTLs

**Model:** smb2 · **Size:** large · **Status:** todo

> `quint/README.md` lists IOCTLs as left out of smb2. Ask the maintainers
> before starting.

## What it is

IOCTL (MS-SMB2 §2.2.31, §3.3.5.15) carries a control code. The ones a file
server handles are FSCTLs, defined in MS-FSCC §2.3 with behaviour in MS-FSA.
It's a family of unrelated operations sharing one command. The ones that
matter for a NAS:

| FSCTL | What it does |
|-------|--------------|
| `FSCTL_SRV_COPYCHUNK` / `_WRITE` | Server-side copy (MS-SMB2 §3.3.5.15.6). Used by Windows Explorer copies. |
| `FSCTL_SRV_REQUEST_RESUME_KEY` | Gets the source key a copy-chunk needs. |
| `FSCTL_SET_SPARSE` | Mark a file sparse. |
| `FSCTL_SET_ZERO_DATA` | Punch a hole. |
| `FSCTL_QUERY_ALLOCATED_RANGES` | List the non-hole ranges. |
| `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | Reflink or clone. |
| `FSCTL_GET_REPARSE_POINT` / `SET_` | Symlinks and reparse data. |
| `FSCTL_VALIDATE_NEGOTIATE_INFO` | Protocol security check. Out of scope with authentication. |

MS-SMB2 §3.3.5.15.6 (the access rules for the copy-chunk pair) was checked
in review of this doc. The other MS-* section numbers and statuses here have
not been checked against the documents.

## What the model has today

- **Nothing.** No IOCTL in `Cmd` (`quint/smb2/smb2_ops.qnt`) and no mention
  in `quint/smb2/` or `harness/samba/`.
- **The fs core already has the state.** smb2 imports
  `quint/nfs/nfs4_fs.qnt`, where a file's blocks are
  `BlockContent = BHole | BZero | BData(int)`: a hole, an allocated block
  that reads as zero, or data. So the core tracks allocation, not only
  size.
- **The fs core already has the operations**, written for nfs4:

  | fs core function | nfs4 op that uses it | SMB FSCTL it would serve |
  |------------------|----------------------|--------------------------|
  | `fsDeallocate` | DEALLOCATE | `FSCTL_SET_ZERO_DATA` |
  | `fsAllocate` | ALLOCATE | (allocation info, see [gap 6](06-smb2-info-classes.md)) |
  | `fsSeek` | SEEK | `FSCTL_QUERY_ALLOCATED_RANGES` (as a starting point) |
  | `fsCopyBlocks` | CLONE (`opClone` is its only caller) | `FSCTL_DUPLICATE_EXTENTS_TO_FILE`. It keeps source holes as holes, which is a reflink's effect. |
  | `fsReadData` then `fsWrite` | COPY (`opCopy`) | `FSCTL_SRV_COPYCHUNK`: a copy reads the source's bytes and writes them. |

  No file under `quint/smb2/` uses any of these for an FSCTL today.
- **nfs4 has already met the precision problem.** A real filesystem reports
  holes at its own granularity, not the model's. nfs4 handles this with a
  tolerance (`holeTracking` in `harness/nfs/configs/`, `T_HOLE_TRACKING` in
  `quint/nfs4/corpus.schema.json`). `FSCTL_QUERY_ALLOCATED_RANGES` will need
  the same.
- The posix model has the same family as `RFallocate`, `RCopyRange` and
  `RCloneRange`.

## What we'll add

One FSCTL, or one tight group, per PR.

### 8.0: the command and the "unsupported" arm

- **Request.** `CIoctl({ fid, code: Fsctl, ... })` where `Fsctl` is a sum
  type with one variant per modelled control code and its arguments, plus
  `FsctlUnknown` for a code the server should refuse.
- **Outcomes for the frame itself.**

  | Condition | Status |
  |-----------|--------|
  | handle unknown or closed | `FILE_CLOSED` |
  | control code the server doesn't implement | `INVALID_DEVICE_REQUEST` or `NOT_SUPPORTED` (check which; servers differ) |
  | `Flags` without `SMB2_0_IOCTL_IS_FSCTL` | `NOT_SUPPORTED` |

This is small, needs no fs-core change, puts the wire encoding in place, and
"server survives an unknown FSCTL" is a real test.

### 8a: sparse files

`FSCTL_SET_SPARSE`, `FSCTL_SET_ZERO_DATA`, `FSCTL_QUERY_ALLOCATED_RANGES`.
They fit together: mark sparse, punch a hole, read back the ranges.

| FSCTL | Condition | Status / effect |
|-------|-----------|-----------------|
| SET_SPARSE | handle on a directory | refused (check status) |
| SET_SPARSE | handle lacks write access | `ACCESS_DENIED` |
| SET_SPARSE | otherwise | `SUCCESS`; a `sparse` flag is set on the file |
| SET_ZERO_DATA | `begin > end` | `INVALID_PARAMETER` |
| SET_ZERO_DATA | handle lacks write access | `ACCESS_DENIED` |
| SET_ZERO_DATA | range overlaps a byte-range lock of another handle | `FILE_LOCK_CONFLICT` |
| SET_ZERO_DATA | file is sparse | `SUCCESS`; blocks become `BHole` (`fsDeallocate`) |
| SET_ZERO_DATA | file is not sparse | `SUCCESS`; blocks read as zero but stay allocated (`BZero`) |
| QUERY_ALLOCATED_RANGES | output buffer too small | `BUFFER_OVERFLOW` with as many ranges as fit |
| QUERY_ALLOCATED_RANGES | otherwise | `SUCCESS` with the ranges |

Points to settle:

- **The sparse flag** is new state. It could live in smb2's `StateDB` keyed
  by inode, which avoids changing the shared inode.
- **Granularity.** The model works in whole blocks (`sizeBlocks`). Zeroing
  a partial block can't deallocate it. Generate block-aligned ranges only,
  as the nfs4 generator does for DEALLOCATE.
- **Leases.** A hole punch changes data, so it should break read caching on
  other handles the way `doCmdWrite` does. Follow that evaluator.
- **Notify.** It should fire the same CHANGE_NOTIFY events as a write.

### 8b: server-side copy

`FSCTL_SRV_REQUEST_RESUME_KEY` on the source, then `FSCTL_SRV_COPYCHUNK` on
the target with a list of chunks.

- The resume key is an opaque token the harness must learn and replay, like
  a `FileId`.
- Limits on chunk count, chunk size and total size are server settings,
  reported back in the reply when a request exceeds them
  (`INVALID_PARAMETER` plus the limits). They are policy constants.
- Access (MS-SMB2 §3.3.5.15.6): both codes require `FILE_READ_DATA` on the
  source handle and `FILE_WRITE_DATA` or `FILE_APPEND_DATA` on the
  destination. The difference between them is that `FSCTL_SRV_COPYCHUNK`
  also requires `FILE_READ_DATA` on the **destination**;
  `FSCTL_SRV_COPYCHUNK_WRITE` does not.
- The data effect is what `opCopy` does in nfs4: `fsReadData` on the source
  range, then `fsWrite` on the destination. It is not `fsCopyBlocks`, which
  keeps holes and belongs to `FSCTL_DUPLICATE_EXTENTS_TO_FILE`.

### Later

`FSCTL_DUPLICATE_EXTENTS_TO_FILE` (needs reflink support, a feature
constant), reparse points (needs symlink semantics the smb2 model lacks).

## Harness

`harness/samba/smb2_wire.py` hand-builds every request (see its header). It
needs a `req_ioctl` for the frame and one packer and parser per FSCTL.

## Open questions

- What does Samba do with `SET_ZERO_DATA` on a non-sparse file: zero in
  place, or punch anyway? This decides the two `SUCCESS` rows above and may
  be a policy rather than a deviation.
- Does Samba's `QUERY_ALLOCATED_RANGES` reflect the backing filesystem's
  real extents? If so the tolerance is needed from the start.
- One `CIoctl` with a sum-typed code, or one command per FSCTL? The first
  matches the wire and keeps the frame checks in one place.

## Done when

- 8.0 and 8a are modelled, tested and replay against Samba. 8b and the rest
  are tracked as follow-ups.
