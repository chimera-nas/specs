<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 5. renameat2 flags and flock(2) in the posix model

**Model:** posix · **Size:** medium · **Status:** todo

These are two separate pieces of work, kept in one doc because both are
Linux-specific calls missing from the same model. They can land in separate
PRs. The reference for each is its Linux man page; there is no RFC.

## 5a. renameat2 flags

### What it is

`renameat2(2)` is `rename` with flags:

- `RENAME_NOREPLACE`: fail with `EEXIST` instead of replacing the target.
- `RENAME_EXCHANGE`: swap the two names atomically. Both must exist.
- `RENAME_WHITEOUT`: leaves a whiteout at the source, for overlay
  filesystems. Needs privilege. Skip it.

### What the model has today

- `RRename({ dfdOld, pthOld, dfdNew, pthNew })` in `OpReq`
  (`quint/posix/posix_ops.qnt`), with no flags field. Evaluated by
  `opRename` in the same file.
- "NOREPLACE" and "EXCHANGE" appear nowhere in `quint/posix/`.
- Feature constants exist for optional filesystem abilities: `F_COPY_RANGE`,
  `F_CLONE_RANGE`, `F_SEEK_HOLE` and `F_ROOT` in
  `quint/posix/corpus.schema.json`. A flag the filesystem may not support
  fits that pattern.

### Design

**Request.** Add `flags: RenameFlags` to `RRename`, where
`RenameFlags = RfNone | RfNoreplace | RfExchange | RfBoth`. One request kind
keeps `opRename`'s path resolution in one place. `RfBoth` exists only to
reach the `EINVAL` arm.

**Outcomes.** Path-resolution errors come first and are unchanged. The rows
are in the order the checks have to run:

| Flags | Condition | Result |
|-------|-----------|--------|
| any flag | filesystem lacks support (`F_RENAME2` unsupported) | `EINVAL` |
| NOREPLACE and EXCHANGE together | always | `EINVAL` |
| NOREPLACE | target exists, **including** when it is the source's own entry or another hard link to the same file | `EEXIST` |
| NOREPLACE | target absent | same as plain rename |
| EXCHANGE | target absent | `ENOENT` |
| EXCHANGE | both exist | the two directory entries swap |

**Where the new arms go in `opRename`.** Today `opRename` answers `OK` for
its `noop` case (old and new are the same entry, or hard links to one file)
before anything else. With NOREPLACE that case is `EEXIST` (measured on
Linux in review of this doc), so the NOREPLACE arm has to come **before**
the `noop` check, not after it. Placed after, it would be wrong for exactly
that case.

**EXCHANGE is the real work.** Things plain rename never has to do:

- A file and a directory may trade places. Plain rename forbids replacing
  one with the other (`EISDIR`, `ENOTDIR`); exchange allows it.
- When a directory moves to a different parent, both parents' link counts
  change and the directory's `..` changes. With two directories swapping
  across parents, both happen at once.
- Neither inode loses a link, so nothing is unlinked or orphaned. The
  model's orphan handling must not fire.
- A directory can't be exchanged with one of its own descendants (`EINVAL`).
- Sticky-bit and write-permission checks apply to **both** parents.

The model's filesystem invariants (`quint/posix/posix_fs.qnt`) should catch
a wrong link count; run `quint run --invariant inv` early.

**Generator.** In `posix.qnt`, extend the rename action to draw a flag.
Bias toward existing targets, or EXCHANGE will almost always hit `ENOENT`.

**Harness.** Python has no `renameat2` wrapper, but no raw syscall is
needed. `harness/posix/posix_driver.py` already has
`libc = ctypes.CDLL(None, use_errno=True)` and issues rename through
`libc.renameat`. glibc exports `renameat2`, so
`libc.renameat2(olddirfd, old, newdirfd, new, flags)` works on every
architecture. Declare its `argtypes` beside `libc.renameat`'s and pass the
flags in the existing rename handler.

**In chimera.** chimera replays the posix corpus in six cells
(`src/posix/tests/quint/configs/{memfs,disk,nfs3,nfs4,smb,fuse}.json`)
through its own replayers and its own POSIX library. Adding `flags` to
`RRename` changes a request those replayers already parse, so they have to
learn the field in the same step, and each config has to take a position on
`F_RENAME2` (feature keys default to `explore`).

## 5b. flock(2)

### What it is

BSD-style whole-file locks: `LOCK_SH`, `LOCK_EX`, `LOCK_UN`, optionally with
`LOCK_NB`. On Linux, a `flock` lock belongs to the **open file description**,
not to the process, and is independent of `fcntl` record locks.

### What the model has today

- **Record locks, owned by a process.** `RFcntlLock` and `RLockf` in `OpReq`,
  evaluated by `opFcntlLock` and `opLockf`. `LockCmd` is
  `CSetlk | CSetlkw | CGetlk`. The lock table in `Pstate`
  (`quint/posix/posix_state.qnt`) is `locks: (Pid, Ino) -> (int -> LockT)`:
  keyed by process and inode.
- **No OFD locks.** There is no `F_OFD_SETLK`, `F_OFD_SETLKW` or
  `F_OFD_GETLK`.
- **Open file descriptions are tracked**, which is the part flock needs:
  `ofds: OfdId -> Ofd` in `Pstate`, with `Ofd = { ino, offset, acc, appendF }`.
  `dup` makes a second descriptor for the same `OfdId`; a second `open`
  makes a new one.
- **No blocking.** The comment on the `CSetlkw` arm of `opFcntlLock` says:
  "Blocking variant: generators only issue it when no conflict exists (the
  harness would block); the conflicting branch is defensive." So a blocked
  request is never generated, and there is no waiter queue to copy.
- `flock` is not a request kind.

### Design

**State.** A new table in `Pstate`: `flocks: OfdId -> FlockT`, where
`FlockT = FlSh | FlEx`. Absent means unlocked. It is keyed by description,
not by `(Pid, Ino)`, so it can't reuse the record-lock table.

**Request.** `RFlock({ fd: Fd, op: FlockOp, nb: bool })` with
`FlockOp = FoSh | FoEx | FoUn`.

**Outcomes.**

| Request | Condition | Result |
|---------|-----------|--------|
| any | `fd` not open | `EBADF` |
| `FoUn` | any | success; the description's entry is removed |
| `FoSh` | another description holds `FlEx` on the inode | `EWOULDBLOCK` with `nb`; otherwise would block |
| `FoEx` | another description holds any lock on the inode | `EWOULDBLOCK` with `nb`; otherwise would block |
| `FoSh` or `FoEx` | no conflict | success; the entry is set or converted |

**Behaviour to get right.**

- **`dup` shares the lock.** Two descriptors for one `OfdId` see one lock;
  unlocking through either releases it.
- **A second `open` of the same file conflicts**, even in the same process.
  This is the opposite of `fcntl` locks, where one process never conflicts
  with itself.
- **Release on last close.** The lock goes when the last descriptor for the
  description is closed. `opClose` must drop the `flocks` entry only then.
- **Conversion is not atomic.** `flock(2)` says the existing lock is removed
  first and the new one established after. So a non-blocking convert that
  fails may leave the description with **no** lock at all. Easy to get
  wrong; see the open questions.
- **`flock` and `fcntl` locks don't interact** on a Linux local filesystem.
  Over a network filesystem they do, and that belongs to **this** model:
  the nfs3 and nfs4 models are wire models and have no flock, and the place
  where the transport changes what a POSIX call does is here (`posixNfs3`,
  `posixNfs4` and `posixSmb` in `posix_run.qnt`, and chimera's nfs3, nfs4
  and smb posix cells). Over NFS the client emulates flock with fcntl
  byte-range locks, so the two do interact, and an exclusive lock needs the
  file open for writing (`flock(2)`, NOTES). SMB is similar since
  Linux 5.5. That wants a policy per transport profile, alongside the ones
  those profiles already bind.

**Blocking.** Follow `CSetlkw`: generate the blocking form only when no
conflict exists, and generate conflicts only with `nb: true`.

**Generator.** A `flock` action beside the `RLockf` one in `posix.qnt`. The
model has two processes, so conflicts between processes and between two
opens in one process are both reachable.

**Harness.** `fcntl.flock` in Python's standard library; a `do_flock`
handler in `posix_driver.py` and an arm in `posix_replay.py`. chimera's
posix replayers and POSIX library need the new request kind too, as for
renameat2 above.

### Related: OFD locks

`F_OFD_SETLK` and friends are byte-range locks owned by the description. They
would need a third table, `(OfdId, Ino) -> (int -> LockT)`, and they **do**
conflict with process-owned `fcntl` locks. Not part of this doc; listed in
the [tracker](README.md) under "seen but not yet written up".

## Open questions

- Is EXCHANGE across directories worth it in the first PR, or same-directory
  only? Same-directory avoids every link-count case.
- Does `ext4.json` (the only config under `harness/posix/configs/`) need a
  new feature key for renameat2, or is it always supported there?
- The failed-convert-drops-the-lock behaviour: confirm on a real kernel
  before modelling it.

## Done when

- Tests for every row of both outcome tables, the posix `_run` instances
  simulate clean, and the ext4 harness replays both.
- chimera's six posix cells replay the changed `RRename` and the new
  `RFlock`, each with its feature and policy keys stated.
