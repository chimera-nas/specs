<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 2. Extended attributes in the posix model

**Model:** posix · **Size:** medium · **Status:** todo

> `quint/README.md` lists "extended attributes and ACLs" as left out of the
> posix model, and the header of `quint/posix/posix_fs.qnt` names xattrs as
> something only the nfs4 filesystem model has, in a list of places where
> "the protocols differ". Whether the maintainers want them in posix is not
> known. Ask first.

## What it is

Linux extended attributes: `setxattr`, `getxattr`, `listxattr` and
`removexattr`, plus their `l*` (don't follow symlinks) and `f*`
(file-descriptor) forms. They are named values attached to an inode. They
are Linux behaviour, not POSIX; the model already covers other Linux-only
calls (`fallocate`, `copy_file_range`). References: `xattr(7)` and the man
page for each call. There is no RFC for the local calls; RFC 8276 covers
the NFSv4 operations and is in `notes/rfc/`.

## What the model has today

- **None of the calls is in `OpReq`** (`quint/posix/posix_ops.qnt`), which
  has 52 request kinds.
- **The posix `Inode` has no xattr field** (`quint/posix/posix_fs.qnt`).
- **Permission and path helpers exist**: `mayRead` and `mayWrite` take a
  `Cred` and an `Inode`; `resolve` and `resolveEx` walk a path. Requests that
  care about the final symlink carry a `follow: bool`, as `RStat` does.
- **Feature constants exist**: `F_COPY_RANGE`, `F_CLONE_RANGE`, `F_SEEK_HOLE`
  and `F_ROOT`, declared in `posix.qnt` and described in
  `quint/posix/corpus.schema.json`.
- **A complete pattern to copy in nfs4:**

  | Piece | Where |
  |-------|-------|
  | `xattrs: Name -> int` on the inode | `Inode` in `quint/nfs/nfs4_fs.qnt` |
  | `fsSetXattr(fs, ino, name, sym, how)`, `fsRemoveXattr` | `nfs4_fs.qnt` |
  | `XCreate`, `XReplace`, `XEither` | the `how` argument of `fsSetXattr` |
  | `opGetxattr`, `opSetxattr`, `opListxattrs`, `opRemovexattr` | `quint/nfs/nfs4_ops.qnt` |
  | the `caps.xattr` gate answering `NOTSUPP` | each of those evaluators |
  | `F_XATTR` | `quint/nfs4/corpus.schema.json` |

  Values are abstract symbols (an `int`), the same idea as file contents.

## Design

### State

`xattrs: Name -> int` on the posix `Inode`. The two filesystem modules are
separate files that "share their core shapes on purpose", so this is a
parallel edit, not a shared one. Port `fsSetXattr` and `fsRemoveXattr`
across with it.

### Requests

```
| RSetxattr({ dfd, pth, follow, name, sym, how })    // how: XCreate | XReplace | XEither
| RGetxattr({ dfd, pth, follow, name })
| RListxattr({ dfd, pth, follow })
| RRemovexattr({ dfd, pth, follow, name })
```

`follow: false` is the `l*` form. Add the `f*` forms (`RFsetxattr({ fd, ... })`
and so on) only if the first PR has room; they add `EBADF` and little else.

### Outcomes

Path-resolution errors come first, from `resolve`, unchanged. Then:

| Call | Condition | errno |
|------|-----------|-------|
| any | `F_XATTR` unsupported | `ENOTSUP` |
| set, remove | no write permission on the file (`mayWrite`) | `EACCES` |
| get | no read permission (`mayRead`) | `EACCES` |
| set | `XCreate` and the name exists | `EEXIST` |
| set | `XReplace` and the name is absent | `ENODATA` |
| get, remove | the name is absent | `ENODATA` |
| set, on a symlink with `follow: false`, `user.` namespace | always | `EPERM` |
| set, on a FIFO or device node, `user.` namespace | always | `EPERM` |
| set, on a sticky directory, caller is not the owner | always | `EPERM` |
| otherwise | | success |

The three `EPERM` rows are from `xattr(7)`: user attributes are allowed only
on regular files and directories, and a sticky directory restricts them to
its owner. Confirm each on a real kernel before modelling it.

Not modelled at first: `ERANGE` (caller's buffer too small) and `E2BIG`
(value too large). Both need a size for the abstract value. If wanted later,
give each value symbol a small size and add a `buflen` to get and list.

### Side effects

- **Set and remove update ctime.** The posix model tracks ctime as an
  abstract instant; the evaluator must mark it, or `stat` replies will
  disagree with the server.
- **Hard links share xattrs.** They live on the inode. Add this as an
  invariant or a test: set through one name, read through the other.
- **`rename` keeps them; `unlink` of the last name drops them.** Both fall
  out of storing them on the inode. Test, don't code.
- **`copy_file_range` and clone do not copy them.**

### Generator

Actions in `posix.qnt` for each call, with a name universe of two or three
names so collisions happen. Bias `set` toward `XEither` so the state gets
populated, and keep a share of `XCreate` and `XReplace` for the error arms.

### Feature constant

`F_XATTR: FeatureMode` in `posix.qnt`, an entry in
`quint/posix/corpus.schema.json`, and a binding in every instance in
`quint/posix/posix_run.qnt` and in `posixTest.qnt`. A missing binding
passes `quint typecheck` and fails at run time, as `P_ROOT_EXPORT` showed
for nfs4.

### Harness

`os.setxattr`, `os.getxattr`, `os.listxattr` and `os.removexattr` in
`harness/posix/posix_driver.py`, one `do_...` handler each (they take
`follow_symlinks=`); arms in `posix_replay.py`; the feature key in
`harness/posix/configs/ext4.json`. The harness maps a value symbol to bytes
the way it does for file blocks.

## Open questions

- **Namespace.** `user.` only, to start. `trusted.` and `security.` need
  privilege, and `F_ROOT` exists, so they are possible later.
- **`listxattr` on ext4** can return attributes the test didn't set (for
  example `security.selinux`). The replayer must compare only names in the
  namespace the model uses.
- Should the two filesystem modules share an xattr helper? The header of
  `posix_fs.qnt` talks about "a future extraction of a common module". Not
  for this PR.

## Done when

- `posixTest` passes with a test per row of the outcome table, plus the
  hard-link and ctime tests.
- The posix `_run` instances still simulate clean.
- The ext4 harness replays xattr traces.
