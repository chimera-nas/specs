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
page for each call. There is no RFC for the local calls;
[RFC 8276](https://www.rfc-editor.org/rfc/rfc8276) covers the NFSv4
operations.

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
| RSetxattr({ pth, follow, name, sym, how })    // how: XCreate | XReplace | XEither
| RGetxattr({ pth, follow, name })
| RListxattr({ pth, follow })
| RRemovexattr({ pth, follow, name })
```

No `dfd`: the xattr calls have no `*at` form (`os.setxattr` and friends take
no `dir_fd`), and the model's convention is to carry `dfd` only where the
harness can issue an `*at` call. `RTruncate` and `RStatfs` carry none for
the same reason.

`follow: false` is the `l*` form. Add the `f*` forms (`RFsetxattr({ fd, ... })`
and so on) only if the first PR has room; they add `EBADF` and little else.

### Outcomes

Path-resolution errors come first, from `resolve`, unchanged. Then, **in
this order** (the order of the rows is the order of the checks):

| Call | Condition | errno |
|------|-----------|-------|
| any | `F_XATTR` unsupported | `ENOTSUP` |
| set, remove | `user.` name on a symlink (`follow: false`), a FIFO or a device node | `EPERM` |
| get | `user.` name on a symlink (`follow: false`) | `ENODATA` |
| set, remove | `user.` name on a sticky directory, and the caller is neither its owner nor privileged | `EPERM` |
| set, remove | no write permission on the file (`mayWrite`) | `EACCES` |
| get | no read permission (`mayRead`) | `EACCES` |
| set | `XCreate` and the name exists | `EEXIST` |
| set | `XReplace` and the name is absent | `ENODATA` |
| get, remove | the name is absent | `ENODATA` |
| otherwise | | success |

The `EPERM` rows are from `xattr(7)`: user attributes are allowed only on
regular files and directories, and a sticky directory restricts them to its
owner. Three points were measured on Linux (overlayfs, unprivileged caller)
in review of this doc, and the table follows them:

- `removexattr` gets `EPERM` on a symlink and on a FIFO, as `setxattr` does.
  It is not `ENODATA`.
- The file-type check comes before the permission check and before the
  name lookup: a set on a mode-0444 FIFO is `EPERM`, not `EACCES`, and an
  `XATTR_REPLACE` of an absent name on a symlink is `EPERM`, not `ENODATA`.
- A get on a symlink with `follow: false` is `ENODATA`.

The sticky-directory row does not apply to every caller: `xattr(7)` exempts
a caller with the appropriate capability, and the model has a root process
(`F_ROOT`). Where that row sits relative to the two `EACCES` rows, and what
a get answers on a FIFO or a device node, were not measured; confirm both on
a real kernel before modelling them.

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

**In this repo.** `os.setxattr`, `os.getxattr`, `os.listxattr` and
`os.removexattr` in `harness/posix/posix_driver.py`, one `do_...` handler
each (they take `follow_symlinks=`); arms in `posix_replay.py`; the feature
key in `harness/posix/configs/ext4.json`. The harness maps a value symbol to
bytes the way it does for file blocks.

**In chimera.** chimera replays the posix corpus in six cells
(`src/posix/tests/quint/configs/{memfs,disk,nfs3,nfs4,smb,fuse}.json`)
through its own replayers and its own POSIX library, and that library has no
xattr call. The existing feature keys default to `explore`, so each of those
configs has to take a position on a new `F_XATTR`: `unsupported` until the
library can make the call, then whatever each backend really does. As with
the nfs4 replayer in [gap 1](01-nfs4-test-stateid.md), a new request kind
has to land in chimera's replayers together with the model change.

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
- Each of chimera's six posix cells states `F_XATTR`, and its suite passes
  with the new request kinds in the corpus.
