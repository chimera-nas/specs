<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 3. Stale and bad filehandles, and other thin error paths

**Model:** nfs4 · **Size:** small each · **Status:** step 1 measured

## What it is

Many nfs4 operations are well covered on success and thinly covered on
failure. The clearest case is the filehandle. The generator never sends an
invalid one, so the errors a server must give for a stale or garbage handle
are never tested.

Two different errors are involved (RFC 8881 §15.1.2, verified):

- **`NFS4ERR_BADHANDLE`** (§15.1.2.1): "Illegal NFS filehandle for the
  current server. The current filehandle failed internal consistency checks.
  Once accepted as valid (by PUTFH), no subsequent status change can cause
  the filehandle to generate this error." So this one belongs to PUTFH.
- **`NFS4ERR_STALE`** (§15.1.2.7): "The file referred to by that filehandle
  no longer exists or access to it has been revoked." PUTFH's own error list
  (§15.2) includes both `BADHANDLE` and `STALE`.

## What the model has today

All in `quint/nfs/`:

- **PUTFH always succeeds.** `opPutfh` in `nfs4_ops.qnt` sets the current
  filehandle and returns `OK`. Its comment: "The generator only presents live
  inos; a removed ino would surface STALE here or at first use (R-CORE-102
  leaves the position open)."
- **STALE is modelled at first use.** `fhGate` in `nfs4_ops.qnt` returns
  `E_STALE` when the current filehandle's inode is no longer live (`fsLive`).
  About 37 evaluators call it. `opRename`, `opLink`, `opCopy` and `opClone`
  have their own `E_STALE` arms for the saved filehandle.
- **The generator avoids it on purpose.** The comment on `usableLayouts` in
  `nfs4.qnt` says: "the model deliberately leaves the position of that STALE
  open -- PUTFH may report it or defer to the first use (R-CORE-102) -- so
  the generator must not present one." This is a reasoned choice, not an
  oversight. See "The design problem" below.
- **No `STALE` bucket in the baseline.** `nfs4_coverage_baseline.txt` has no
  line ending in `:STALE` for any operation.
- **`BADHANDLE` is defined and never used.** `E_BADHANDLE` in `nfs4_ops.qnt`
  has no other reference in `quint/` or `harness/`.
- **Other thin spots.** In the baseline, 21 of 59 reply kinds have exactly
  one bucket: `SAccess`, `SClose`, `SCreateSession`, `SDelegreturn`,
  `SExchangeId`, `SFreeStateid`, `SGetattr`, `SGetattrWide`,
  `SGetdeviceinfo`, `SIoAdvise`, `SLayoutget`, `SListxattrs`, `SLocku`,
  `SOpenConfirm`, `SPutfh`, `SPutrootfh`, `SReadPlus`, `SSavefh`,
  `SSetclientid`, `SSetclientidConfirm`, `SVerify`. The baseline is a minimum
  (see the [tracker](README.md)), so some of these are better covered than
  they look. Step 1 measures it.

Upstream `main` has since added an "uncertain layout" notion
(`layoutUncertain` in `nfs4_ops.qnt`) for layouts on an unlinked file. It
touches the same area. Rebase onto `main` and read it before starting step 2.

## Step 1: measure

Run, from the repo root:

```
notes/coverage-gaps/measure-nfs4.sh [run|chimera|pinned]
```

| Mode | Models from | Configs from | Answers |
|------|-------------|--------------|---------|
| `run` (default) | this checkout | the 12 instances in `nfs4_run.qnt`, under all 9 step flavours | "What can the generator reach at all?" Needs only this repo. |
| `chimera` | this checkout | chimera's real nfs4 configs | "What will chimera's coverage gate see with my branch?" Use while working on a gap. |
| `pinned` | chimera's `ext/specs` submodule | chimera's real nfs4 configs | "What does the gate see today?" Reproduces the real corpus. |

The chimera repo is the consuming project: it embeds this repo as
`ext/specs`, owns the configs (`src/server/nfs/tests/quint/configs/`), and
registers the `coverage_nfs4` test that reads the baseline. `chimera` and
`pinned` read the cell list out of chimera's `CMakeLists.txt`, render the
configs with `tools/mkconfig.js` as the real build does, and glob the same
directories the real test globs. Set `CHIMERA=/path` if the checkout isn't at
`../chimera`.

Each mode writes to `build/coverage-measure/nfs4-<mode>/`:

| File | Meaning |
|------|---------|
| `report.txt` | every bucket with its hit count; `low` marks buckets hit fewer than 2 times |
| `single-ok.txt` | reply kinds whose only observed outcome is `OK` |
| `new.txt` | observed here but not in the baseline |
| `missing.txt` | in the baseline but not observed here |

How to read it:

- A reply kind in `single-ok.txt` has **no error path reached by the
  generator** in that corpus. Those are the candidates for step 3.
- In `pinned` mode `missing.txt` must be empty. If it isn't, the gate is
  failing upstream.
- In `run` mode `missing.txt` is not empty: some baseline buckets are reached
  only by the named regression scenarios in chimera's configs.
- A bucket in `new.txt` is reached by the generator and not protected by the
  baseline.
- `run` mode is one seed. Re-run with `SEED=0x9` or `STEPS=200 TRACES=16`
  before concluding a bucket is unreachable.

### Step 1 results

Measured 2026-11-30, quint 0.32.0.

| | `run` | `pinned` | `chimera` |
|---|---|---|---|
| models at | `90e2a12` (this branch) | `106e35d` (specs main) | `90e2a12` |
| traces | 864 | 418 | 418 |
| observed buckets | 292 | 283 | 283 |
| baseline buckets | 262 | 262 | 262 |
| observed, not in baseline | 37 | 21 | 21 |
| in baseline, not observed | 7 | **0** | **0** |
| reply kinds with only `OK` | 13 | 16 | 16 |

`chimera` and `pinned` produced the same bucket set, so this branch being
two commits behind `main` makes no difference to coverage.

**Finding 1: `STALE` is unreachable everywhere.** No mode produced a bucket
ending in `:STALE` for any operation. `BADHANDLE` likewise. This confirms the
filehandle gap with data.

**Finding 2: 16 reply kinds have no error path in the real corpus.**

```
SAccess  SCreateSession  SDelegreturn  SExchangeId  SGetattr  SGetattrWide
SIoAdvise  SListxattrs  SLocku  SOpenConfirm  SPutfh  SPutrootfh
SReadPlus  SSavefh  SSetclientid  SSetclientidConfirm
```

Thirteen of them are `OK`-only in `run` mode as well, so no instance and no
flavour reaches an error for them. The other three (`SIoAdvise`,
`SListxattrs`, `SReadPlus`) pick up `NOTSUPP` in `run` mode, from instances
that switch the feature off. chimera's configs pin those features on, so the
"unsupported" answer is never part of the gated corpus.

**Finding 3: the baseline undersells four reply kinds.** `SClose`,
`SFreeStateid`, `SGetdeviceinfo` and `SLayoutget` have one bucket each in the
baseline and more than one in the real corpus. So the "21 single-bucket"
count above is really 16.

**Finding 4: 21 buckets are reached by the real corpus and not protected.**
If a model change stopped producing one of these, no gate would notice:

```
v4:SClone:LOCKED            v4:SLayoutreturn:BAD_STATEID  v4:SRead:SYMLINK
v4:SClose:EXPIRED           v4:SLayoutreturn:OK           v4:SSecinfo:SYMLINK
v4:SClose:OLD_STATEID       v4:SLayoutreturn:OLD_STATEID  v4:SWrite:SYMLINK
v4:SCommit:WRONG_TYPE       v4:SLink:NAMETOOLONG          v4:compound:BADLAYOUT
v4:SFreeStateid:OK          v4:SLockt:INVAL               v4:compound:EXPIRED
v4:SGetdeviceinfo:OK        v4:SLockt:SYMLINK             v4:compound:OLD_STATEID
v4:SLayoutcommit:BADLAYOUT  v4:SLayoutcommit:OK           v4:SLayoutget:OK
```

Worth raising with the maintainers. It may be deliberate: the baseline file's
header says to raise it "once new behaviour is deliberate". If it isn't,
adding these lines is a small, low-risk first contribution.

**Finding 5: 7 baseline buckets come only from named scenarios.** `run` mode
missed `SClone:BAD_STATEID`, `SClone:OPENMODE`, `SLookupp:NOENT`,
`SSetattr:INVAL`, `SWrite:INVAL`, `x:open-exclusive41` and
`x:open-exclusive41-ok`. chimera's configs reach them through `scenarios`
entries such as `cloneBadStateidRegression`. Random generation alone does not.

The piles for step 3 are still to do: one line per name in finding 2.

## Step 2: the filehandle gap

### The design problem

The RFC lets a server report a stale handle at PUTFH or at the first
operation that uses it. Those two behaviours give compounds of **different
lengths**:

```
[SEQUENCE, PUTFH(stale), GETATTR]

server A:  SEQUENCE ok, PUTFH STALE                 (2 results)
server B:  SEQUENCE ok, PUTFH ok,    GETATTR STALE  (3 results)
```

An accept set on one reply (`stAccept`, as `SRename` uses) can't express
that, because it widens a single status, not the shape of the whole reply.
This is why the generator avoids stale handles today. Any design has to
answer it. Three options:

1. **A policy constant**, for example `P_STALE_AT_PUTFH: bool`, bound per
   server in its config. The model then predicts one shape. This matches how
   the repo handles "the standard permits two answers" elsewhere (see
   `rootExport` and `conflictDelays` in `harness/nfs/configs/`). Probably the
   right answer.
2. **Only generate compounds where the shapes agree.** If PUTFH is the last
   op, server A answers `STALE` and server B answers `OK`; an accept set of
   `{OK, STALE}` on `SPutfh` covers both. Simple, and it tests less.
3. **A compound-level accept**, where the replayer accepts either shape.
   Needs harness changes and is the most invasive.

Ask the maintainers which they prefer before writing code. R-CORE-102 is
their requirement id for this; quote it.

### The work, assuming option 1

1. **Model.** In `opPutfh`: when the inode is not live and the policy says
   "at PUTFH", emit `SPutfh({ st: E_STALE })`. Otherwise keep today's
   behaviour and let `fhGate` report it at first use.
2. **Model, BADHANDLE.** `RPutfh` takes an `Ino`. A garbage handle needs
   either a reserved value (for example a constant `BAD_INO`) or a new
   request kind such as `RPutfhBad`. `opPutfh` answers `E_BADHANDLE` for it.
   Per §15.1.2.1 this error can only come from PUTFH, so no other evaluator
   changes.
3. **Generator.** `putfhStale`: pick an inode that was removed earlier in
   the run and is not pinned by an open (see `pinnedInos` and `fsReap`), then
   send `[PUTFH, GETATTR]`. `putfhBad`: send the garbage handle.
4. **Self-tests.** Stale at PUTFH; stale at first use; garbage handle; and
   a handle that goes stale inside one compound:
   `PUTFH(file), SAVEFH, PUTFH(parent), REMOVE(name), RESTOREFH, GETATTR`.
5. **Config.** Add the policy to `quint/nfs4/corpus.schema.json` and to the
   run instances in `nfs4_run.qnt`. Forgetting the instances is what broke
   them before (`P_ROOT_EXPORT`).
6. **Harness.** `nfs4_replay.py` keeps a `self.fh` map from model inode to
   wire handle, filled by `learn_fh`. It must keep the entry for a removed
   inode instead of dropping it, and must be able to send bytes no server
   would issue for the garbage case.

### Risks

- **Inode reuse.** Some servers hand a removed inode number to the next
  file created. The old handle then points at a live object with a different
  generation, and a correct server still answers `STALE`, but a buggy
  harness mapping could confuse the two. Keep stale handles in a separate
  map.
- **Open files.** An unlinked file that is still open is not stale. The
  generator must pick inodes the model has fully reaped.
- **Volatile handles.** `E_FHEXPIRED` exists in `nfs4_ops.qnt`. The model
  assumes persistent filehandles; say so in the PR.

## Step 3: the rest of the list

Go through the 16 names in finding 2 one reply kind at a time. For each, open its
evaluator in `nfs4_ops.qnt` and sort it into one of three piles:

| Pile | Meaning | Action |
|------|---------|--------|
| Evaluator has error arms, generator never reaches them | a generator gap | add a targeted action, as `freeStateidOpen` and `reclaimAgain` do |
| Evaluator has no error arms, the RFC lists errors a client can cause | a model gap | add the arm, then the action |
| The RFC's errors need something the model lacks (a second principal, a clock, a restart) | out of scope | note it and move on |

Write the pile next to each name in "Step 1 results".

## Open questions

- Which of the three designs for STALE do the maintainers want?
- Is `STALE` at PUTFH on knfsd and at first use on ganesha, or the other way
  round? Measuring it on both settles the policy's two values.

## Done when

- Step 1's results are in this doc. (Done 2026-11-30.)
- PUTFH with a removed handle, and with a garbage handle, are generated,
  tested and replayed.
- Every name in finding 2 has a pile.

## References

- RFC 8881 §15.1.2.1 (BADHANDLE), §15.1.2.7 (STALE), §15.2 (errors per
  operation), §18.19 (PUTFH). RFC 7530 §16.20 (PUTFH). Local copies in
  `notes/rfc/`.
