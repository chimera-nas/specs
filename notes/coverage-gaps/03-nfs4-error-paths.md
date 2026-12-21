<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 3. Stale and bad filehandles, and other thin error paths

**Model:** nfs4 · **Size:** small each · **Status:** in progress (filehandles done: [#68](https://github.com/chimera-nas/specs/pull/68), chimera [#1968](https://github.com/chimera-nas/chimera/pull/1968); step 3 to do)

## What it is

Many nfs4 operations are well covered on success and thinly covered on
failure. The clearest case was the filehandle: the generator never sent an
invalid one, so the errors a server must give for a stale or garbage handle
were never tested. Step 2 below closed that; step 3, the rest of the thin
error paths, is still to do.

Two different errors are involved
([RFC 8881](https://www.rfc-editor.org/rfc/rfc8881) §15.1.2, verified):

- **`NFS4ERR_BADHANDLE`** (§15.1.2.1): "Illegal NFS filehandle for the
  current server. The current filehandle failed internal consistency checks.
  Once accepted as valid (by PUTFH), no subsequent status change can cause
  the filehandle to generate this error."
  - **4.1 and later:** PUTFH's alone among the operations. §15.2 lists it
    for PUTFH and nothing else; §15.4 adds only the callback operations.
  - **4.0:** [RFC 7530](https://www.rfc-editor.org/rfc/rfc7530) §13.2 and
    §13.4 list it for most operations that use a filehandle, which reads as
    if a server could defer it to the first use. But §13.1.2.1 has the same
    last sentence as above, so a 4.0 PUTFH that answers `NFS4_OK` has
    accepted the handle. The refusal belongs at PUTFH at every minor
    version, and that is what the model predicts.
- **`NFS4ERR_STALE`** (§15.1.2.7): "The file referred to by that filehandle
  no longer exists or access to it has been revoked." It is in the error
  lists of PUTFH, RESTOREFH and every operation that uses the current
  filehandle (§15.2, and RFC 7530 §13.2), so a server may report it where
  the handle is presented or where it is first used.

## What the model had before #68

All in `quint/nfs/`:

- `opPutfh` always answered `OK`, and the generator presented only live
  inodes. The comment on `usableLayouts` in `nfs4.qnt` said the generator
  "must not present" a stale handle, because the RFC leaves open where
  `STALE` is reported (R-CORE-102).
- `fhGate` already answered `STALE` at the first use of a handle whose inode
  is no longer live (`fsLive`); about 37 evaluators call it.
- `E_BADHANDLE` was defined and never used.
- `nfs4_coverage_baseline.txt` had no `:STALE` or `:BADHANDLE` line, and 21
  of the model's 59 reply kinds had exactly one bucket in it.

## Step 1: measure

Run, from the repo root:

```
tools/measure-nfs4.sh [run|chimera|pinned]
```

| Mode | Models from | Configs from | Answers |
|------|-------------|--------------|---------|
| `run` (default) | this checkout | the 12 instances in `nfs4_run.qnt`, under every step flavour `nfs4.qnt` defines (11 on `main` today) | "What can the generator reach at all?" Needs only this repo. |
| `chimera` | this checkout | chimera's real nfs4 configs | "What will chimera's coverage gate see with my branch?" Use while working on a gap. |
| `pinned` | chimera's `ext/specs` submodule | chimera's real nfs4 configs | "What does the gate see today?" Reproduces the real corpus. Needs chimera on a commit whose configs match its pin (its `main`), and refuses to run unless `ext/specs` is clean and at the pinned commit. |

The chimera repo is the consuming project: it embeds this repo as
`ext/specs`, owns the configs (`src/server/nfs/tests/quint/configs/`), and
registers the `coverage_nfs4` test that reads the baseline. `chimera` and
`pinned` read the cell list out of chimera's `CMakeLists.txt`, render the
configs with `tools/mkconfig.js` as the real build does, and glob the same
directories the real test globs. chimera registers a strict twin of every
nfs4 cell (the same configs with no deviations), and both are counted. Set
`CHIMERA=/path` if the checkout isn't at `../chimera`.

Each mode prints what each tree is at and writes to
`build/coverage-measure/nfs4-<mode>/` (set `MEASURE_OUT` for another place;
the script empties the directory first and only ever removes one it created):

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
  only by the named regression scenarios in chimera's configs, and one only
  in a cell whose policy no `nfs4_run.qnt` instance has (finding 5).
- A bucket in `new.txt` is reached by the generator and not protected by the
  baseline.
- `run` mode is one seed. Re-run with `SEED=0x9` or `STEPS=200 TRACES=16`
  before concluding a bucket is unreachable by the walk. That does not help
  for a bucket the instances' constants rule out; check the evaluator for
  those.

### Step 1 results

First measured on 2026-11-30, before any gap work, and again on 2026-12-21
with gaps 1 and 3 merged in both repos. quint 0.32.0 both times.

| | `run`, 11-30 | `pinned`, 11-30 | `run`, 12-21 | `pinned`, 12-21 |
|---|---|---|---|---|
| specs models at | `106e35d` | `106e35d` | `486f413` | `486f413` |
| chimera configs at | (none) | `52d23b32` | (none) | `047cad8f` |
| step flavours | 9 | | 11 | |
| traces | 864 | 418 | 1056 | 524 |
| observed buckets | 292 | 283 | 303 | 295 |
| baseline buckets | 262 | 262 | 273 | 273 |
| observed, not in baseline | 37 | 21 | 37 | 22 |
| in baseline, not observed | 7 | **0** | 7 | **0** |
| reply kinds with only `OK` | 13 | 16 | 12 | 15 |

Both dates are chimera's `main`. On 2026-12-21 the measured checkout was
chimera's gap 3 branch, whose test directory and `ext/specs` pin are the
same as `main` at `047cad8f`. On 2026-11-30 `chimera` mode gave the same
bucket set as `pinned`.

**Finding 1: `STALE` and `BADHANDLE` were unreachable everywhere; now they
are reached and gated.** On 2026-11-30 no mode produced a bucket ending in
`:STALE` or `:BADHANDLE`. Since #68 the `pinned` corpus has
`v4:SPutfh:BADHANDLE` (506 hits), `v4:SGetattr:STALE` (126),
`v4:SGetfh:STALE` (132), `v4:SLookupp:STALE` (114), `v4:SReaddir:STALE`
(84), `v4:compound:STALE` and `v4:compound:BADHANDLE`, and all seven are in
the baseline.

**Finding 2: 14 reply kinds have no error path in the real corpus** (16 on
2026-11-30; `SGetattr` and `SPutfh` left the list with step 2):

```
SAccess  SCreateSession  SDelegreturn  SExchangeId  SGetattrWide  SIoAdvise
SListxattrs  SLocku  SOpenConfirm  SPutrootfh  SReadPlus  SSavefh
SSetclientid  SSetclientidConfirm
```

`single-ok.txt` also names `STestStateid`, making 15. It is not a gap: from
4.1 the operation's own status is always `OK` (RFC 8881 §18.48.3), and its
outcomes are the per-stateid codes, which have buckets of their own (see
[gap 1](01-nfs4-test-stateid.md)).

Eleven of the 14 are `OK`-only in `run` mode as well, so no instance and no
flavour reaches an error for them. The other three (`SIoAdvise`,
`SListxattrs`, `SReadPlus`) pick up `NOTSUPP` in `run` mode, from instances
that switch the feature off. chimera's configs pin those features on, so the
"unsupported" answer is never part of the gated corpus.

**Finding 3: the baseline undersells four reply kinds.** `SClose`,
`SFreeStateid`, `SGetdeviceinfo` and `SLayoutget` have one bucket each in the
baseline and more than one in the real corpus. Of the baseline's 20
single-bucket kinds (21 before step 2), that leaves the 14 of finding 2,
`STestStateid`, and `SVerify`. `SVerify`'s one bucket is
`v4:SVerify:NOT_SAME`, so it is not `OK`-only and is rightly absent from
finding 2, but it means the gated corpus never reaches VERIFY's success
path (`run` mode does reach `v4:SVerify:OK`). Step 3 takes it as a 15th
name.

**Finding 4: 22 buckets are reached by the real corpus and not protected.**
If a model change stopped producing one of these, no gate would notice:

```
v4:SClone:LOCKED            v4:SLayoutreturn:BAD_STATEID  v4:SRead:SYMLINK
v4:SClose:EXPIRED           v4:SLayoutreturn:OK           v4:SRename:ISDIR
v4:SClose:OLD_STATEID       v4:SLayoutreturn:OLD_STATEID  v4:SSecinfo:SYMLINK
v4:SCommit:WRONG_TYPE       v4:SLink:NAMETOOLONG          v4:SWrite:SYMLINK
v4:SFreeStateid:OK          v4:SLockt:INVAL               v4:compound:BADLAYOUT
v4:SGetdeviceinfo:OK        v4:SLockt:SYMLINK             v4:compound:EXPIRED
v4:SLayoutcommit:BADLAYOUT  v4:SLayoutcommit:OK           v4:compound:OLD_STATEID
v4:SLayoutget:OK
```

The 21 of 2026-11-30 are all still here; `v4:SRename:ISDIR` is new since.
Worth raising with the maintainers. It may be deliberate: the baseline
file's header says to raise it "once new behaviour is deliberate". If it
isn't, adding these lines is a small, low-risk first contribution.

**Finding 5: `run` mode misses 7 baseline buckets** (the same 7 on both
dates). Six come only from named scenarios: `SClone:BAD_STATEID`,
`SClone:OPENMODE`, `SSetattr:INVAL`, `SWrite:INVAL`, `x:open-exclusive41`
and `x:open-exclusive41-ok`. chimera's configs reach them through
`scenarios` entries such as `cloneBadStateidRegression`; random generation
alone does not.

The seventh, `SLookupp:NOENT`, is not a scenario bucket. `opLookupp` answers
`NOENT` only at the pseudo-root, or at ROOT when `rootExport` is set, and all
12 instances in `nfs4_run.qnt` bind `P_ROOT_EXPORT = false`, so `run` mode
cannot reach it with any seed. chimera reaches it by random walk in its
`nfs4_memfs41_root` cell (`policies.rootExport: true`).

The piles for step 3 are still to do: one line per name in finding 2, and
one for `SVerify`.

## Step 2: the filehandle gap (done)

Merged as specs `486f413` (#68) and chimera #1968 (`fa1e533e`, `e80c94d9`,
`3f66e25e`, `9f09d9ee`). Where this section and the code disagree, the code
is right.

### The design question, and its answer

The RFC lets a server report a stale handle at PUTFH or at the first
operation that uses it. Those two behaviours give compounds of **different
lengths**:

```
[SEQUENCE, PUTFH(stale), GETATTR]

server A:  SEQUENCE ok, PUTFH STALE                 (2 results)
server B:  SEQUENCE ok, PUTFH ok,    GETATTR STALE  (3 results)
```

This is why the generator used to avoid stale handles. It looks as if an
accept set on one reply (`stAccept`) could not cover both, since it widens a
single status and not the shape of the reply. That is not so: both
replayers already accepted the shorter reply. When an operation answers a
status listed in its `stAccept`, they stop comparing the compound's length
and status, which follow from that one answer.

So the model predicts the deferred shape (server B), and the PUTFH's accept
set also lists the refusal (server A). No per-server policy and no
capability skip are needed. (A first implementation picked one shape per
cell with a policy constant; review of this doc showed it was not needed.)

What the accept set does not cover is what follows the PUTFH: server A
stops there, the model runs on. So a stale PUTFH is only generated in front
of an operation that uses the handle and changes nothing, and the compound
ends in `STALE` with the same state on every server.

### What was built

**Model** (`nfs4_ops.qnt`):

- `fhStale(a, i)`: the inode is not live (and is neither the pseudo-root
  nor "no handle").
- `opPutfh` always sets the current filehandle and predicts `OK`; for a
  stale inode its `stAccept` is `{OK, STALE}`. `fhGate` refuses at the first
  use as before.
- `opRestorefh` does the same for a stale saved handle. With no saved
  handle, 4.0 answers `RESTOREFH`; from 4.1 the accept set adds
  `NOFILEHANDLE`, which RFC 8881 §15.1.16.4 says supersedes it and which
  §18.27.3 and the §15.2 table name.
- A new request kind, `RPutfhBad`, for bytes that are not a filehandle.
  `opPutfhBad` answers `BADHANDLE` at every minor version and leaves the
  current filehandle as it was, so the compound ends there (see "What it
  is" for why 4.0 is no exception).

**Generator** (`nfs4.qnt`):

- `staleInos`: inodes removed and reaped (`fs.removed`; `nextIno` never
  hands a number out twice) that no layout names. An unlinked file that is
  still open or delegated is live until its last pin goes (`pinnedInos`),
  and one a layout names is left out because servers differ on it.
- `putfhStale` sends `[PUTFH(stale), use]`, where the use is GETATTR,
  GETFH, READDIR or LOOKUPP. The handle is always one that was stale before
  the compound began: a handle whose object is removed inside the same
  compound is not generated, because servers that hold the object
  referenced for the length of the compound answer it differently.
- `putfhBad` sends `[PUTFH(bad), GETATTR]`.
- Both are drawn only by a new flavour, `stepFilehandle`:
  `stepNamespaceBody` five times, `putfhStale` twice, `putfhBad` once, and
  `openConfirm`, without which no file opened in a 4.0 walk is ever closed
  and so never reaped. A flavour of its own because adding an action to an
  existing flavour's list re-rolls every walk of that flavour (see
  [gap 1](01-nfs4-test-stateid.md)).
- Two fixed traces. `staleFilehandleRegression` creates and removes a
  directory, a symbolic link and a regular file (opened, confirmed at 4.0,
  its delegation returned where the cell grants one, and closed before
  its REMOVE), presents each handle again, then LOOKUPP from the removed
  directory, a bad handle, and the root's own handle to see that the server
  still serves. `staleDirLinkFilehandleRegression` is the same without the
  regular file, for knfsd (see "What replaying it found").

**Self-tests** (`nfs4Test.qnt`): `staleFhTest`, `badFhTest`,
`staleFhOpenFileTest` (an unlinked file that is still open is not stale),
`staleFhLayoutHeldBackTest`, `staleFhInsideCompoundTest`
(`PUTFH(file), SAVEFH, PUTFH(parent), REMOVE, RESTOREFH, GETATTR`) and
`randomFilehandleWalkTest` in `nfs4Test42`; `staleFhDeferredTest`,
`badFh40Test`, `restorefhNoSaved40Test` and `randomFilehandleWalk40Test` in
`nfs4Test40`. `compoundThreadingTest` also checks that a SAVEFH/RESTOREFH
round trip on a live handle accepts only `OK`.

**Coverage.** Seven baseline lines: `v4:SGetattr:STALE`,
`v4:SGetfh:STALE`, `v4:SLookupp:STALE`, `v4:SReaddir:STALE`,
`v4:SPutfh:BADHANDLE`, `v4:compound:STALE` and `v4:compound:BADHANDLE`.
There is no `v4:SPutfh:STALE`: the model's trace carries the deferred
shape, so `STALE` lands on the operation behind the PUTFH.

**Python harness** (`harness/nfs/`): `BAD_FH`, 32 bytes of `0xee`, is what
`RPutfhBad` sends: not empty and not over `NFS4_FHSIZE`, which servers
refuse for other reasons, and with a first byte knfsd reads as an unknown
handle version. A stale PUTFH needs nothing new: the replayer's map from
model inode to wire handle never drops an entry, so it sends the handle the
server issued while the object lived. `check_accepted_error_ends` in
`nfs4_replay.py` closes a hole the waiver opened: an error accepted through
`stAccept` must be the last result and equal the compound status, otherwise
a reply that went on after it, or ended with a different status, would
pass.

**chimera** (#1968): the C replayer's `RPutfhBad` arm (`mbt_bad_fh`, the
same bytes) and the same accepted-error check (`check_accepted_error_ends`
in `nfs4_mbt_replay.c`); `staleFilehandleRegression` and a `stepFilehandle`
batch (8 walks of 80 steps) in `nfs4_memfs40/41/42.json`; the `ext/specs`
bump. chimera's server refuses both at PUTFH (`nfs4_proc_putfh.c`: a
handle that fails authentication is `BADHANDLE`, a missing object `STALE`),
so it needed no server change for this.

### What replaying it found

- **ganesha** 4.0, 4.1 and 4.2: `staleFilehandleRegression` replays clean.
- **knfsd** 4.0: the regular file's handle was still served (GETATTR `OK`)
  after its CLOSE and REMOVE. Read from the kernel source, not observed:
  knfsd's threads are kernel threads, so the final `fput` of the file it
  held for the OPEN goes to a workqueue, and a REMOVE on a local file
  system does not wait for it; until it runs the inode is cached and the
  handle decodes. Linux 6.9 closes the file synchronously, so this is a
  timing race in older kernels (CI runs 6.8). knfsd's configs therefore
  run `staleDirLinkFilehandleRegression`, which passes, LOOKUPP included.
- **knfsd** 4.1 and 4.2: not replayed yet, for the pNFS reason in
  [gap 1](01-nfs4-test-stateid.md#what-replaying-it-found); specs #69 is
  meant to fix that.
- **chimera**: the quick tier replays the corpus against the memfs,
  diskfs, cairn, linux and io_uring backends, and all pass. A replay with
  the first implementation, which accepted only a refusal at PUTFH, showed
  that every backend refuses stale and bad handles there. The
  `stepFilehandle` walk also found a
  bug unrelated to filehandles. An EXCLUSIVE4 OPEN of a name that is a
  dangling symbolic link answered `NOENT` on the linux and io_uring
  backends where RFC 7530 §16.16.5 says `EXIST`. After `EEXIST`, chimera
  re-opens the name to read the stored verifier, and that re-open followed
  the link on the host. Fixed in #1968 by opening with
  `CHIMERA_VFS_OPEN_NOFOLLOW` (`nfs4_proc_open.c`).

The CI logs say only whether a trace matched, not which shape a server
chose for a stale handle, so whether ganesha and knfsd 4.0 refuse it at
PUTFH or at the first use is still unrecorded. For a bad handle it is
known: the model accepts only a refusal at PUTFH, and both pass.

### Not covered

- A handle that goes stale inside one compound (above).
- A removed file that a layout still names (above).
- **Volatile handles.** `E_FHEXPIRED` exists in `nfs4_ops.qnt`, but the
  model assumes persistent filehandles.

## Step 3: the rest of the list

Go through the 14 names in finding 2 one reply kind at a time. For each, open its
evaluator in `nfs4_ops.qnt` and sort it into one of three piles. `SVerify` is
a 15th name with the opposite problem (finding 3): its success path is the
one the gated corpus never reaches.

| Pile | Meaning | Action |
|------|---------|--------|
| Evaluator has error arms, generator never reaches them | a generator gap | add a targeted action, as `freeStateidOpen` and `reclaimAgain` do |
| Evaluator has no error arms, the RFC lists errors a client can cause | a model gap | add the arm, then the action |
| The RFC's errors need something the model lacks (a second principal, a clock, a restart) | out of scope | note it and move on |

Write the pile next to each name in "Step 1 results". Any new action goes
in a flavour of its own, as `putfhStale` did.

## Done when

- Step 1's results are in this doc. (Done 2026-11-30, re-measured
  2026-12-21.)
- PUTFH with a removed handle, and with a garbage handle, are generated,
  tested and replayed. (Done: #68 and chimera #1968; knfsd 4.1/4.2 wait on
  #69.)
- Every name in finding 2, and `SVerify`, has a pile.

## References

- [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881) §15.1.2.1 (BADHANDLE),
  §15.1.2.7 (STALE), §15.1.16.4 (RESTOREFH superseded), §15.2 (errors per
  operation), §15.4 (operations per error), §18.19 (PUTFH), §18.27
  (RESTOREFH).
- [RFC 7530](https://www.rfc-editor.org/rfc/rfc7530) §13.1.2.1, §13.2 and
  §13.4 (the same for 4.0), §16.16.5 (OPEN EXCLUSIVE4), §16.20 (PUTFH).
