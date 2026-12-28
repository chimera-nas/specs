<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 1. NFSv4.1 TEST_STATEID

**Model:** nfs4 · **Size:** small model, medium end to end · **Status:** done ([#66](https://github.com/chimera-nas/specs/pull/66), chimera [#1946](https://github.com/chimera-nas/chimera/pull/1946)); knfsd not replayed yet

This doc describes the change as it was merged: specs `79114a3` (#66) and
chimera #1946 (`60018cd4`, `3a2a05d1`, `02f81180`). Where this doc and the
code disagree, the code is right.

## What it is

TEST_STATEID ([RFC 8881](https://www.rfc-editor.org/rfc/rfc8881) §18.48,
operation 55, verified) takes a list of stateids and returns one status code
for each. A client uses it after the server signals that some state was
revoked, to find out which of its stateids survived. It is REQUIRED in
NFSv4.1 and does not exist in 4.0.

What the RFC says, in the words that matter for a model (§18.48.3):

- "For each stateid, the server returns the status code that would be
  returned if that stateid were to be used in normal operation."
- "Returning such a status indication is not an error and does not cause
  COMPOUND processing to terminate." So the operation's own status is `OK`
  even when every stateid in the list is bad.
- Three exceptions to the normal checks:
  1. "There is no check for the type of stateid object."
  2. "There is no reference to the current filehandle."
  3. "Special stateids are always considered invalid (they result in the
     error code NFS4ERR_BAD_STATEID)."
- "All stateids are interpreted as being associated with the client for the
  current session."
- The per-stateid codes are `NFS4ERR_OK`, `BAD_STATEID`, `OLD_STATEID`,
  `EXPIRED`, `ADMIN_REVOKED` and `DELEG_REVOKED`. Nothing else.

The RFC says nothing about TEST_STATEID and lease renewal. Lease renewal
comes from SEQUENCE (§18.46.3), which every 4.1 compound starts with.

## Why it was a gap

The model had no TEST_STATEID request, so no trace carried one and no
server's implementation was ever replayed. chimera's server implements the
operation (`src/server/nfs/nfs4_proc_test_stateid.c`), so it had server code
that no generated trace reached.

## What was built

All model files are in `quint/nfs/`.

### Types and evaluator (`nfs4_ops.qnt`)

```
| RTestStateid(List[SidSel])                       // in OpReq
| STestStateid({ st: int, codes: List[int] })      // in OpRes
```

`SidSel` is `SelAnon | SelBypass | SelRef(SidRef)`, so the two special
stateids can be in the list.

`opTestStateid` answers `OP_ILLEGAL` at minor 0 and otherwise `OK` with one
code per stateid from `testOne`. It calls no `fhGate`, returns `a.sdb`
untouched, and the compound carries on after it.

`testOne` decides one stateid in this order:

1. A special stateid is `BAD_STATEID`.
2. A stateid that is not live in any table (`sidLiveAny`) is `BAD_STATEID`.
   This comes first, so no record is looked up for a closed, freed or
   never-issued stateid.
3. A live stateid issued to a client other than the session's
   (`sidClientOf` against `a.seqClient`) is `BAD_STATEID`. `resolveSel`
   already applies the same rule to I/O (RFC 8881 §15.1.5.2); TEST_STATEID
   reuses the idea, not the function, because `resolveSel` also checks the
   current filehandle and the stateid's kind.
4. Otherwise `checkSid` decides: `OK`, `OLD_STATEID` for a seqid behind the
   current one, `BAD_STATEID` for one ahead of it.

The kind a request labels a stateid with is ignored (`sidKindOf` finds the
table the stateid really sits in), which is the RFC's "no check for the type
of stateid object".

### Outcomes

| Per-stateid code | When | Predicted? |
|------------------|------|------------|
| `OK` | live stateid of this client, current or zero seqid | yes |
| `BAD_STATEID` | special stateid; closed, freed or never issued; future seqid; another client's | yes |
| `OLD_STATEID` | live, but the seqid is behind the current one | yes |
| `EXPIRED` | lease expired | no: unreachable. `expiredSids` is filled only by `applyLeaseLost`, which only the `leaseLost` action reaches, and that is guarded by `MINOR == 0`; TEST_STATEID exists only from 4.1. |
| `ADMIN_REVOKED`, `DELEG_REVOKED` | the server revoked the state | no: these need a server that remembers a stateid after invalidating it, and the model forgets the record at that point. |

Operation-level: `OP_ILLEGAL` at minor 0, otherwise `OK`.

The model does have one revocation, `revokeLayoutsOn` in `nfs4_state.qnt`: a
SETATTR that sets the size revokes the outstanding layouts on the file and
puts their stateids in `freedSids`. A server may answer `DELEG_REVOKED` for
such a stateid (RFC 8881 §15.1.5.3 covers revoked layouts as well as
delegations), where the model would say `BAD_STATEID`. The generator
therefore never presents a stateid from `freedSids`; see below.

### Generator (`nfs4.qnt`)

`testStateid` sends `[SEQUENCE, TEST_STATEID]` with one to three stateids
drawn from `tsPool`:

- the two special stateids;
- every stateid in `tsLiveSids` (usable opens, locks, delegations that are
  not under recall, and usable layouts), each under the four seqid choices
  of `tsSel`: zero, the current one, the one before it and the one after
  it. A stateid still at seqid 1 has no earlier seqid, so its "one before"
  falls back to zero. A layout stateid is only presented with its current
  seqid, and the `stepStateid` flavour draws no LAYOUTGET, so its walks
  hold no layout stateid to present.

The asking client is drawn independently of the stateids, which is how
"another client's stateid" is reached.

Not drawn by the walk, on purpose:

- anything in `freedSids` (see the revoked-layout note above);
- a delegation under recall: the server revokes it at the recall deadline,
  after which the answer is `DELEG_REVOKED`, and the model does not track
  that deadline.

`testStateid` is drawn only by a flavour of its own, `stepStateid`
(`stepStateBody` twice, `testStateid` once). The first version added the
action to `stepBody` and `stepStateBody`, and that re-rolled every walk of
those two flavours in every cell: adding an arm to an `any { }` list changes
which arm each random draw lands on. With its own flavour, the corpus from
`harness/nfs/configs` is the one `main` generated before, plus the new
traces. One more difference: enabling the ganesha deviation (below) adds
its id to the `caps` of every ganesha 4.2 trace.

No config in this repo has a `stepStateid` batch; the self-test
`randomStateidWalkTest` runs the flavour here. chimera's `nfs4_memfs41` and
`nfs4_memfs42` configs replay it (8 walks of 80 steps each).

`testStateidRegression` is a fixed trace (4.1+ cells): an open stateid is
opened and upgraded, tested by its owner under all four seqid choices
together with both special stateids, tested by a second client under the
same four choices, closed, and tested again. It exists because a cell
without a `stepStateid` batch draws no TEST_STATEID at all, and because the
walk never presents a closed stateid. It is in the knfsd 4.1/4.2 and
ganesha 4.2 configs here, and in chimera's 4.1 and 4.2 configs.

### Self-tests (`nfs4Test.qnt`)

In `nfs4Test42`: `testStateidSeqidTest` (the seqid window, with no
filehandle in the compound), `testStateidKindIgnoredTest`,
`testStateidSpecialTest` (also the empty list), `testStateidReadOnlyTest`
(state unchanged, and the compound carries on), `testStateidClosedTest`,
`testStateidOtherClientTest`, `testStateidFreedLockTest`,
`testStateidLiveKindsTest` (one live open, lock, delegation and layout
stateid each, so every arm of `sidKindOf` and `sidClientOf` runs) and
`randomStateidWalkTest` (80 steps of `stepStateid` under the invariant). In
`nfs4Test40`: `testStateidMinorGateTest` (`OP_ILLEGAL`).

### Coverage (`coverage.py`)

`classify_compound4` builds a bucket from each reply's `st`, which for this
operation only ever says `v4:STestStateid:OK`. So it also names each
per-stateid status: `v4:x:test-stateid-OK`, `-BAD_STATEID` and
`-OLD_STATEID`. Those three and `v4:STestStateid:OK` are in
`nfs4_coverage_baseline.txt`.

The buckets name the status, not its cause. `BAD_STATEID` is predicted for
five causes (a special stateid, a seqid past the current one, a closed or a
freed stateid, another client's), and one special stateid keeps the bucket
alive, so the baseline would not notice a corpus that stopped presenting
another client's stateid. `testStateidRegression` holds that case; the
comment in `coverage.py` says so.

### Harness (`harness/nfs/`)

`nfs4_client.py`: `OP_TEST_STATEID = 55`, `enc_test_stateid` and
`_dec_test_stateid`. `nfs4_replay.py`: an `RTestStateid` arm that resolves
each selector as any other stateid argument, and an `STestStateid` check
that compares the code array entry for entry. Unit tests in
`test_nfs4_replay.py`.

The Python replayer sends a model seqid of zero on a real stateid as the
server's current seqid (`wire_seq` in `nfs4_replay.py`), as it does for
every other operation. So against knfsd and ganesha the "zero" and
"current" choices are the same request, and a literal zero seqid (RFC 8881
§8.2.2) is not put to them. chimera's C replayer sends the model's seqid as
it stands (`resolve_sel` in `nfs4_mbt_replay.c`), so chimera does get a
literal zero.

### chimera

chimera #1946 carries the other half:

- **Server.** `nfs_state_table_test` in `src/server/nfs/nfs4_state.c`
  (with `state_table_test_locked`) judges the owner and the seqid under the
  shard lock and takes no reference. `nfs4_proc_test_stateid.c` calls it.
  Unit test: `test_test_stateid` in `tests/test_open_state_lookup.c`.
- **Replayer.** An `RTestStateid` arm in `tests/quint/nfs4_mbt_replay.c`.
- **Configs.** `testStateidRegression` and a `stepStateid` batch in
  `nfs4_memfs41.json` and `nfs4_memfs42.json`.
- **Submodule.** The `ext/specs` bump to `79114a3` in the same PR. The four
  new baseline lines turn chimera's `coverage_nfs4` red on any bump that
  arrives without the replayer arm and the configs, so the two cannot land
  apart.

## What replaying it found

- **NFS-Ganesha V6.5** answers `OK` when one client tests another client's
  live stateid at its current seqid, where §18.48.3 judges stateids for the
  client of the current session. Recorded as the deviation
  `G4-test-stateid-any-client`: declared in
  `quint/nfs4/corpus.schema.json`, a branch in `testOne` guarded by
  `hasDev`, and enabled in `ganesha_nfs4_42.json`. With it on, the model
  skips the ownership check and lets the seqid decide, so the second client
  of `testStateidRegression` is predicted `OK`, `OK`, `OLD_STATEID`,
  `BAD_STATEID`, and ganesha's replay in #66's CI matched all four. A seqid
  past the current one is `BAD_STATEID` with or without the deviation, so
  `tsForeign` does not count it as a hit. Everything else in the fixed
  trace matches on ganesha, the closed stateid included.
- **chimera** compared neither the seqid nor the owner, so it answered `OK`
  for an old or future seqid and for another client's stateid. Replaying the
  new traces against the unchanged server gave 12 mismatches. Fixed in
  #1946 (see "chimera" above). Before it was opened, a build and the quick
  tier ran on a Linux VM (383 of 383 passed). chimera's extended tier was
  not run by hand; upstream's scheduled Extended workflow ran it on a
  `main` that contains the change, and every NFS shard was green.
- **knfsd** has not answered these traces yet. In CI every trace of the
  knfsd 4.1 and 4.2 cells was skipped at the first EXCHANGE_ID, because
  the kernel server sets `EXCHGID4_FLAG_USE_PNFS_MDS` whenever it is built
  with pNFS support and the cells state pNFS as unsupported. That is not
  specific to this change. Specs
  [#69](https://github.com/chimera-nas/specs/pull/69) (open) adds a
  tolerance for a server that advertises the pNFS MDS role but has no
  layouts to hand out, so the knfsd 4.1 and 4.2 cells replay for the first
  time. Their first replays found mostly harness bugs, not knfsd ones. The
  worst was that `nfs4_replay.py` read `EXCHGID4_FLAG_CONFIRMED_R` from the
  wrong bit (`0x40000000`, where RFC 8881 says `0x80000000`). That bug had
  also produced a false ganesha deviation, `G4-exchange-id-no-confirmed-r`,
  which #69 removes. As of 2026-12-21 the knfsd job on #69 still fails;
  ganesha passes.

## Still open

- A knfsd result, through #69.
- A literal zero seqid to knfsd and ganesha (only chimera gets one).
- `EXPIRED`, `ADMIN_REVOKED` and `DELEG_REVOKED` stay unpredicted until the
  model keeps a record of a stateid it has invalidated.

## References

- [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881) §18.48 TEST_STATEID;
  §18.38 FREE_STATEID; §8.2.2 and §8.2.4 (stateid structure and validation);
  §15.1.5.2 and §15.1.5.3 (BAD_STATEID, DELEG_REVOKED); §18.46.3 (SEQUENCE
  and the lease).
