<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 1. NFSv4.1 TEST_STATEID

**Model:** nfs4 · **Size:** small model, medium end to end · **Status:** scoping (first pick)

## What it is

TEST_STATEID (RFC 8881 §18.48, operation 55, verified) takes a list of
stateids and returns one status code for each. A client uses it after the
server signals that some state was revoked, to find out which of its
stateids survived. It is REQUIRED in NFSv4.1 and does not exist in 4.0.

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

The RFC says nothing about TEST_STATEID and lease renewal. An earlier version
of this doc claimed it "must not renew the lease"; that was wrong. Lease
renewal comes from SEQUENCE (§18.46.3), which every 4.1 compound starts with.

## What the model has today

All in `quint/nfs/`:

| Piece | Where | Use for TEST_STATEID |
|-------|-------|----------------------|
| `RFreeStateid(SidRef)`, `SFreeStateid` | `OpReq` / `OpRes` in `nfs4_ops.qnt` | The neighbour to copy. |
| `opFreeStateid` | `nfs4_ops.qnt` | Shows the `a.minor == 0` arm (`E_OP_ILLEGAL`) and how an evaluator ends with `emit`. |
| `dispatch` | `nfs4_ops.qnt` | Holds the `RFreeStateid(sr) => opFreeStateid(a, sr)` arm; the new arm goes beside it. |
| `SidRef = { sid, kind, argSeq }` | `nfs4_ops.qnt` | A stateid as the model names it. `argSeq` is the seqid the client presents. |
| `SidSel = SelAnon \| SelBypass \| SelRef(SidRef)` | `nfs4_ops.qnt` | Adds the two special stateids. Use this as the list element so exception 3 is testable. |
| `checkSid(sdb, sid, kind, seq)` returning `SidOk \| SidOld \| SidBad` | `nfs4_state.qnt` | Already the "normal operation" check: unknown or freed is `SidBad`, stale seqid is `SidOld`, future seqid is `SidBad`, seqid 0 means "current". |
| `sidLive`, `sidSeqOf` | `nfs4_state.qnt` | Used by `checkSid`. |
| `freedSids`, `expiredSids` in `StateDB` | `nfs4_state.qnt` | Where dead stateids go. `purgeClient` and CLOSE fill `freedSids`; lease loss fills `expiredSids`. |
| `a.seqClient` | `Acc` in `nfs4_ops.qnt` | The client the compound's SEQUENCE named. Needed for "the client for the current session". |
| `lockFree`, `freeStateidOpen` | `nfs4.qnt` | Generator actions to copy. Both sit in `stepBody` and `stepStateBody`. |
| `usableOpens`, `usableLocks`, `readyClients`, `withSess` | `nfs4.qnt` | Building blocks for the new generator action. |

A comment on `delegIo` in `nfs4.qnt` already mentions "TEST_STATEID reports
it valid", so the authors have the operation in mind.

In the harness, `harness/nfs/nfs4_client.py` has `OP_FREE_STATEID = 45` and
`enc_free_stateid` but no `OP_TEST_STATEID`. FREE_STATEID's reply uses the
shared `_dec_void` decoder; TEST_STATEID needs its own.

**In chimera** (the server this corpus is mainly replayed against):

- The server **implements** the operation:
  `src/server/nfs/nfs4_proc_test_stateid.c`. So today chimera has server code
  for TEST_STATEID that no generated trace exercises. That is the gap in one
  sentence, and it means the first replay may well find a real difference.
- The C replayer, `src/server/nfs/tests/quint/nfs4_mbt_replay.c`, has an
  `RFreeStateid` arm and no `RTestStateid` one. chimera replays every trace
  in the corpus and expects all of it to match, so once the generator emits
  the new request, **chimera's suite fails until its replayer learns it.**
  The model change and the replayer change have to be coordinated across the
  two repos.

## Design

### Types

```
| RTestStateid(List[SidSel])                       // in OpReq
| STestStateid({ st: int, codes: List[int] })      // in OpRes
```

`kind` inside `SidRef` is a model convenience: it tells the evaluator which
table to look in. The wire stateid carries no kind, which is why the RFC's
"no type check" exception costs the model nothing.

### Evaluator

```
pure def testOne(a: Acc, s: SidSel): int =
    match s {
        | SelAnon    => E_BAD_STATEID
        | SelBypass  => E_BAD_STATEID
        | SelRef(r)  =>
            if (not(sidOwnedBy(a.sdb, r, a.seqClient))) E_BAD_STATEID
            else match checkSid(a.sdb, r.sid, r.kind, r.argSeq) {
                | SidOk  => OK
                | SidOld => E_OLD_STATEID
                | SidBad => E_BAD_STATEID
            }
    }

pure def opTestStateid(a: Acc, sids: List[SidSel]): Acc =
    if (a.minor == 0) emit(a, STestStateid({ st: E_OP_ILLEGAL, codes: [] }))
    else emit(a, STestStateid({ st: OK,
                                codes: sids.foldl([], (acc, s) =>
                                           acc.append(testOne(a, s))) }))
```

`sidOwnedBy` is new: it looks up the open, lock, delegation or layout record
and compares its `client` field with `a.seqClient`. Check that an equivalent
helper doesn't already exist before writing it.

Three properties to keep:

- **No `fhGate` call.** The op must work with no current filehandle.
- **`a.sdb` is returned untouched.** The op never changes state.
- **The compound continues** after a list full of bad stateids, because `st`
  is `OK`.

### Outcomes

| Per-stateid code | When | Reachable in the model today? |
|------------------|------|-------------------------------|
| `OK` | live stateid of this client, current or zero seqid | yes |
| `BAD_STATEID` | freed (`freedSids`), never issued, future seqid, special stateid, or another client's | yes, five ways |
| `OLD_STATEID` | live, but `argSeq` is behind the current seqid | yes, once the seqid has advanced (after OPEN_DOWNGRADE, or a second LOCK on the same lock stateid) |
| `EXPIRED` | stateid in `expiredSids` | **probably not.** See open questions. |
| `ADMIN_REVOKED`, `DELEG_REVOKED` | server revoked the state | **no.** The model has no revocation. `opFreeStateid`'s comment defers it to "the deferred restart scenarios". |

Operation-level: `OP_ILLEGAL` at `MINOR == 0`, otherwise `OK`.

So the first version covers three of the six codes. That is still the whole
"which of my stateids are good" question for a healthy server, and it leaves
a clear place to add the revoked codes when [gap 10](10-nfs4-reclaim.md)
lands.

### Generator

A `testStateid` action in `nfs4.qnt`, added beside `lockFree` in `stepBody`
and `stepStateBody`:

- guard: `MINOR >= 1` and at least one ready client
- pick a client `c`, then a list of one to three entries drawn from:
  - one of `c`'s live opens or locks, with `argSeq: 0`
  - the same with `argSeq` one behind (only when the current seqid is above 1)
  - the same with `argSeq` one ahead
  - a member of `sdb.freedSids`
  - a live stateid that belongs to a different client
  - `SelAnon` or `SelBypass`
- send `withSess(c, [ RTestStateid(list) ])`. No `RPutfh`.

A fixed list length of three keeps the state space small and still shows
that codes come back in request order.

For a `MINOR == 0` instance, add a separate small action (or relax the guard)
so the `OP_ILLEGAL` arm is reached.

### Self-tests

In `nfs4Test42` (`quint/nfs/nfs4Test.qnt`), next to the FREE_STATEID test:

1. live open stateid gives `[OK]`
2. the same stateid after CLOSE gives `[BAD_STATEID]`
3. a stale seqid gives `[OLD_STATEID]`
4. a future seqid gives `[BAD_STATEID]`
5. another client's live stateid gives `[BAD_STATEID]`
6. `SelAnon` and `SelBypass` give `[BAD_STATEID, BAD_STATEID]`
7. a mixed list returns codes in request order
8. no current filehandle: the compound is `[SEQUENCE, TEST_STATEID]` and
   succeeds
9. `sdb` is equal before and after
10. an op placed after TEST_STATEID in the same compound still runs

In `nfs4Test40`: one test that the op answers `OP_ILLEGAL`.

### Coverage

`classify_compound4` in `quint/nfs/coverage.py` builds a bucket from each
reply's `st` field: `v4:<ReplyTag>:<status>`. For TEST_STATEID that gives
only `v4:STestStateid:OK` and `v4:STestStateid:OP_ILLEGAL`. The per-stateid
codes would be invisible.

Add an interaction bucket per code, following the existing `v4:x:` pattern
in the same function:

```
v4:x:test-stateid-OK
v4:x:test-stateid-BAD_STATEID
v4:x:test-stateid-OLD_STATEID
```

Then add those lines, and the two `STestStateid` ones, to
`quint/nfs/nfs4_coverage_baseline.txt`. Confirm the generator produces them
with [`measure-nfs4.sh chimera`](measure-nfs4.sh), which uses chimera's real
configs against this branch: they should show up in `new.txt` before the
baseline edit and disappear from it after. If they show up in `run` mode
only, chimera's configs don't draw the flavour the action was added to.

### Harness

In `harness/nfs/nfs4_client.py`:

- `OP_TEST_STATEID = 55`
- `enc_test_stateid(sids)`: the op header, a count, then `pack_stateid` for
  each (the XDR is `stateid4 ts_stateids<>`)
- `_dec_test_stateid(u, st)`: when `st` is `OK`, a count followed by that
  many `nfsstat4` values; register it in the decoder table beside
  `OP_FREE_STATEID: _dec_void`

In `harness/nfs/nfs4_replay.py`:

- an `RTestStateid` arm beside the `RFreeStateid` one. `sid_of` already
  returns a stateid that names nothing for a sid the server never issued,
  which is what the "never issued" and "freed" cases need.
- the special stateids: find how the READ and WRITE arms turn `SelAnon` and
  `SelBypass` into wire stateids and reuse it
- a reply check that compares the `codes` list element by element

Add a case to `harness/nfs/test_nfs4_replay.py`, which runs without a server.

In chimera's `nfs4_mbt_replay.c`: an `RTestStateid` arm beside the
`RFreeStateid` one (it sets `a->argop` and fills the args with `set_stateid`),
and a result case beside `case OP_FREE_STATEID:` that compares the returned
status array with the trace's `codes`. Read
`nfs4_proc_test_stateid.c` first to see what chimera answers for each case in
the outcome table; any difference from the RFC is a finding to report, not
something to copy into the model.

## Suggested order of work

1. Types, `opTestStateid`, the `dispatch` arm. Run `quint typecheck`.
2. Self-tests 1 to 10. Run `quint test --main nfs4Test42`.
3. The generator action. Run `quint run --main nfs4Memfs41 --invariant inv`
   and check a trace contains the op.
4. `coverage.py` buckets, then `measure-nfs4.sh`, then the baseline.
5. Harness encoder, decoder, replay arm and unit test.
6. The chimera replayer arm, on a chimera branch whose `ext/specs` points at
   the specs branch.
7. Ask the maintainers how they want the two PRs ordered. Recent specs PRs
   touch only this repo, so there is a convention to learn.

Steps 1 to 5 need only this laptop.

## Open questions

- **`EXPIRED`.** Lease loss moves a client's stateids to `expiredSids` and
  leaves a tombstone in `lostClients`. TEST_STATEID only exists at 4.1+ and
  judges stateids against "the client for the current session". Can a client
  that lost its lease still send a compound on a session the model accepts?
  If not, `EXPIRED` is unreachable and the first version should leave it out.
  Read `leaseLostOf` in `nfs4.qnt` and the comment above `expiredSids` in
  `nfs4_state.qnt` to settle this.
- **Another client's stateid.** The RFC wording points to `BAD_STATEID`.
  Do knfsd and ganesha agree? If one answers differently, that is a deviation
  to record, not a model change.
- **Empty list.** The XDR allows zero stateids. Worth one test; probably not
  worth generating.
- **Live replay.** The done-when below needs a Linux machine. Ask in the PR
  whether maintainer CI covers it.

## Done when

- `quint test` passes for `nfs4Test42` and `nfs4Test40` with the new tests.
- `quint run` on a 4.1 instance reaches TEST_STATEID with no invariant
  violation.
- `measure-nfs4.sh chimera` shows the three `v4:x:test-stateid-*` buckets.
- `harness/nfs/test_nfs4_replay.py` passes with the new case.
- The harness replays a TEST_STATEID trace against knfsd or ganesha (Linux
  or CI).
- chimera's replayer handles the new request and its nfs4 MBT suite passes,
  or each difference is reported.

## References

- RFC 8881 §18.48 TEST_STATEID; §18.38 FREE_STATEID; §8.2.2 and §8.2.4
  (stateid structure and validation); §18.46.3 (SEQUENCE and the lease).
  Local copy: `notes/rfc/rfc8881.txt`.
