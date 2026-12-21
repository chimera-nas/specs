<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 10. NFSv4 server restart and state reclaim

**Model:** nfs4 · **Size:** large · **Status:** todo

> `quint/README.md` lists "state reclaim after a server restart" as left out
> of nfs4. Whether the maintainers want it added is not known. Ask first.

## What it is

When an NFSv4 server restarts, it loses its in-memory state: clients, opens,
locks, delegations. It then enters a **grace period**. During it, clients
reclaim what they held, using:

- OPEN with `CLAIM_PREVIOUS`
- LOCK with `reclaim = true`
- RECLAIM_COMPLETE in 4.1, to say they're done

Meanwhile the server refuses new conflicting state with `NFS4ERR_GRACE`.
After grace, reclaims get `NFS4ERR_NO_GRACE`. References: RFC 8881 §8.4.2
"Server Failure and Recovery" and §8.4.2.1 "State Reclaim"; RFC 7530 §9.6.2
(section titles verified).

This is where servers have real, data-losing bugs. For example, a lock
granted to a new client during grace that conflicts with a lock another
client is about to reclaim.

## What the model has today

The model has **half** of grace: the per-client rule, without the restart
that gives it meaning.

**Present** (all in `quint/nfs/`):

- **RECLAIM_COMPLETE**: `opReclaimComplete` in `nfs4_ops.qnt`. It sets
  `reclaimDone` on the client record (`nfs4_state.qnt`) and answers
  `COMPLETE_ALREADY` the second time.
- **A per-client grace gate at 4.1+.** RFC 8881 §18.51.3 (verified):
  "Whenever a client establishes a new client ID and before it does the first
  non-reclaim operation that obtains a lock, it MUST send a RECLAIM_COMPLETE
  ... If non-reclaim locking operations are done before the RECLAIM_COMPLETE,
  an NFS4ERR_GRACE error will be returned." The gate is the arm in `opOpen`
  that tests `not(...reclaimDone)` and emits `E_GRACE`. Its comment explains
  why LOCK needs no twin: lock state requires an open stateid.
- **Generator support**: `reclaimPending`, `reclaimComplete`,
  `openBeforeReclaim`, `reclaimAgain` and `reclaimFirst` in `nfs4.qnt`. Nine
  of the eleven step flavours are wrapped as
  `if (reclaimPending) reclaimFirst else ...`. The other two, `stepPnfs` and
  `stepData42`, are not: they carry `reclaimComplete` inside their own
  `any { }` list. Anyone changing the wrapper for Route B has to handle
  those two separately.
- **Baseline buckets**: `v4:SOpen:GRACE` and `v4:compound:GRACE` are in
  `nfs4_coverage_baseline.txt`.
- **Lease loss** as an explicit event: `leaseLost` and `leaseLostOf` in
  `nfs4.qnt`, with `expiredSids` and `lostClients` in `StateDB`. One client
  loses its state; the server does not.
- **Client reboot**: a new verifier on SETCLIENTID or EXCHANGE_ID purges the
  old record (`purgeClient` in `nfs4_state.qnt`).
- **Error codes defined**: `E_NO_GRACE`, `E_RECLAIM_BAD` and
  `E_RECLAIM_CONFLICT` in `nfs4_ops.qnt`. None is used by any evaluator.

**Absent:**

- **A server restart event.** Nothing empties the server's state as a whole.
- **Reclaim claims.** `OpenClaim` in `nfs4_ops.qnt` has `OCNull` and `OCFh`
  only. No `CLAIM_PREVIOUS`, no `CLAIM_DELEGATE_PREV`.
- **A reclaim flag on LOCK.** `RLock` has no such field.
- **A server-wide grace window.** Today "grace" ends per client, when that
  client sends RECLAIM_COMPLETE. After a real restart it is a property of
  the server.
- **4.0 grace.** `reclaimPending` is false at `MINOR == 0`.
- The comment on `opFreeStateid` says: "Freeing revoked delegations/layouts
  is part of the deferred restart scenarios." So the authors know.

### A pattern already in the repo

The NLM model has server grace and a reclaim flag, in a much smaller
setting. Read it before designing this:

- `lockStatus` in `quint/nfsaux/aux_nlm.qnt` takes `reclaim` and `inGrace`
  and returns `NLM4_DENIED_GRACE_PERIOD` for a non-reclaim request in grace.
  Its comment fixes the check order: filehandle, then grace, then conflict.
- `NLM_IN_GRACE` is a constant, bound `true` in one instance of
  `quint/nfsaux/nfsaux_run.qnt` and one test module. Grace is a whole-run
  setting there, not an event. That is a cheap first design for nfs4 too.
- `quint/nfsaux/aux_nsm.qnt` models the restart notification side
  (`SM_SIMU_CRASH`, `SM_NOTIFY`).

## Design

This is a design task before it's a coding task. Two routes:

### Route A: grace as a constant (small in the model; needs launcher changes to replay)

Copy NLM. A constant such as `P_IN_GRACE` says the whole trace runs inside
a server's grace window with nothing to reclaim.

- A non-reclaim OPEN answers `GRACE` for the whole trace. LOCK is not
  reachable this way: with no OPEN ever succeeding there is no open stateid
  to lock through.
- OPEN `CLAIM_PREVIOUS` is refused, because the server has no record of the
  client. The refusal needs an accept set: a server may answer
  `NFS4ERR_RECLAIM_BAD`, or `NFS4ERR_NO_GRACE` if it treats every reclaim
  after a restart as unsafe (RFC 7530 §9.6.3.4.3).
- After RECLAIM_COMPLETE, a reclaim answers `NO_GRACE`.

It adds the reclaim request kinds, three unused error codes and their
harness encoding, without a restart. It finds no data-loss bugs, but it
lays the wire-level groundwork.

**It is not replayable today**, because the harness is set up to avoid
grace:

- `harness/nfs/run_nfs_mbt.sh` starts ganesha with `Graceless = true`;
- the knfsd guest sets grace and lease together to `SPECS_KVM_GRACE`
  (10 seconds by default);
- `nfs4_replay.py` retries any `GRACE` the model did not predict
  (`RETRY_GRACE_MAX`).

So Route A needs the launchers to start a server with a grace period long
enough to hold a trace, per cell, before any of its traces can be replayed.

### Route B: a restart event (large)

1. **A restart event.** It moves the current opens, locks and delegations
   into a `previous` record (what each client may reclaim), empties the live
   tables, drops sessions and client records, and turns a server-wide `grace`
   flag on.
2. **Reclaim operations.** `OCPrevious` in `OpenClaim`, and `reclaim: bool`
   on `RLock`. They succeed only for state in the `previous` record.
3. **Outcomes.**

   | Request | Condition | Answer |
   |---------|-----------|--------|
   | non-reclaim OPEN or LOCK | grace on | `GRACE` |
   | READ, WRITE, SETATTR(size) | grace on, could conflict with reclaimable state | `GRACE` |
   | reclaim | grace on, state is in `previous` | `OK` |
   | reclaim | grace on, state not in `previous` | `RECLAIM_BAD`, or `NO_GRACE` (accept set, as in Route A) |
   | reclaim | grace on, another client already holds a conflict | `RECLAIM_CONFLICT` |
   | reclaim | grace off, or after this client's RECLAIM_COMPLETE | `NO_GRACE` |

4. **End of grace.** When every client in `previous` has sent
   RECLAIM_COMPLETE, or on an abstract timeout event. Time is abstract in
   this model, like the lease.
5. **Invariant.** No state granted during grace conflicts with any state
   still in `previous`. This is the safety property that catches real bugs.
6. **Harness.** The hard part. The replayer has to restart the server under
   test in the middle of a trace. `harness/nfs/run_nfs_mbt.sh` starts the
   servers today; each one (knfsd in a KVM guest, ganesha) restarts
   differently. It needs a hook that a harness without restart support
   answers with SKIP.

Route A can land first and Route B can build on its request kinds.

## Open questions

- Do the maintainers want this at all? "Anything that needs a crash" is
  listed as left out of the posix model, which suggests a general stance.
- Is restart a feature constant (`F_RESTART`), since not every harness can
  restart its server?
- 4.0 and 4.1 reclaim differ: 4.0 has no RECLAIM_COMPLETE, and grace ends on
  time alone. Do both, or 4.1 first?
- How does the existing per-client gate combine with a server-wide flag?
  One reading: the per-client gate is the server-wide rule seen by a client
  that arrived after grace ended.
- The duplicate request cache does not come into it:
  `quint/nfsdrc/README.md` ("What is deliberately not here") rules out
  persistence of the cache across a server restart.
- DELEGPURGE does not belong here. It is part of delegation recovery after
  a client restart; see its row in [gap 9](09-nfs4-missing-ops.md).

## Done when

- A design note agreed with the maintainers, naming Route A, Route B or
  both.
- Then the chosen route modelled and tested. For Route B that includes the
  restart event, the outcome table and the invariant. Harness support may
  follow in a separate PR.

## References

- [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881) §8.4.2, §8.4.2.1,
  §18.51 (RECLAIM_COMPLETE), §18.16 (OPEN claim types), §18.10 (LOCK).
- [RFC 7530](https://www.rfc-editor.org/rfc/rfc7530) §9.6.2, §9.6.3.4.3
  (which error a server may give a reclaim it cannot honour).
