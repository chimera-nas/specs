<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors

SPDX-License-Identifier: MIT
-->

# nfssession — the lifetime of an NFSv4.1 session

RFC 8881 gives a session several ends: DESTROY_SESSION (Section 18.37), the
expiry of the client's lease, and the client record being replaced by a new
EXCHANGE_ID from the same owner. It leaves it to the server whether these ends
wait for the compounds already using the session. A server may make them wait,
or answer DESTROY_SESSION with NFS4ERR_DELAY while another compound holds the
session, as Linux knfsd does. This model takes the answer that they do not
wait. A compound that found the session a moment before it was destroyed may
then still be running when the destroy returns, and DESTROY_SESSION may arrive
on a different connection from that compound. The RFC says what the client
sees: a SEQUENCE that reaches a destroyed session gets NFS4ERR_BADSESSION
(Section 18.46.3). It does not say how a server keeps its own memory
consistent while that happens. This suite is about that part.

It is a different kind of model from the others here. They predict replies and
are replayed over the wire. This one predicts the session's bookkeeping, its
lifecycle state, its reference count and its count of admitted compounds, and
a harness replays it in-process against the server's session code, comparing
those after every step.

## What the model says a server must do

Two questions, both left to the server once it has chosen not to wait.

**Admission.** A compound is either admitted before the session starts
retiring, and then runs to completion, or it is refused. Nothing is admitted
afterwards. A session still being restored after a server restart refuses work
too, and the server answers NFS4ERR_DELAY so the client retries rather than
creating a new session. (HYDRATING, the restoring state, belongs to a server
with persistent sessions; RFC 8881 does not name it.)

**Retirement.** Leaving the session table does not end a session's life. A
request that already found the session still holds it, and so does the
connection that cached it. So every holder owns a reference: the table, one
connection, and each request. Retirement never waits. It unhashes the session
and switches it to RETIRING, then reads the admitted count. With none, it
moves the session to RECLAIMABLE itself; otherwise the last admitted compound
to end, or the last request to back out, does. Whichever step wins that move
owns the cleanup, which tears down the per-session state and drops the table's
reference, exactly once. The last reference frees the memory.

The table's reference is modelled apart from the session's place in the table:
`in_table` goes false at the retire, `table_ref` only at the cleanup. That is
what lets the invariant catch the bugs a cleanup brings with it: a cleanup that
runs twice, the table's reference dropped before RECLAIMABLE, or a session
left RETIRING that nothing ever cleans up.

The invariants, checked at every state:

| invariant | says |
|---|---|
| `no_use_after_free` | nothing holds or uses a freed session: not the table, the connection, the retirer, a pending cleanup or any request |
| `refs_exact` | the reference count is exactly the table, the connection and the requests that hold one |
| `hashed_iff_serving` | the session is in the table exactly while it is HYDRATING or ACTIVE |
| `retiring_waits_for_work` | a RETIRING session has admitted work, a request mid-admission, or the retirer's read still to come |
| `cleanup_once` | at most one step ever owns the cleanup; the cleanup is what drops the table's reference, never before RECLAIMABLE; a RECLAIMABLE session still holding that reference has its cleanup owed |
| `reclaimable_has_no_admitted` | past retirement, no compound is admitted, and the count holds only requests mid-admission |
| `admitted_count_exact` | the admitted count is exactly the requests counted or admitted, so every compound unadmits once |
| `no_admit_after_retire` | every admitted compound read ACTIVE when it was admitted, and its session is ACTIVE or RETIRING |
| `hydrating_until_restored` | a session is HYDRATING only before its restore completes, and ACTIVE only after |

`inv` is their conjunction. `cleanups` (how many times the cleanup ran) and
`admitted_from` (the state each request read when it was admitted or refused)
are ghost variables that exist for these invariants.

## Admission is two steps

A server cannot read the state and increment the admitted count in one
indivisible step. So it increments first and reads second, and retirement
switches the state before it reads the count. Whichever runs second sees the
other. The model keeps the two halves apart (`admit_count`, `admit_check`) so
that a retire can land between them. When it does, the request counted itself
into a session that is now RETIRING, reads the state, backs out and refuses.
If it brings the count to zero it completes the retirement, exactly as the
last compound to end would. `retireBetweenHalvesTest` is that case.

## Retirement is two steps, and the cleanup a third

`retire` unhashes the session and switches it to RETIRING, under the table's
lock. `retire_check`, still under that lock, reads the admitted count and, if
it is zero, moves the session from RETIRING to RECLAIMABLE. Between the two the
last compound can end, or the last request back out, and make that move
first. So the move is a compare-and-swap from RETIRING, and exactly one step
wins it: `lastUnadmitBeforeRetirerReadsTest` and
`backOutBeforeRetirerReadsTest` are the two races.

The winner owes the cleanup (`cleanups_owed`). A request that wins runs it in
the same step, unless the retirer still holds the table's lock; then
`reclaim_cleanup` runs it once the lock is free (`cleanupWaitsForRetirerTest`).
A retirer that wins leaves it to `reclaim_cleanup`, the drain of the server's
list of sessions to reclaim.

## What a trace is

The state variables are the whole trace. There is no `lastOp`, unlike every
other model here. Each step changes something a harness can see: one
request's phase, the table, the connection, the retirer, the cleanup, or the
restore. So the step taken can always be recovered from two consecutive
states. A harness maps each difference onto the operation it stands for:

| difference | action | operation |
|---|---|---|
| a request: idle to referenced | `take_ref` | look the session up by id, or take a reference through the connection's cached pointer |
| referenced to counted | `admit_count` | first half of admission |
| counted to admitted or refused | `admit_check` | second half; refused is NFS4ERR_DELAY while HYDRATING, NFS4ERR_BADSESSION after |
| admitted to ended | `end_compound` | the compound ends and unadmits |
| to released | `release` | the request is freed and drops its reference |
| `in_table` goes false | `retire` | DESTROY_SESSION, lease expiry, or the client record replaced |
| `retire_pending` goes false | `retire_check` | the retirer reads the admitted count |
| `table_ref` goes false, no request moved | `reclaim_cleanup` | the cleanup, run from the list of sessions to reclaim |
| `conn_bound` goes false | `unbind_conn` | the connection closes or binds another session |
| `restore_done` goes true | `finish_hydration` | restoration completes; HYDRATING becomes ACTIVE, a retired session is left alone |

`admit_check` and `end_compound` can also run the cleanup, in the same step,
when they win the move to RECLAIMABLE; `table_ref` then goes false alongside
the request's phase change.

A server may do in one call what the model does in two. A harness for such a
server has nothing to do for the first half and has to allow for the
difference in between:

* **Admission in one call.** The harness does nothing for `admit_count` and
  has to allow for a request the model counts but the server does not. It
  cannot put a retire between the two halves, because the server has no point
  between them. So `retireBetweenHalvesTest` replays there as a request refused
  after the retire, and the server path where a back-out completes the
  retirement is not reached by replay.
* **Retirement in one call.** The harness retires at `retire` and has nothing
  to do for `retire_check`, and has to allow for the server being a step
  ahead of the model between the two. The races between the retirer and the
  last unadmit cannot be driven through such a server.

## Files

| file | what is in it |
|---|---|
| `nfssession.qnt` | state, actions, the step, the invariants |
| `nfssession_run.qnt` | the two profiles |
| `nfssessionTest.qnt` | scenarios, one per rule, and random walks checking `inv` |
| `nfssession_all.qnt` | the umbrella that loads the run and test files together |
| `configs/example.json` | an example config, the one this repository's build generates on every change |

## Profiles

* **`nfssessionRef`**: two requests, the fewest for one compound to be
  admitted while another is mid-admission when the session retires. The
  corpus.
* **`nfssessionThree`**: three requests. `quint test` only. A replay harness
  written for two requests cannot read its traces.

## Checking and generating

```sh
quint test   nfssessionTest.qnt --main=nfssessionTestRef
quint run    nfssession_run.qnt --main=nfssessionRef --invariant=inv
quint verify nfssession_run.qnt --main=nfssessionRef --invariant=inv --max-steps=15
```

With two requests every walk reaches FREED within 15 steps: the restore, the
two halves of retirement, the cleanup, the unbind and five steps for each
request. So `--max-steps=15` covers every reachable state, and a batch of at
least 15 steps runs each walk to the end. A shorter batch can stop with a
request still holding its reference.

Most walks retire the session before any compound is admitted. A retire with
a compound admitted is uncommon, and one with a compound admitted and another
mid-admission rarer still. A config should therefore export the scenarios that
pin the retirement interleavings alongside its random walks. These six run on
to FREED with every request released, so each is a complete trace:

```json
"scenarios": [
  { "module": "nfssessionTestRef", "run": "hydratingRefusesTest",       "flavor": "step" },
  { "module": "nfssessionTestRef", "run": "retireWaitsForAdmittedTest", "flavor": "step" },
  { "module": "nfssessionTestRef", "run": "retireWaitsForBothTest",     "flavor": "step" },
  { "module": "nfssessionTestRef", "run": "retireBetweenHalvesTest",    "flavor": "step" },
  { "module": "nfssessionTestRef", "run": "backOutLeavesAdmittedTest",  "flavor": "step" },
  { "module": "nfssessionTestRef", "run": "lateRequestRefusedTest",     "flavor": "step" }
]
```

`configs/example.json` is a complete config: eight seeded walks of 16 steps,
one per seed, plus these six, fourteen traces in all. The repository's own
build registers it as a cell, so the self-tests and the generation run on
every change.

## What is deliberately not here

* **More than one session or connection.** One session and the connection it
  was created on. Several sessions sharing a connection reduce to
  `unbind_conn`: binding another session drops this one's reference.
* **The slot table and the reply cache.** Retirement discards the reply cache
  (RFC 8881 Section 18.37.3). Which replies are cached before then belongs
  with SEQUENCE, in the nfs4 model.
* **Replies.** The model does not say what an admitted compound answers, only
  that it runs to completion.
* **Finer atomicity in the retire/unadmit race.** Each side's read of the
  count and its compare-and-swap are one step. A server where the retirer
  reads zero, a request then counts itself, and the retirer's move still wins
  reaches RECLAIMABLE with a request mid-admission. The model reaches that
  state only through a request that counts itself after the move.
