// SPDX-FileCopyrightText: 2026 The Quint Specs Authors
//
// SPDX-License-Identifier: MIT

/**
 * nfssession.qnt -- the lifetime of one NFSv4.1 session and the requests that
 * use it: who holds it, when it stops admitting work, and when it may be freed.
 *
 * RFC 8881 Section 2.10 gives a session a beginning (CREATE_SESSION) and
 * several ends: DESTROY_SESSION (Section 18.37), the expiry of the client's
 * lease, and the client record being replaced by a new EXCHANGE_ID from the
 * same owner.  RFC 8881 leaves it to the server whether these ends wait for
 * the compounds already using the session.  A server may make DESTROY_SESSION
 * wait, or answer NFS4ERR_DELAY while another compound holds the session, as
 * Linux knfsd does.  This model takes the answer that they do not wait: a
 * compound may be in the middle of an operation that takes a long time, and
 * DESTROY_SESSION may be sent on a connection other than the one the compound
 * arrived on.  That choice leaves the server two questions.
 *
 *   ADMISSION.  Which compounds does the session still serve?  A SEQUENCE
 *   that reaches a session after it was destroyed must be answered
 *   NFS4ERR_BADSESSION (Section 18.46.3).  One that arrived before must run to
 *   completion.  The decision has to be atomic with retirement: a compound is
 *   either admitted before the session starts retiring, or refused.
 *
 *   RETIREMENT.  When is the session's memory no longer reachable?  Not when
 *   it leaves the session table -- a request that already found it still
 *   holds it, and so does every connection that cached it.
 *
 * This model is the smallest one in which both questions have a wrong answer.
 * It does not model a server's replies; it models the session's bookkeeping
 * and requires that no step can use freed memory, that every reference is
 * accounted for, that the per-session cleanup runs exactly once, and that
 * nothing is admitted after retirement starts.
 *
 * THE SESSION
 *
 * `session_state` is one of
 *
 *   HYDRATING    being restored from stable storage after a server restart
 *                (a state of a server with persistent sessions, not one RFC
 *                8881 names).  It is in the table, but refuses work; a server
 *                answers NFS4ERR_DELAY so the client retries rather than
 *                recreating the session.
 *   ACTIVE       serving compounds.
 *   RETIRING     out of the table with a nonzero admitted count: compounds
 *                still running, or requests mid-admission that will back out.
 *                It admits nothing more.
 *   RECLAIMABLE  out of the table with no admitted work.  Its per-session
 *                state may be torn down; its memory may still be referenced.
 *   FREED        the last reference has gone.  Nothing may touch it.
 *
 * Three kinds of holder keep it alive, and `refs` counts them:
 *
 *   the session table, while `table_ref`.  The table's reference outlives the
 *   session's place in the table (`in_table`): it is dropped by the cleanup,
 *   which runs once the session is RECLAIMABLE;
 *   one connection's cached pointer, while `conn_bound` (the connection the
 *   session was created on, which keeps using it until the connection closes
 *   or binds another session);
 *   each request, while `holds_ref` says so.
 *
 * `admitted` counts the compounds admitted and not yet ended, plus any request
 * that has incremented the count and not yet read the state (see below).
 *
 * A REQUEST
 *
 * `phase` moves each request through
 *
 *   idle -> referenced -> counted -> admitted -> ended -> released
 *                                 -> refused ----------> released
 *           referenced ------------------------------> released
 *
 * referenced: it found the session (in the table, or through its
 * connection's cached pointer) and took its own reference.  counted: it
 * incremented `admitted`.  Then it reads the state: ACTIVE admits it, anything
 * else makes it back the increment out and refuse.  An admitted compound ends
 * once, which unadmits it.  A request releases its reference when it is freed,
 * whatever happened to it.
 *
 * Admission is two steps on purpose.  A server cannot read the state and
 * increment the count in one indivisible step, so it increments first and
 * reads second; retirement reads the count after it has switched the state.
 * One of the two always sees the other, which is what makes a retire landing
 * between the two halves safe, and the model lets it land there.  A request
 * that backs out of a RETIRING session may be the one that brings the count
 * to zero, and it then completes the retirement exactly as the last compound
 * to end would.
 *
 * RETIREMENT never waits, and is two steps as well.  `retire`, under the
 * table's lock, unhashes the session and switches it to RETIRING.
 * `retire_check`, still under that lock, reads the admitted count: with none
 * it moves the session to RECLAIMABLE, and otherwise leaves that move to the
 * last compound to end or the last request to back out.  Between the two
 * steps that last unadmit can already have happened, so the move to
 * RECLAIMABLE is a compare-and-swap from RETIRING, and exactly one of the
 * racing steps wins it.
 *
 * The winner owns the CLEANUP (`reclaim_cleanup`): tearing down the
 * per-session state and dropping the table's reference, once.  A request
 * that wins runs it at once, unless the retirer still holds the table's lock,
 * in which case it runs once the lock is free.  A retirer that wins leaves it
 * to whoever next drains the server's list of sessions to reclaim.  The
 * memory goes when the last reference does, whichever holder that is.
 *
 * WHAT A TRACE IS
 *
 * The state variables are the trace.  There is no `lastOp`: the step taken is
 * always recoverable from the difference between two consecutive states --
 * one request's phase changes, or the table, the connection, the retirer,
 * the cleanup or the restore does -- and a replay harness maps each
 * difference onto the operation it stands for and compares the counts
 * afterwards.  `cleanups` and `admitted_from` are ghosts for the invariant:
 * each changes only together with a variable a harness already reads.
 */
module nfssession {

    // ==================================================================
    // Configuration
    // ==================================================================

    /// The requests in play, numbered.  Two are enough for every
    /// interleaving that matters: one request admitted while another is
    /// mid-admission when the session retires.
    const REQS: Set[int]

    // ==================================================================
    // State
    // ==================================================================

    var session_state: str
    var refs: int
    var in_table: bool
    var conn_bound: bool
    var admitted: int
    var phase: int -> str
    var holds_ref: int -> bool

    /// The table's reference.  Held from creation until the cleanup.
    var table_ref: bool
    /// The retirer has unhashed the session and not yet read the admitted
    /// count.  It holds the table's lock throughout.
    var retire_pending: bool
    /// Cleanups owed: steps that won the move to RECLAIMABLE and have not
    /// run the cleanup yet.  An int, not a flag, so that two winners show.
    var cleanups_owed: int
    /// The restore from stable storage has completed.  True from the start
    /// for a session that was created rather than restored.
    var restore_done: bool
    /// Ghost: how many times the cleanup has run.
    var cleanups: int
    /// Ghost: the state each request read in `admit_check` ("none" before).
    var admitted_from: int -> str

    /// The phases in which a request may touch the session's memory.
    pure val USING: Set[str] = Set("referenced", "counted", "admitted", "ended", "refused")

    // ==================================================================
    // Init
    // ==================================================================

    /// The session either is being restored (HYDRATING) or was just created
    /// (ACTIVE).  Either way it is in the table and cached by one connection,
    /// so it holds two references, and no request has touched it.
    action initAs(s: str): bool = all {
        session_state' = s,
        refs' = 2,
        in_table' = true,
        conn_bound' = true,
        admitted' = 0,
        phase' = REQS.mapBy(_ => "idle"),
        holds_ref' = REQS.mapBy(_ => false),
        table_ref' = true,
        retire_pending' = false,
        cleanups_owed' = 0,
        restore_done' = (s != "HYDRATING"),
        cleanups' = 0,
        admitted_from' = REQS.mapBy(_ => "none"),
    }

    action init = {
        nondet s = Set("HYDRATING", "ACTIVE").oneOf()
        initAs(s)
    }

    // ==================================================================
    // Frame helpers
    // ==================================================================

    /// The retirement and cleanup bookkeeping does not change.
    action keepRetirement = all {
        table_ref' = table_ref, retire_pending' = retire_pending,
        cleanups_owed' = cleanups_owed, cleanups' = cleanups,
    }

    /// The admitted count has just become `n`.  If that is zero and the
    /// session is RETIRING, this step wins the move to RECLAIMABLE and owns
    /// the cleanup: it runs it now, or, while the retirer still holds the
    /// table's lock, leaves it pending until the lock is free.  Otherwise
    /// nothing changes.  The request taking this step still holds its own
    /// reference, so the cleanup's drop never frees the session here.
    action settle(n: int): bool =
        if (session_state == "RETIRING" and n == 0)
            if (retire_pending) all {
                session_state' = "RECLAIMABLE",
                cleanups_owed' = cleanups_owed + 1,
                table_ref' = table_ref, refs' = refs, cleanups' = cleanups,
            } else all {
                session_state' = if (refs - 1 == 0) "FREED" else "RECLAIMABLE",
                cleanups_owed' = cleanups_owed,
                table_ref' = false, refs' = refs - 1, cleanups' = cleanups + 1,
            }
        else all {
            session_state' = session_state, cleanups_owed' = cleanups_owed,
            table_ref' = table_ref, refs' = refs, cleanups' = cleanups,
        }

    // ==================================================================
    // Actions
    // ==================================================================

    /// Restoration completes.  A HYDRATING session starts admitting.  A
    /// restore can also complete after the session was retired; that is an
    /// event too, and it leaves the session's state alone.
    action finish_hydration = all {
        not(restore_done),
        session_state != "FREED",
        restore_done' = true,
        session_state' = if (session_state == "HYDRATING") "ACTIVE" else session_state,
        refs' = refs, in_table' = in_table, conn_bound' = conn_bound,
        admitted' = admitted, phase' = phase, holds_ref' = holds_ref,
        admitted_from' = admitted_from,
        keepRetirement,
    }

    /// A request finds the session -- by session id in the table, under the
    /// table's lock, or through its connection's cached pointer -- and takes
    /// its own reference.  A session that is in neither place cannot be found.
    action take_ref(r: int): bool = all {
        phase.get(r) == "idle",
        in_table or conn_bound,
        phase' = phase.set(r, "referenced"),
        holds_ref' = holds_ref.set(r, true),
        refs' = refs + 1,
        session_state' = session_state, in_table' = in_table,
        conn_bound' = conn_bound, admitted' = admitted,
        restore_done' = restore_done, admitted_from' = admitted_from,
        keepRetirement,
    }

    /// Admission, first half: increment the admitted count, before reading
    /// the state.
    action admit_count(r: int): bool = all {
        phase.get(r) == "referenced",
        phase' = phase.set(r, "counted"),
        admitted' = admitted + 1,
        session_state' = session_state, refs' = refs, in_table' = in_table,
        conn_bound' = conn_bound, holds_ref' = holds_ref,
        restore_done' = restore_done, admitted_from' = admitted_from,
        keepRetirement,
    }

    /// Admission, second half: read the state.  ACTIVE admits.  Anything else
    /// backs the increment out and refuses -- NFS4ERR_DELAY while HYDRATING,
    /// NFS4ERR_BADSESSION once retirement has started.  Backing out to zero
    /// while RETIRING completes the retirement.
    action admit_check(r: int): bool = all {
        phase.get(r) == "counted",
        admitted_from' = admitted_from.set(r, session_state),
        if (session_state == "ACTIVE") all {
            phase' = phase.set(r, "admitted"),
            admitted' = admitted,
            session_state' = session_state, refs' = refs,
            keepRetirement,
        } else all {
            phase' = phase.set(r, "refused"),
            admitted' = admitted - 1,
            settle(admitted - 1),
            retire_pending' = retire_pending,
        },
        in_table' = in_table, conn_bound' = conn_bound,
        holds_ref' = holds_ref, restore_done' = restore_done,
    }

    /// The compound ends.  An admitted compound unadmits exactly once, and
    /// the last one out of a RETIRING session completes the retirement.
    action end_compound(r: int): bool = all {
        phase.get(r) == "admitted",
        phase' = phase.set(r, "ended"),
        admitted' = admitted - 1,
        settle(admitted - 1),
        retire_pending' = retire_pending,
        in_table' = in_table, conn_bound' = conn_bound,
        holds_ref' = holds_ref, restore_done' = restore_done,
        admitted_from' = admitted_from,
    }

    /// The request is freed and drops its reference.  The last reference
    /// frees the session.
    action release(r: int): bool = all {
        Set("referenced", "ended", "refused").contains(phase.get(r)),
        holds_ref.get(r),
        phase' = phase.set(r, "released"),
        holds_ref' = holds_ref.set(r, false),
        refs' = refs - 1,
        session_state' = if (refs - 1 == 0) "FREED" else session_state,
        in_table' = in_table, conn_bound' = conn_bound, admitted' = admitted,
        restore_done' = restore_done, admitted_from' = admitted_from,
        keepRetirement,
    }

    /// Retirement, first half: DESTROY_SESSION, lease expiry, or the client
    /// record being replaced.  Under the table's lock, unhash the session and
    /// switch it to RETIRING.  The table's reference stays.
    action retire = all {
        Set("HYDRATING", "ACTIVE").contains(session_state),
        in_table,
        in_table' = false,
        session_state' = "RETIRING",
        retire_pending' = true,
        refs' = refs, conn_bound' = conn_bound, admitted' = admitted,
        phase' = phase, holds_ref' = holds_ref, table_ref' = table_ref,
        cleanups_owed' = cleanups_owed, cleanups' = cleanups,
        restore_done' = restore_done, admitted_from' = admitted_from,
    }

    /// Retirement, second half, still under the table's lock: read the
    /// admitted count.  With none, try to move the session from RETIRING to
    /// RECLAIMABLE; on success the cleanup is owed, to whoever drains
    /// the list of sessions to reclaim.  The move fails if a request that
    /// unadmitted or backed out between the halves already made it.  With
    /// work admitted, the last unadmit makes it later.
    action retire_check = all {
        retire_pending,
        retire_pending' = false,
        if (session_state == "RETIRING" and admitted == 0) all {
            session_state' = "RECLAIMABLE",
            cleanups_owed' = cleanups_owed + 1,
        } else all {
            session_state' = session_state,
            cleanups_owed' = cleanups_owed,
        },
        refs' = refs, in_table' = in_table, conn_bound' = conn_bound,
        admitted' = admitted, phase' = phase, holds_ref' = holds_ref,
        table_ref' = table_ref, cleanups' = cleanups,
        restore_done' = restore_done, admitted_from' = admitted_from,
    }

    /// The cleanup of a RECLAIMABLE session, once the table's lock is free:
    /// tear down the per-session state and drop the table's reference.  If
    /// that was the last reference, the session is freed.
    action reclaim_cleanup = all {
        cleanups_owed > 0,
        not(retire_pending),
        cleanups_owed' = cleanups_owed - 1,
        table_ref' = false,
        refs' = refs - 1,
        cleanups' = cleanups + 1,
        session_state' = if (refs - 1 == 0) "FREED" else session_state,
        retire_pending' = retire_pending,
        in_table' = in_table, conn_bound' = conn_bound, admitted' = admitted,
        phase' = phase, holds_ref' = holds_ref,
        restore_done' = restore_done, admitted_from' = admitted_from,
    }

    /// The connection closes, or binds a different session, and drops the
    /// reference its cached pointer held.
    action unbind_conn = all {
        conn_bound,
        conn_bound' = false,
        refs' = refs - 1,
        session_state' = if (refs - 1 == 0) "FREED" else session_state,
        in_table' = in_table, admitted' = admitted, phase' = phase,
        holds_ref' = holds_ref,
        restore_done' = restore_done, admitted_from' = admitted_from,
        keepRetirement,
    }

    // ==================================================================
    // Step
    // ==================================================================

    /// The only flavour: the session events and one step of one request,
    /// drawn equally often.  It is disabled only once the session is FREED.
    /// Each session event happens at most once and each request takes at
    /// most five steps, so with two requests no walk takes more than 15
    /// steps to get there: the restore, the two halves of retirement, the
    /// cleanup, the unbind and ten request steps.
    ///
    /// Most walks retire the session before any request has been admitted.
    /// A retire with a compound admitted is uncommon, and one with a
    /// compound admitted and another mid-admission rarer still.  A narrower
    /// flavour that draws the request step more often does not help much --
    /// a referenced request is as likely to be released as to count itself --
    /// so the interleavings that matter most are pinned by named scenarios in
    /// nfssessionTest.qnt instead, which a config can export as traces.
    action step = any {
        finish_hydration,
        retire,
        retire_check,
        reclaim_cleanup,
        unbind_conn,
        nondet r = REQS.oneOf()
        any { take_ref(r), admit_count(r), admit_check(r), end_compound(r), release(r) },
    }

    // ==================================================================
    // Invariants
    // ==================================================================

    /// Nothing holds or is using a freed session: not the table, not the
    /// connection, not the retirer or a pending cleanup, and no request.
    val no_use_after_free: bool =
        session_state == "FREED" implies and {
            not(in_table),
            not(table_ref),
            not(conn_bound),
            not(retire_pending),
            cleanups_owed == 0,
            REQS.forall(r => not(holds_ref.get(r)) and not(USING.contains(phase.get(r)))),
        }

    /// Every reference belongs to exactly one holder: the table, the
    /// connection, or a request.
    val refs_exact: bool =
        session_state != "FREED" implies
            refs == (if (table_ref) 1 else 0) + (if (conn_bound) 1 else 0)
                    + REQS.filter(r => holds_ref.get(r)).size()

    /// The session is in the table exactly while it is serving or being
    /// restored.
    val hashed_iff_serving: bool =
        in_table == Set("HYDRATING", "ACTIVE").contains(session_state)

    /// A RETIRING session is waiting for something: admitted work (or a
    /// request mid-admission that will back out), or the retirer's own read
    /// of the count.  One with neither would never be cleaned up.
    val retiring_waits_for_work: bool =
        session_state == "RETIRING" implies (admitted > 0 or retire_pending)

    /// The cleanup runs once: at most one step ever owns it, it is what
    /// drops the table's reference, and it never runs before the session is
    /// RECLAIMABLE.  A RECLAIMABLE session that still holds the table's
    /// reference has its cleanup owed, and only then -- otherwise nothing
    /// would ever drop that reference.
    val cleanup_once: bool = and {
        cleanups + cleanups_owed <= 1,
        cleanups == (if (table_ref) 0 else 1),
        not(table_ref) implies Set("RECLAIMABLE", "FREED").contains(session_state),
        (cleanups_owed == 1) == (session_state == "RECLAIMABLE" and table_ref),
    }

    /// A session past retirement admits nothing.  Any count it still shows
    /// belongs only to requests mid-admission -- counted, not yet checked --
    /// which will read the state and back out.
    val reclaimable_has_no_admitted: bool =
        Set("RECLAIMABLE", "FREED").contains(session_state) implies
            (REQS.forall(r => phase.get(r) != "admitted")
             and admitted == REQS.filter(r => phase.get(r) == "counted").size())

    /// The count is exactly the requests counted or admitted, so every
    /// admitted compound unadmits once.
    val admitted_count_exact: bool =
        admitted == REQS.filter(r => Set("counted", "admitted").contains(phase.get(r))).size()

    /// Every admitted compound read ACTIVE when it was admitted, and belongs
    /// to a session that is ACTIVE or still RETIRING.
    val no_admit_after_retire: bool =
        REQS.forall(r => phase.get(r) == "admitted" implies and {
            admitted_from.get(r) == "ACTIVE",
            Set("ACTIVE", "RETIRING").contains(session_state),
        })

    /// A session is HYDRATING only until its restore completes, and ACTIVE
    /// only after.
    val hydrating_until_restored: bool = and {
        session_state == "HYDRATING" implies not(restore_done),
        session_state == "ACTIVE" implies restore_done,
    }

    val inv: bool = and {
        no_use_after_free,
        refs_exact,
        hashed_iff_serving,
        retiring_waits_for_work,
        cleanup_once,
        reclaimable_has_no_admitted,
        admitted_count_exact,
        no_admit_after_retire,
        hydrating_until_restored,
    }
}
