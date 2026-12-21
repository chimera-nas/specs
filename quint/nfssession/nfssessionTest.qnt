// SPDX-FileCopyrightText: 2026 The Quint Specs Authors
//
// SPDX-License-Identifier: MIT

// Deterministic self-checks for the nfssession model, executed with
//   quint test nfssessionTest.qnt --main=nfssessionTestRef
//   quint test nfssessionTest.qnt --main=nfssessionTestThree
//
// Each scenario pins one rule of admission or retirement, starting from a
// fixed initial state rather than the random one `init` draws.  The walks at
// the end check the invariant at every state of a random run.
//
// The two-request scenarios that run on to FREED, with every request
// released, are complete traces a replay harness can read, and a config may
// export them alongside its random walks (`scenarios` in the config):
// hydratingRefusesTest, retireWaitsForAdmittedTest, retireWaitsForBothTest,
// retireBetweenHalvesTest, backOutLeavesAdmittedTest and
// lateRequestRefusedTest.  Most random walks retire the session before any
// compound is admitted, so these are what make sure a corpus contains the
// retirement interleavings.

// =====================================================================
// The reference profile: two requests.
// =====================================================================
module nfssessionTestRef {
    import nfssessionProfiles.* from "./nfssession_run"

    import nfssession(
        REQS = TWO_REQS
    ).* from "./nfssession"

    // ---- shorthand ---------------------------------------------------

    /// A request found the session and got as far as admitted.
    action admit(r: int): bool = take_ref(r).then(admit_count(r)).then(admit_check(r))

    /// A FREED session has nothing left to do; a walk that reaches it stays.
    action freedStutter = all {
        session_state == "FREED",
        session_state' = session_state, refs' = refs, in_table' = in_table,
        conn_bound' = conn_bound, admitted' = admitted, phase' = phase,
        holds_ref' = holds_ref, table_ref' = table_ref,
        retire_pending' = retire_pending, cleanups_owed' = cleanups_owed,
        restore_done' = restore_done, cleanups' = cleanups,
        admitted_from' = admitted_from,
    }

    /// One step of a walk, with the invariant checked before it.
    action walkStep = all { inv, any { step, freedStutter } }

    // ==================================================================
    // Admission
    // ==================================================================

    /// A session being restored refuses work, and the refusal leaves the
    /// count where it was.
    run hydratingRefusesTest =
        initAs("HYDRATING")
            .then(admit(1))
            .expect(phase.get(1) == "refused" and admitted == 0)
            .expect(admitted_from.get(1) == "HYDRATING")
            .expect(session_state == "HYDRATING" and refs == 3)
            .then(finish_hydration)
            .then(release(1))
            .expect(session_state == "ACTIVE" and refs == 2 and inv)
            .then(retire)
            .then(retire_check)
            .then(reclaim_cleanup)
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0 and cleanups == 1)

    /// An active session admits, and the compound unadmits once at its end.
    run activeAdmitsTest =
        initAs("ACTIVE")
            .then(admit(1))
            .expect(phase.get(1) == "admitted" and admitted == 1)
            .expect(admitted_from.get(1) == "ACTIVE")
            .then(end_compound(1))
            .expect(phase.get(1) == "ended" and admitted == 0)
            .then(release(1))
            .expect(refs == 2 and inv)

    /// An admitted compound cannot end twice.
    run endsOnceTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(end_compound(1))
            .expect(phase.get(1) == "ended")
            .then(end_compound(1))
            .fail()

    // ==================================================================
    // Retirement
    // ==================================================================

    /// Retirement unhashes the session and keeps the table's reference.
    /// With no admitted work the retirer's read moves it to RECLAIMABLE,
    /// and the cleanup drops the table's reference.
    run retireIdleTest =
        initAs("ACTIVE")
            .then(retire)
            .expect(session_state == "RETIRING" and not(in_table) and retire_pending)
            .expect(table_ref and refs == 2)
            .then(retire_check)
            .expect(session_state == "RECLAIMABLE" and cleanups_owed == 1 and refs == 2)
            .then(reclaim_cleanup)
            .expect(not(table_ref) and refs == 1 and cleanups == 1)

    /// A session still restoring can be retired, and a restore that
    /// completes afterwards is seen but changes nothing.
    run retireHydratingTest =
        initAs("HYDRATING")
            .then(retire)
            .then(retire_check)
            .then(reclaim_cleanup)
            .expect(session_state == "RECLAIMABLE" and not(restore_done))
            .then(finish_hydration)
            .expect(restore_done and session_state == "RECLAIMABLE")
            .expect(refs == 1 and not(in_table) and inv)
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0)

    /// Retirement does not wait for an admitted compound, and does not cut
    /// it short: the session is RETIRING until that compound ends, and the
    /// end runs the cleanup.
    run retireWaitsForAdmittedTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(retire)
            .then(retire_check)
            .expect(session_state == "RETIRING" and admitted == 1 and refs == 3)
            .expect(table_ref and cleanups_owed == 0)
            .then(end_compound(1))
            .expect(session_state == "RECLAIMABLE" and admitted == 0)
            .expect(not(table_ref) and cleanups == 1 and refs == 2)
            .then(release(1))
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0)

    /// Two compounds admitted at the retire: the first to end leaves the
    /// session RETIRING, the second completes the retirement.
    run retireWaitsForBothTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(admit(2))
            .then(retire)
            .then(retire_check)
            .expect(session_state == "RETIRING" and admitted == 2 and refs == 4)
            .then(end_compound(1))
            .expect(session_state == "RETIRING" and admitted == 1 and table_ref)
            .then(end_compound(2))
            .expect(session_state == "RECLAIMABLE" and admitted == 0)
            .expect(not(table_ref) and cleanups == 1 and refs == 3)
            .then(release(1))
            .then(release(2))
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0)

    /// A retire between the two halves of admission: the request has
    /// counted itself, so the session is RETIRING, and when it reads the
    /// state it backs out, refuses, and completes the retirement.
    run retireBetweenHalvesTest =
        initAs("ACTIVE")
            .then(take_ref(1))
            .then(admit_count(1))
            .then(retire)
            .then(retire_check)
            .expect(session_state == "RETIRING" and admitted == 1)
            .then(admit_check(1))
            .expect(phase.get(1) == "refused" and admitted == 0)
            .expect(session_state == "RECLAIMABLE" and cleanups == 1)
            .then(unbind_conn)
            .then(release(1))
            .expect(session_state == "FREED" and refs == 0)

    /// The race between the retirer and the last unadmit: the compound ends
    /// after the session is RETIRING but before the retirer reads the count.
    /// The end wins the move to RECLAIMABLE; the retirer's move then fails,
    /// and the cleanup waits for the retirer to finish, and runs once.
    run lastUnadmitBeforeRetirerReadsTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(retire)
            .then(end_compound(1))
            .expect(session_state == "RECLAIMABLE" and cleanups_owed == 1)
            .expect(table_ref and cleanups == 0)
            .then(retire_check)
            .expect(not(retire_pending) and cleanups_owed == 1 and cleanups == 0)
            .then(reclaim_cleanup)
            .expect(not(table_ref) and cleanups == 1 and refs == 2)
            .then(release(1))
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0)

    /// The same race with a back-out: the request backs out to zero before
    /// the retirer reads the count.
    run backOutBeforeRetirerReadsTest =
        initAs("ACTIVE")
            .then(take_ref(1))
            .then(admit_count(1))
            .then(retire)
            .then(admit_check(1))
            .expect(session_state == "RECLAIMABLE" and cleanups_owed == 1 and retire_pending)
            .then(retire_check)
            .then(reclaim_cleanup)
            .expect(cleanups == 1 and not(table_ref))

    /// The cleanup waits for the retirer: it cannot run while the retirer
    /// still holds the table's lock.
    run cleanupWaitsForRetirerTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(retire)
            .then(end_compound(1))
            .expect(cleanups_owed == 1 and retire_pending)
            .then(reclaim_cleanup)
            .fail()

    /// A request backing out does not complete the retirement while another
    /// compound is still admitted; that compound's end does.
    run backOutLeavesAdmittedTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(take_ref(2))
            .then(admit_count(2))
            .then(retire)
            .then(retire_check)
            .expect(session_state == "RETIRING" and admitted == 2)
            .then(admit_check(2))
            .expect(phase.get(2) == "refused" and session_state == "RETIRING")
            .then(end_compound(1))
            .expect(session_state == "RECLAIMABLE" and admitted == 0)
            .then(release(2))
            .then(release(1))
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0)

    /// After retirement a request can still reach the session through its
    /// connection's cached pointer, and is refused.
    run lateRequestRefusedTest =
        initAs("ACTIVE")
            .then(retire)
            .then(retire_check)
            .then(reclaim_cleanup)
            .then(take_ref(1))
            .expect(refs == 2)
            .then(admit_count(1))
            .then(admit_check(1))
            .expect(phase.get(1) == "refused" and admitted == 0)
            .expect(session_state == "RECLAIMABLE" and cleanups == 1)
            .then(release(1))
            .then(unbind_conn)
            .expect(session_state == "FREED" and refs == 0)

    // ==================================================================
    // Freeing
    // ==================================================================

    /// The last reference frees the session, whichever holder it is: here a
    /// request that outlived the table, its cleanup and the connection.
    run requestHoldsLastRefTest =
        initAs("ACTIVE")
            .then(take_ref(1))
            .then(retire)
            .then(retire_check)
            .then(reclaim_cleanup)
            .then(unbind_conn)
            .expect(session_state == "RECLAIMABLE" and refs == 1)
            .then(release(1))
            .expect(session_state == "FREED" and refs == 0)

    /// Here the table's: the connection went first, and the table's
    /// reference outlives the retire until the cleanup drops it.
    run tableHoldsLastRefTest =
        initAs("ACTIVE")
            .then(unbind_conn)
            .expect(session_state == "ACTIVE" and refs == 1)
            .then(retire)
            .expect(session_state == "RETIRING" and refs == 1)
            .then(retire_check)
            .expect(session_state == "RECLAIMABLE" and refs == 1)
            .then(reclaim_cleanup)
            .expect(session_state == "FREED" and refs == 0)

    /// A session out of the table and off its connection cannot be found,
    /// even though a request still holds it.
    run unreachableNotFoundTest =
        initAs("ACTIVE")
            .then(take_ref(1))
            .then(retire)
            .then(retire_check)
            .then(reclaim_cleanup)
            .then(unbind_conn)
            .expect(not(in_table) and not(conn_bound) and holds_ref.get(1))
            .then(take_ref(2))
            .fail()

    // ==================================================================
    // The invariant on random walks
    // ==================================================================

    run walkTest =
        init
            .then(15.reps(_ => walkStep))
            .expect(inv)

    run longWalkTest =
        init
            .then(30.reps(_ => walkStep))
            .expect(inv)
}

// =====================================================================
// Three requests.
// =====================================================================
module nfssessionTestThree {
    import nfssessionProfiles.* from "./nfssession_run"

    import nfssession(
        REQS = THREE_REQS
    ).* from "./nfssession"

    action admit(r: int): bool = take_ref(r).then(admit_count(r)).then(admit_check(r))

    action freedStutter = all {
        session_state == "FREED",
        session_state' = session_state, refs' = refs, in_table' = in_table,
        conn_bound' = conn_bound, admitted' = admitted, phase' = phase,
        holds_ref' = holds_ref, table_ref' = table_ref,
        retire_pending' = retire_pending, cleanups_owed' = cleanups_owed,
        restore_done' = restore_done, cleanups' = cleanups,
        admitted_from' = admitted_from,
    }

    action walkStep = all { inv, any { step, freedStutter } }

    /// Two compounds admitted and one mid-admission at the retire: the
    /// back-out leaves the session RETIRING, and only the second end
    /// completes the retirement.
    run twoAdmittedOneCountedTest =
        initAs("ACTIVE")
            .then(admit(1))
            .then(admit(2))
            .then(take_ref(3))
            .then(admit_count(3))
            .then(retire)
            .then(retire_check)
            .expect(session_state == "RETIRING" and admitted == 3 and refs == 5)
            .then(admit_check(3))
            .then(end_compound(1))
            .expect(session_state == "RETIRING" and admitted == 1)
            .then(end_compound(2))
            .expect(session_state == "RECLAIMABLE" and admitted == 0)
            .expect(cleanups == 1 and not(table_ref))

    run walkTest =
        init
            .then(20.reps(_ => walkStep))
            .expect(inv)
}
