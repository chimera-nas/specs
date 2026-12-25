// SPDX-FileCopyrightText: 2026 The Quint Specs Authors
//
// SPDX-License-Identifier: MIT

// Deterministic self-checks for the NFS4 model, executed with
//   quint test nfs4Test.qnt --main=nfs4Test42
//   quint test nfs4Test.qnt --main=nfs4Test40
// They validate the model's own transition logic without a server, so a
// model regression is caught before it can invalidate generated traces.

// ---------------------------------------------------------------------
// NFSv4.2 instance, every feature on (all-mandatory = deterministic caps)
// ---------------------------------------------------------------------
module nfs4Test42 {
    import nfs4fs.* from "./nfs4_fs"
    import nfs4state.* from "./nfs4_state"
    import nfs4ops.* from "./nfs4_ops"
    import nfs4(
        MINOR = 2,
        F_PNFS = FeatMandatory,
        F_READ_DELEG = FeatMandatory,
        F_WRITE_DELEG = FeatMandatory,
        F_XATTR = FeatMandatory,
        F_SPARSE = FeatMandatory,
        F_COPY = FeatMandatory,
        F_READ_PLUS = FeatMandatory,
        F_IO_ADVISE = FeatMandatory,
        F_WRITE_SAME = FeatMandatory,
        F_CLONE = FeatMandatory,
        P_CONFLICT_DELAYS = true,
        P_CLOSE_FREES_LOCKS = true,
        P_LAYOUT_WHOLE_FILE = true,
        // The self-tests exercise the exported tree, never the server
        // namespace above it, so they take the root-export shape: ROOT is
        // the root of the namespace served and there is no pseudo-root to
        // walk onto.  The named-export shape is covered by a cell
        // (configs/nfs4_memfs41.json), which is where it can be replayed
        // against a server that really is deployed that way.
        P_ROOT_EXPORT = true,
        // The self-tests assert the STANDARD, always: no deviation is
        // enabled and no tolerance relaxed, so a model branch that only a
        // deviating implementation takes can never shape what they check.
        DEVS = Set(),
        HAZARDS = Set(),
        T_HOLE_TRACKING = false,
        T_XATTR_CHANGE = false,
        T_RENEW_LAPSED = false,
        T_RFLAGS_CONFIRM = false,
        T_WIDE_ATTR_REFUSAL = false
    ).* from "./nfs4"

    def lastStatus: int =
        match lastOp {
            | LCompound(l) => l.status
            | LInit(x) => -1
            | LLeaseLost(x) => -1
        }

    def lastResults: List[OpRes] =
        match lastOp {
            | LCompound(l) => l.results
            | LInit(x) => []
            | LLeaseLost(x) => []
        }

    def resAt(i: int): OpRes = lastResults[i]

    // The statuses the model accepts from a PUTFH or a RESTOREFH.
    pure def fhAccept(r: OpRes): Set[int] =
        match r {
            | SPutfh(x) => x.stAccept
            | SRestorefh(x) => x.stAccept
            | _ => Set()
        }

    val noOpen = { st: -999, sid: -1, seq: 0, needConfirm: false,
                   needConfirmAccept: Set(false), stAccept: Set(),
                   cinfo: { before: 0, after: 0, opaque: false }, deleg: DNone,
                   recalls: Set(), attrsetTimes: false }
    def asOpen(r) =
        match r {
            | SOpen(x) => x
            | _ => noOpen
        }

    def asLock(r) =
        match r {
            | SLock(x) => x
            | _ => { st: -999, sid: -1, seq: 0, deniedOwner: -1,
                     stAccept: Set() }
        }

    def asRead(r) =
        match r {
            | SRead(x) => x
            | _ => { st: -999, count: -1, eof: false, blocks: [],
                     stAccept: Set() }
        }

    def asSeek(r) =
        match r {
            | SSeek(x) => x
            | _ => { st: -999, eof: false, offset: -1,
                     stAccept: Set(), offsetAccept: Set(), eofAccept: Set() }
        }

    def asLayoutget(r) =
        match r {
            | SLayoutget(x) => x
            | _ => { st: -999, sid: -1, seq: 0, lo: -1, hi: -1,
                     stAccept: Set() }
        }

    def asDestroyClientid(r) =
        match r {
            | SDestroyClientid(x) => x
            | _ => { st: -999, stAccept: Set() }
        }

    def asLayoutreturn(r) =
        match r {
            | SLayoutreturn(x) => x
            | _ => { st: -999, present: false, seq: 0 }
        }

    def asLayoutcommit(r) =
        match r {
            | SLayoutcommit(x) => x
            | _ => { st: -999, newSizeBlocks: -1 }
        }

    def asTestStateid(r) =
        match r {
            | STestStateid(x) => x
            | _ => { st: -999, codes: [-999] }
        }

    // The session bootstrap used by every 4.1/4.2 test: EXCHANGE_ID
    // (client 0) + CREATE_SESSION (session 0).
    run bootRun =
        init
            .then(runC([ RExchangeId({ ownerSym: 1, verfSym: 1 }) ]))
            .expect(lastStatus == OK and sdb.clients.keys().contains(0))
            .then(runC([ RCreateSession({ client: 0, csaSeq: 1,
                                          backChan: true }) ]))
            .expect(lastStatus == OK and sdb.sessions.keys().contains(0))
            .expect(sdb.clients.get(0).confirmed)

    def seq0(n: int): OpReq =
        RSequence({ sess: 0, slot: 0, seq: n, cacheThis: true })

    // Bootstrap plus the client's global RECLAIM_COMPLETE (RFC 8881
    // 18.51.3 gates all lock-obtaining ops behind it).  Slot 1 keeps the
    // tests' slot-0 sequence numbering untouched.
    run bootRcRun =
        bootRun
            .then(runC([ RSequence({ sess: 0, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)

    // --- sessions -----------------------------------------------------

    run sequenceDisciplineTest =
        init
            .then(runC([ RExchangeId({ ownerSym: 1, verfSym: 1 }) ]))
            // CREATE_SESSION with the wrong csa_sequence: misordered, and
            // the seeded cache means seq-1 (=0) is also misordered.
            .then(runC([ RCreateSession({ client: 0, csaSeq: 0,
                                          backChan: true }) ]))
            .expect(lastStatus == E_SEQ_MISORDERED)
            .then(runC([ RCreateSession({ client: 0, csaSeq: 1,
                                          backChan: true }) ]))
            .expect(lastStatus == OK)
            // First SEQUENCE must carry slot seqid 1; 2 is misordered and
            // MUST NOT touch the slot.
            .then(runC([ seq0(2), RPutrootfh ]))
            .expect(lastStatus == E_SEQ_MISORDERED and lastResults.length() == 1)
            .then(runC([ seq0(1), RPutrootfh, RGetfh ]))
            .expect(lastStatus == OK and lastResults.length() == 3)
            // Non-exempt op without SEQUENCE -> OP_NOT_IN_SESSION.
            .then(runC([ RPutrootfh, RGetfh ]))
            .expect(lastStatus == E_OP_NOT_IN_SESSION)
            // SEQUENCE not first -> SEQUENCE_POS.
            .then(runC([ seq0(2), seq0(3) ]))
            .expect(lastStatus == E_SEQUENCE_POS)
            // (the failed second SEQUENCE consumed slot seq 2)
            .then(runC([ seq0(3), RPutrootfh ]))
            .expect(lastStatus == OK)
            // Unknown session / slot.
            .then(runC([ RSequence({ sess: 9, slot: 0, seq: 1,
                                     cacheThis: true }) ]))
            .expect(lastStatus == E_BADSESSION)
            .then(runC([ RSequence({ sess: 0, slot: 99, seq: 1,
                                     cacheThis: true }) ]))
            .expect(lastStatus == E_BADSLOT)

    run destroyClientidBusyTest =
        bootRun
            .then(runC([ RDestroyClientid(0) ]))
            .expect(lastStatus == E_CLIENTID_BUSY)
            .then(runC([ RDestroySession(0) ]))
            .expect(lastStatus == OK)
            .then(runC([ RDestroyClientid(0) ]))
            .expect(lastStatus == OK and sdb.clients.keys().size() == 0)

    run exchangeIdRebootTest =
        bootRun
            // Same owner, new verifier: client rebooted.  Fresh unconfirmed
            // clientid; the old confirmed record survives until the new one
            // is confirmed by CREATE_SESSION, which purges the old record.
            .then(runC([ RExchangeId({ ownerSym: 1, verfSym: 2 }) ]))
            .expect(lastStatus == OK and sdb.clients.keys() == Set(0, 1))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)
            .expect(lastStatus == OK)
            .expect(not(sdb.clients.keys().contains(0)) and
                    sdb.clients.get(1).confirmed)

    // BIND_CONN_TO_SESSION on the session's own connection, which
    // CREATE_SESSION associated already (RFC 8881 18.34.3): a request that
    // asks for no change to the connection's channels is NFS4_OK, one that
    // demands a change is NFS4ERR_INVAL and changes nothing.  Session 0 was
    // created with the back channel, so its connection carries both.
    def bind(s: SessId, d: int): OpReq = RBindConnToSession({ sess: s, dir: d })

    run bindConnBothTest =
        bootRun
            // Plain FORE and plain BACK demand one channel only: refused.
            .expect(evalCompound(fs, sdb, MINOR, caps, tag,
                                 [ bind(0, 1) ]).sdb2 == sdb)
            .then(runC([ bind(0, 1) ]))
            .expect(lastStatus == E_INVAL)
            .then(runC([ bind(0, 2) ]))
            .expect(lastStatus == E_INVAL)
            .expect(sdb.sessions.get(0).backChan)
            // Either _OR_BOTH accepts both: no change, NFS4_OK.
            .then(runC([ bind(0, 3) ]))
            .expect(lastStatus == OK and sdb.sessions.get(0).backChan)
            .then(runC([ bind(0, 7) ]))
            .expect(lastStatus == OK and sdb.sessions.get(0).backChan)
            // Not a channel_dir_from_client4 value: INVAL as before.
            .then(runC([ bind(0, 5) ]))
            .expect(lastStatus == E_INVAL)
            // An unknown session is still BADSESSION, whatever the direction.
            .then(runC([ bind(9, 1) ]))
            .expect(lastStatus == E_BADSESSION)

    // A session created without the back channel: its connection is fore
    // only.  FORE is the association as it is; BACK and BACK_OR_BOTH demand
    // the back channel and are refused; FORE_OR_BOTH is accepted and adds the
    // back channel (as Linux nfsd does), after which the connection carries
    // both and plain FORE is refused.
    run bindConnForeOnlyTest =
        bootRun
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: false }) ]))
            .expect(lastStatus == OK and not(sdb.sessions.get(1).backChan))
            .expect(not(sdb.clients.get(1).cbUp))
            .then(runC([ bind(1, 2) ]))
            .expect(lastStatus == E_INVAL and not(sdb.sessions.get(1).backChan))
            .then(runC([ bind(1, 7) ]))
            .expect(lastStatus == E_INVAL and not(sdb.sessions.get(1).backChan))
            .expect(not(sdb.clients.get(1).cbUp))
            .then(runC([ bind(1, 1) ]))
            .expect(lastStatus == OK and not(sdb.sessions.get(1).backChan))
            .then(runC([ bind(1, 3) ]))
            .expect(lastStatus == OK and sdb.sessions.get(1).backChan)
            .expect(sdb.clients.get(1).cbUp)
            .then(runC([ bind(1, 1) ]))
            .expect(lastStatus == E_INVAL)
            .then(runC([ bind(1, 7) ]))
            .expect(lastStatus == OK and sdb.sessions.get(1).backChan)
            // Session 0's connection is untouched by any of it.
            .expect(sdb.sessions.get(0).backChan)

    // G4-bindconn-channel-change-accepted: a server that never refuses a
    // channel change answers NFS4_OK and records the deviation; FORE on a
    // connection carrying both changes nothing.
    run bindConnChannelChangeDevTest =
        bootRun
            .expect(evalCompound(fs, sdb, MINOR,
                        caps.with("devs",
                                  Set("G4-bindconn-channel-change-accepted")),
                        tag, [ bind(0, 1) ]).status == OK)
            .expect(evalCompound(fs, sdb, MINOR,
                        caps.with("devs",
                                  Set("G4-bindconn-channel-change-accepted")),
                        tag, [ bind(0, 1) ]).sdb2 == sdb)
            .expect(evalCompound(fs, sdb, MINOR,
                        caps.with("devs",
                                  Set("G4-bindconn-channel-change-accepted")),
                        tag, [ bind(0, 2) ]).devHits ==
                    Set("G4-bindconn-channel-change-accepted"))
            .expect(evalCompound(fs, sdb, MINOR,
                        caps.with("devs",
                                  Set("G4-bindconn-channel-change-accepted")),
                        tag, [ bind(0, 3) ]).devHits == Set())

    run reclaimCompleteTest =
        bootRun
            .then(runC([ seq0(1), RReclaimComplete ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(2), RReclaimComplete ]))
            .expect(lastStatus == E_COMPLETE_ALREADY)

    // --- compound machinery -------------------------------------------

    run compoundThreadingTest =
        bootRun
            // GETFH without a current filehandle; RESTOREFH without saved.
            .then(runC([ seq0(1), RGetfh ]))
            .expect(lastStatus == E_NOFILEHANDLE and lastResults.length() == 2)
            .then(runC([ seq0(2), RRestorefh ]))
            .expect(lastStatus == E_RESTOREFH)
            // From 4.1 NFS4ERR_NOFILEHANDLE supersedes NFS4ERR_RESTOREFH
            // (RFC 8881 15.1.16.4); both are accepted.
            .expect(fhAccept(resAt(1)) == Set(E_RESTOREFH, E_NOFILEHANDLE))
            // SAVEFH/RESTOREFH round trip; sfh survives RESTOREFH.
            .then(runC([ seq0(3), RPutrootfh,
                         RCreate({ ctype: FDir, name: "d", mode: 493,
                                   target: "" }),
                         RGetfh ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(4), RPutfh(1), RSavefh, RPutrootfh,
                         RRestorefh, RGetfh, RRestorefh, RGetfh ]))
            .expect(lastStatus == OK)
            // A live saved handle comes back with OK alone accepted.
            .expect(fhAccept(resAt(4)) == Set(OK))
            .expect(match resAt(5) { | SGetfh(x) => x.ino == 1 | _ => false })
            .expect(match resAt(7) { | SGetfh(x) => x.ino == 1 | _ => false })
            // First-error-stops: LOOKUP of a missing name halts before
            // the GETFH; compound status = the failing op's status.
            .then(runC([ seq0(5), RPutrootfh, RLookup("zz"), RGetfh ]))
            .expect(lastStatus == E_NOENT and lastResults.length() == 3)

    // --- OPEN family --------------------------------------------------

    // Create a file "f" under the root via OPEN (GUARDED), yielding open
    // stateid for (client 0, owner 1).
    run openCreateRun =
        bootRcRun
            .then(runC(([ seq0(1), RPutrootfh,
                          ROpen({ client: 0, owner: 1, oseq: 0,
                                  claim: OCNull("f"),
                                  how: HGuarded({ mode: 420 }),
                                  access: 3, deny: 0 }),
                          RGetfh ])))
            .expect(lastStatus == OK)
            // Initial open stateid seqid is exactly 1 (RFC 8881 8.2.2);
            // BOTH+deny-NONE open of a solely-opened file grants a write
            // delegation under the canonical profile.
            .expect(asOpen(resAt(2)).seq == 1 and asOpen(resAt(2)).sid == 0)
            .expect(match asOpen(resAt(2)).deleg {
                | DWrite(x) => true
                | _ => false })

    run openUpgradeDowngradeTest =
        bootRcRun
            // Two separate OPen events READ then WRITE by the same owner.
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HUnchecked({ mode: 420, truncate: false }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).seq == 1)
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HNoCreate,
                                 access: 2, deny: 0 }), RGetfh ]))
            // Upgrade: same stateid, seqid bumped, union RW.
            .expect(lastStatus == OK and asOpen(resAt(2)).sid == 0 and
                    asOpen(resAt(2)).seq == 2)
            .expect(sdb.opens.get(0).access == 3)
            // Downgrade to READ: expressible (the READ open event exists).
            .then(runC([ seq0(3), RPutfh(1),
                         ROpenDowngrade({ sid: 0, argSeq: 0, access: 1,
                                          deny: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and sdb.opens.get(0).access == 1)
            // Downgrade to WRITE now: history collapsed to READ -> INVAL.
            .then(runC([ seq0(4), RPutfh(1),
                         ROpenDowngrade({ sid: 0, argSeq: 0, access: 2,
                                          deny: 0, oseq: 0 }) ]))
            .expect(lastStatus == E_INVAL)

    // CLOSE presenting a seqid an OPEN upgrade has superseded is refused
    // with OLD_STATEID and the open survives (RFC 8881 8.2.2); the current
    // seqid closes it.  A client that pipelines CLOSE behind a re-OPEN of
    // the same file loses the open -- and its locks -- if the stale CLOSE
    // is honored instead.
    run closeStaleSeqidTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HUnchecked({ mode: 420, truncate: false }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).seq == 1)
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HNoCreate,
                                 access: 2, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).seq == 2)
            .then(runC([ seq0(3), RPutfh(1),
                         RClose({ sid: 0, argSeq: 1, oseq: 0 }) ]))
            .expect(lastStatus == E_OLD_STATEID)
            .expect(sdb.opens.keys().contains(0))
            .then(runC([ seq0(4), RPutfh(1),
                         RClose({ sid: 0, argSeq: 2, oseq: 0 }) ]))
            .expect(lastStatus == OK)
            .expect(not(sdb.opens.keys().contains(0)))

    // One OPEN(BOTH) can never be downgraded to READ (the historical-
    // events rule, RFC 7530 16.19.4 / RFC 8881 18.18.3).
    run openDowngradeHistoryTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         ROpenDowngrade({ sid: 0, argSeq: 0, access: 1,
                                          deny: 0, oseq: 0 }) ]))
            .expect(lastStatus == E_INVAL)

    run shareConflictTest =
        openCreateRun
            // Another client: EXCHANGE_ID + CREATE_SESSION (session 1).
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)
            // Client 1 opens for WRITE: conflicts with client 0's write
            // delegation first -> DELAY + recall.
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }), RPutrootfh,
                         ROpen({ client: 1, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 2, deny: 0 }) ]))
            .expect(lastStatus == E_DELAY)
            .expect(asOpen(resAt(2)).recalls == Set(1))
            .expect(sdb.delegs.get(1).recalled)
            // Client 0 returns the delegation.
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .expect(lastStatus == OK and sdb.delegs.keys().size() == 0)
            // Client 1 retries with deny=READ|WRITE -> now a share
            // conflict with client 0's open (access BOTH).
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 2,
                                     cacheThis: true }), RPutrootfh,
                         ROpen({ client: 1, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 3 }) ]))
            .expect(lastStatus == E_SHARE_DENIED)
            // The aggregate includes the requester's own opens: client 0
            // holds (BOTH, deny NONE), so its own re-open with deny=WRITE
            // self-conflicts (RFC 7530 9.9 / RFC 8881 9.7).
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 2 }) ]))
            .expect(lastStatus == E_SHARE_DENIED)
            // After closing the BOTH open, (READ, deny WRITE) is grantable;
            // the subsequent access=WRITE upgrade then self-denies.
            .then(runC([ seq0(4), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(5), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 2 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(6), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 2, deny: 0 }) ]))
            .expect(lastStatus == E_SHARE_DENIED)

    run exclusiveCreateTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 1 }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            // Same-verifier retry: idempotent success, same file.
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 1 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK)
            // Different verifier -> EXIST.
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 2 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_EXIST)
            // A WRITE clears the stored verifier (it lives in
            // time_modify): the same-verifier retry stops matching.
            .then(runC([ seq0(4), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 0, len: 1, pat: 1,
                                  stable: 2 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(5), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 1 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_EXIST)

    // An exclusive create keeps its verifier in time_access/time_modify, so
    // the reply's attrset names them -- on the create and on a same-verifier
    // retry, which must read like the reply it replaces -- and the client
    // resets them with a SETATTR (RFC 7530 16.16.5, RFC 8881 18.16.4).  No
    // other create names them.
    run exclusiveCreateAttrsetTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 1 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).attrsetTimes)
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 1 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).attrsetTimes)
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("y"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and not(asOpen(resAt(2)).attrsetTimes))
            .then(runC([ seq0(4), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("y"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and not(asOpen(resAt(2)).attrsetTimes))

    // EXCLUSIVE4_1 (RFC 8881 18.16.3): the verifier plus cva_attrs, here a
    // mode the server applies.  The verifier lives where EXCLUSIVE4 keeps it,
    // so a retry matches whichever exclusive createmode it arrives in, and a
    // different verifier is EXIST.
    run exclusive41CreateTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive41({ verf: 1, mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).attrsetTimes and
                    fsGet(fs, 1).mode == 420)
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive41({ verf: 1, mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).attrsetTimes)
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive({ verf: 1 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(4), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("x"),
                                 how: HExclusive41({ verf: 2, mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_EXIST)

    run openTypingTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         RCreate({ ctype: FDir, name: "d", mode: 493,
                                   target: "" }) ]))
            .then(runC([ seq0(2), RPutrootfh,
                         RCreate({ ctype: FLnk, name: "l", mode: 493,
                                   target: "t" }) ]))
            .then(runC([ seq0(3), RPutrootfh,
                         RCreate({ ctype: FFifo, name: "p", mode: 420,
                                   target: "" }) ]))
            // 4.1+: dir -> ISDIR, symlink -> SYMLINK, fifo -> WRONG_TYPE.
            .then(runC([ seq0(4), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("d"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_ISDIR)
            .then(runC([ seq0(5), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("l"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_SYMLINK)
            .then(runC([ seq0(6), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("p"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_WRONG_TYPE)
            // GUARDED create over an existing directory -> EXIST.
            .then(runC([ seq0(7), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("d"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_EXIST)
            // CREATE of a regular file via CREATE -> BADTYPE.
            .then(runC([ seq0(8), RPutrootfh,
                         RCreate({ ctype: FReg, name: "r", mode: 420,
                                   target: "" }) ]))
            .expect(lastStatus == E_BADTYPE)

    // --- I/O and stateids ---------------------------------------------

    run ioStateidTest =
        bootRcRun
            // READ-only open; write deleg not granted (access=1 -> read
            // deleg under the profile).
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HUnchecked({ mode: 420, truncate: false }),
                                 access: 1, deny: 2 }), RGetfh ]))
            .expect(lastStatus == OK)
            // WRITE via the read-only open stateid -> OPENMODE.
            .then(runC([ seq0(2), RPutfh(1),
                         RWrite({ sel: SelRef({ sid: 0, kind: KOpen,
                                                argSeq: 0 }),
                                  off: 0, len: 1, pat: 1, stable: 0 }) ]))
            .expect(lastStatus == E_OPENMODE)
            // Anonymous WRITE against the open's deny=WRITE -> LOCKED.
            .then(runC([ seq0(3), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 0, len: 1, pat: 1,
                                  stable: 0 }) ]))
            .expect(lastStatus == E_LOCKED)
            // READ via the open stateid with the exact seqid works; a
            // future seqid is BAD_STATEID, a stale one OLD_STATEID.
            .then(runC([ seq0(4), RPutfh(1),
                         RRead({ sel: SelRef({ sid: 0, kind: KOpen,
                                               argSeq: 1 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == OK and asRead(resAt(2)).eof)
            .then(runC([ seq0(5), RPutfh(1),
                         RRead({ sel: SelRef({ sid: 0, kind: KOpen,
                                               argSeq: 7 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            // Sparse write then read-back with hole in the middle.
            .then(runC([ seq0(6), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: -1, sel: SelAnon }) ]))
            .expect(lastStatus == OK)

    run readWriteDataTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RWrite({ sel: SelRef({ sid: 0, kind: KOpen,
                                                argSeq: 0 }),
                                  off: 2, len: 2, pat: 3, stable: 0 }) ]))
            .expect(lastStatus == OK and
                    fsGet(fs, 1).sizeBlocks == 4)
            .then(runC([ seq0(3), RPutfh(1),
                         RRead({ sel: SelRef({ sid: 0, kind: KOpen,
                                               argSeq: 0 }),
                                 off: 1, len: 3 }) ]))
            .expect(lastStatus == OK and
                    asRead(resAt(2)).blocks == [ 0, 3, 3 ] and
                    asRead(resAt(2)).eof)
            .then(runC([ seq0(4), RPutfh(1), RCommit ]))
            .expect(lastStatus == OK)

    // --- unlink-while-open --------------------------------------------

    run unlinkWhileOpenTest =
        openCreateRun
            .then(runC([ seq0(2), RPutrootfh, RRemove("f") ]))
            .expect(lastStatus == OK)
            // The inode survives as an orphan (nlink 0) while the open
            // and the delegation pin it.
            .expect(fsLive(fs, 1) and fsGet(fs, 1).nlink == 0)
            .then(runC([ seq0(3), RPutfh(1), RGetattr ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(4), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .expect(lastStatus == OK and fsLive(fs, 1))
            .then(runC([ seq0(5), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK)
            // Last pin gone: the orphan is reaped.
            .expect(not(fsLive(fs, 1)) and fs.removed.contains(1))

    // --- byte-range locks ---------------------------------------------

    run lockConflictSplitTest =
        openCreateRun
            // Deleg would conflict with the second client; return it first.
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLock({ wr: true, lo: 0, hi: 6, newOwner: true,
                                 openSid: 0, lockSid: -1, lockOwner: 6,
                                 oseq: 0, lseq: 0 }) ]))
            .expect(lastStatus == OK and asLock(resAt(2)).seq == 1)
            // Partial unlock splits the range (bytes 2-3 released).
            .then(runC([ seq0(4), RPutfh(1),
                         RLocku({ sid: 2, argSeq: 0, lseq: 0, lo: 2, hi: 4 }) ]))
            .expect(lastStatus == OK)
            .expect(sdb.locks.get(2).bytes.keys() == Set(0, 1, 4, 5))
            // Same owner re-locks 1-4 read (downgrade over the hole).
            .then(runC([ seq0(5), RPutfh(1),
                         RLock({ wr: false, lo: 1, hi: 5, newOwner: false,
                                 openSid: -1, lockSid: 2, lockOwner: 6,
                                 oseq: 0, lseq: 0 }) ]))
            .expect(lastStatus == OK)
            .expect(sdb.locks.get(2).bytes.get(1) == LRead and
                    sdb.locks.get(2).bytes.get(0) == LWrite)
            // Second client: conflicting write lock over byte 1 -> DENIED.
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }), RPutrootfh,
                         ROpen({ client: 1, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 2, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 2,
                                     cacheThis: true }), RPutfh(1),
                         RLock({ wr: true, lo: 1, hi: 2, newOwner: true,
                                 openSid: 3, lockSid: -1, lockOwner: 7,
                                 oseq: 0, lseq: 0 }) ]))
            .expect(lastStatus == E_DENIED and asLock(resAt(2)).deniedOwner == 6)
            // But a read lock on the read-locked byte 3 is compatible.
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 3,
                                     cacheThis: true }), RPutfh(1),
                         RLockt({ client: 1, lockOwner: 7, wr: false,
                                  lo: 3, hi: 4 }) ]))
            .expect(lastStatus == OK)
            // FREE_STATEID with locks held -> LOCKS_HELD; after unlocking
            // everything it succeeds.
            .then(runC([ seq0(6), RFreeStateid({ sid: 2, kind: KLock,
                                                 argSeq: 0 }) ]))
            .expect(lastStatus == E_LOCKS_HELD)
            .then(runC([ seq0(7), RPutfh(1),
                         RLocku({ sid: 2, argSeq: 0, lseq: 0, lo: 0, hi: 8 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(8), RFreeStateid({ sid: 2, kind: KLock,
                                                 argSeq: 0 }) ]))
            .expect(lastStatus == OK and sdb.locks.keys().size() == 0)

    // --- TEST_STATEID (RFC 8881 18.48) ---------------------------------

    // Open stateid 0 of client 0, presented with the given seqid.
    def tsOpen(seq: int): SidSel =
        SelRef({ sid: 0, kind: KOpen, argSeq: seq })

    // One open of "f" by client 0, upgraded once: stateid 0, seqid 2.
    run testStateidSetup =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HUnchecked({ mode: 420, truncate: false }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).sid == 0 and
                    asOpen(resAt(2)).seq == 1)
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("f"),
                                 how: HNoCreate,
                                 access: 2, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).seq == 2)

    // The seqid window.  The compound carries no filehandle at all: the op
    // needs none.  seqid 0 and the current seqid are valid, an earlier one
    // is OLD_STATEID, a later one BAD_STATEID; the codes come back in
    // request order.
    run testStateidSeqidTest =
        testStateidSetup
            .then(runC([ seq0(3), RTestStateid([ tsOpen(0) ]) ]))
            .expect(lastStatus == OK and lastResults.length() == 2)
            .expect(asTestStateid(resAt(1)).st == OK and
                    asTestStateid(resAt(1)).codes == [ OK ])
            .then(runC([ seq0(4), RTestStateid([ tsOpen(2), tsOpen(1),
                                                 tsOpen(3) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ OK, E_OLD_STATEID, E_BAD_STATEID ])

    // "There is no check for the type of stateid object" (RFC 8881 18.48.3):
    // open stateid 0 answers the same whichever kind the request labels it
    // with.
    run testStateidKindIgnoredTest =
        testStateidSetup
            .then(runC([ seq0(3),
                         RTestStateid([ SelRef({ sid: 0, kind: KLock,
                                                 argSeq: 0 }),
                                        SelRef({ sid: 0, kind: KDeleg,
                                                 argSeq: 1 }),
                                        SelRef({ sid: 0, kind: KLayout,
                                                 argSeq: 3 }) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ OK, E_OLD_STATEID, E_BAD_STATEID ])

    // The special stateids designate no locking state, so each is
    // BAD_STATEID -- and a bad stateid in the list fails neither the
    // operation nor the stateids around it.  An empty list is an empty
    // answer.
    run testStateidSpecialTest =
        testStateidSetup
            .then(runC([ seq0(3), RTestStateid([ SelAnon, SelBypass ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, E_BAD_STATEID ])
            .then(runC([ seq0(4), RTestStateid([ SelAnon, tsOpen(0),
                                                 SelBypass, tsOpen(1) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, OK, E_BAD_STATEID, E_OLD_STATEID ])
            .then(runC([ seq0(5), RTestStateid([]) ]))
            .expect(lastStatus == OK and lastResults.length() == 2)
            .expect(asTestStateid(resAt(1)).st == OK and
                    asTestStateid(resAt(1)).codes == [])

    // TEST_STATEID only reads: the state it leaves is the state the bare
    // SEQUENCE leaves.  And because its own status is NFS4_OK even when
    // every stateid is bad, the compound carries on past it.
    run testStateidReadOnlyTest =
        testStateidSetup
            .expect(evalCompound(fs, sdb, MINOR, caps, tag,
                                 [ seq0(3), RTestStateid([ tsOpen(0),
                                                           tsOpen(1),
                                                           SelAnon ]) ]).sdb2 ==
                    evalCompound(fs, sdb, MINOR, caps, tag,
                                 [ seq0(3) ]).sdb2)
            .then(runC([ seq0(3), RTestStateid([ SelAnon, tsOpen(3) ]),
                         RPutrootfh, RGetfh ]))
            .expect(lastStatus == OK and lastResults.length() == 4)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, E_BAD_STATEID ])
            .expect(sdb.opens.get(0).seq == 2)

    // After CLOSE the stateid designates nothing.
    run testStateidClosedTest =
        testStateidSetup
            .then(runC([ seq0(3), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and not(sdb.opens.keys().contains(0)))
            .then(runC([ seq0(4), RTestStateid([ tsOpen(0), tsOpen(2) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, E_BAD_STATEID ])

    // "All stateids are interpreted as being associated with the client for
    // the current session" (RFC 8881 18.48.3): client 0's live open stateid
    // (seqid 2) is BAD_STATEID when client 1 asks about it, whatever seqid
    // client 1 presents -- zero, a superseded one, the current one or a
    // later one -- and still OK for client 0.
    run testStateidOtherClientTest =
        testStateidSetup
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .expect(lastStatus == OK)
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }),
                         RTestStateid([ tsOpen(0), tsOpen(1), tsOpen(2),
                                        tsOpen(3) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, E_BAD_STATEID, E_BAD_STATEID,
                      E_BAD_STATEID ])
            .then(runC([ seq0(3), RTestStateid([ tsOpen(0) ]) ]))
            .expect(asTestStateid(resAt(1)).codes == [ OK ])

    // A lock stateid released by FREE_STATEID is BAD_STATEID afterwards.
    // (lockConflictSplitTest ends with client 0's lock stateid 2 freed and
    // client 1 holding open stateid 3.)
    run testStateidFreedLockTest =
        lockConflictSplitTest
            .then(runC([ seq0(9),
                         RTestStateid([ SelRef({ sid: 2, kind: KLock,
                                                 argSeq: 0 }),
                                        SelRef({ sid: 3, kind: KOpen,
                                                 argSeq: 0 }) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, E_BAD_STATEID ])
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 4,
                                     cacheThis: true }),
                         RTestStateid([ SelRef({ sid: 3, kind: KOpen,
                                                 argSeq: 0 }) ]) ]))
            .expect(asTestStateid(resAt(1)).codes == [ OK ])

    // A selector for stateid sid under seqid seq.  The kind is only a label
    // here (testStateidKindIgnoredTest); it is given truthfully.
    def tsRef(sid: int, kind: SidKind, seq: int): SidSel =
        SelRef({ sid: sid, kind: kind, argSeq: seq })

    // One LIVE stateid of each kind that is not an open: a lock stateid, a
    // delegation and a layout, all client 0's.  Each is found in its own
    // table and judged by its own record: OK at its current seqid,
    // OLD_STATEID behind it, BAD_STATEID past it, and BAD_STATEID for
    // client 1 whatever the seqid.  (The delegation stays at seqid 1, so it
    // has no superseded seqid to present.)
    //
    // Two answers are pinned here on purpose:
    //
    // - a layout stateid under argSeq zero is OK.  Zero is the model's
    //   "current seqid" form, not a literal zero on the wire, which a layout
    //   stateid may not carry (RFC 8881 12.5.3); the walk never presents it
    //   (tsSel).
    // - a delegation under recall is still OK: it stays valid until it is
    //   returned or the server revokes it, and the model has no revocation
    //   deadline.  The walk leaves recalled delegations out (tsLiveSids)
    //   because a server may by then have revoked one.
    run testStateidLiveKindsTest =
        openCreateRun
            // Lock stateid 2, advanced to seqid 2 by a partial unlock.
            .then(runC([ seq0(2), RPutfh(1),
                         RLock({ wr: true, lo: 0, hi: 6, newOwner: true,
                                 openSid: 0, lockSid: -1, lockOwner: 6,
                                 oseq: 0, lseq: 0 }) ]))
            .expect(lastStatus == OK and asLock(resAt(2)).seq == 1)
            .then(runC([ seq0(3), RPutfh(1),
                         RLocku({ sid: 2, argSeq: 0, lseq: 0, lo: 2, hi: 4 }) ]))
            .expect(lastStatus == OK and sdb.locks.get(2).seq == 2)
            // Layout stateid 3, advanced to seqid 2 by a second LAYOUTGET.
            .then(runC([ seq0(4), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 4,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and asLayoutget(resAt(2)).seq == 1)
            .then(runC([ seq0(5), RPutfh(1),
                         RLayoutget({ rw: true, lo: 4, hi: 6,
                                      sel: SelRef({ sid: 3, kind: KLayout,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and asLayoutget(resAt(2)).seq == 2)
            .expect(sdb.locks.keys() == Set(2) and
                    sdb.delegs.keys() == Set(1) and
                    sdb.layouts.keys() == Set(3) and
                    sdb.delegs.get(1).seq == 1)
            // The owner.
            .then(runC([ seq0(6),
                         RTestStateid([ tsRef(2, KLock, 2), tsRef(2, KLock, 1),
                                        tsRef(2, KLock, 3),
                                        tsRef(1, KDeleg, 1),
                                        tsRef(1, KDeleg, 2),
                                        tsRef(3, KLayout, 2),
                                        tsRef(3, KLayout, 1),
                                        tsRef(3, KLayout, 3),
                                        tsRef(3, KLayout, 0) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ OK, E_OLD_STATEID, E_BAD_STATEID,
                      OK, E_BAD_STATEID,
                      OK, E_OLD_STATEID, E_BAD_STATEID, OK ])
            // Another client.
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .expect(lastStatus == OK)
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }),
                         RTestStateid([ tsRef(2, KLock, 2), tsRef(2, KLock, 1),
                                        tsRef(1, KDeleg, 1),
                                        tsRef(3, KLayout, 2),
                                        tsRef(3, KLayout, 1) ]) ]))
            .expect(lastStatus == OK)
            .expect(asTestStateid(resAt(1)).codes ==
                    [ E_BAD_STATEID, E_BAD_STATEID, E_BAD_STATEID,
                      E_BAD_STATEID, E_BAD_STATEID ])
            // Client 1 opens the file for writing: client 0's write
            // delegation is recalled, and is still a valid stateid.
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 2,
                                     cacheThis: true }), RPutrootfh,
                         ROpen({ client: 1, owner: 1, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 2, deny: 0 }) ]))
            .expect(lastStatus == E_DELAY and sdb.delegs.get(1).recalled)
            .then(runC([ seq0(7), RTestStateid([ tsRef(1, KDeleg, 1) ]) ]))
            .expect(asTestStateid(resAt(1)).codes == [ OK ])

    // --- I/O through lock and delegation stateids ---------------------

    // A lock stateid carries its open's access (RFC 7530 16.32.4 / RFC 8881
    // 18.30.4: a size change "has the same locking requirements as a
    // corresponding WRITE"), with seqid 0 as the current-seqid wildcard.
    run lockStateidIoTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(3), RPutfh(1),
                         RLock({ wr: true, lo: 0, hi: 6, newOwner: true,
                                 openSid: 0, lockSid: -1, lockOwner: 6,
                                 oseq: 0, lseq: 0 }) ]))
            .expect(lastStatus == OK and asLock(resAt(2)).sid == 2)
            // WRITE, SETATTR(size) and READ through the lock on a BOTH open.
            .then(runC([ seq0(4), RPutfh(1),
                         RWrite({ sel: SelRef({ sid: 2, kind: KLock, argSeq: 0 }),
                                  off: 0, len: 2, pat: 3, stable: 0 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 2)
            .then(runC([ seq0(5), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 2, kind: KLock, argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 1)
            .then(runC([ seq0(6), RPutfh(1),
                         RRead({ sel: SelRef({ sid: 2, kind: KLock, argSeq: 0 }),
                                 off: 0, len: 2 }) ]))
            .expect(lastStatus == OK and asRead(resAt(2)).blocks == [ 3 ] and
                    asRead(resAt(2)).eof)
            // A lock under a read-only open does not widen it: the writes
            // draw OPENMODE, READ is fine.
            .then(runC([ seq0(7), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).sid == 3)
            .then(runC([ seq0(8), RPutfh(1),
                         RLock({ wr: false, lo: 6, hi: 8, newOwner: true,
                                 openSid: 3, lockSid: -1, lockOwner: 7,
                                 oseq: 0, lseq: 0 }) ]))
            .expect(lastStatus == OK and asLock(resAt(2)).sid == 5)
            .then(runC([ seq0(9), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 0,
                                    sel: SelRef({ sid: 5, kind: KLock, argSeq: 0 }) }) ]))
            .expect(lastStatus == E_OPENMODE)
            .then(runC([ seq0(10), RPutfh(1),
                         RWrite({ sel: SelRef({ sid: 5, kind: KLock, argSeq: 0 }),
                                  off: 0, len: 1, pat: 1, stable: 0 }) ]))
            .expect(lastStatus == E_OPENMODE)
            .then(runC([ seq0(11), RPutfh(1),
                         RRead({ sel: SelRef({ sid: 5, kind: KLock, argSeq: 0 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == OK)
            // Another file's lock stateid designates no state of this file.
            .then(runC([ seq0(12), RPutrootfh,
                         ROpen({ client: 0, owner: 3, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).sid == 6)
            .then(runC([ seq0(13), RPutfh(2),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 2, kind: KLock, argSeq: 0 }) }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            // Every byte unlocked: the stateid lives until FREE_STATEID and
            // still carries its open's access.
            .then(runC([ seq0(14), RPutfh(1),
                         RLocku({ sid: 2, argSeq: 0, lseq: 0, lo: 0, hi: 6 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(15), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 2,
                                    sel: SelRef({ sid: 2, kind: KLock, argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 2)
            // Another client's session: the stateid designates no state of
            // client 1 (RFC 8881 15.1.5.2).
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 2, kind: KLock, argSeq: 0 }) }) ]))
            .expect(lastStatus == E_BAD_STATEID)

    // A delegation stateid carries the delegation's mode: a write delegation
    // authorises the data path, a read delegation only READ.  delegIo
    // generates the shape in the delegation flavour.
    run delegStateidIoTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 2,
                                    sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 2)
            .then(runC([ seq0(3), RPutfh(1),
                         RWrite({ sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                  off: 0, len: 1, pat: 2, stable: 0 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(4), RPutfh(1),
                         RRead({ sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == OK and asRead(resAt(2)).blocks == [ 2 ])
            .then(runC([ seq0(5), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).sid == 2)
            .expect(match asOpen(resAt(2)).deleg {
                | DRead(x) => true
                | _ => false })
            .then(runC([ seq0(6), RPutfh(2),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }) }) ]))
            .expect(lastStatus == E_OPENMODE)
            .then(runC([ seq0(7), RPutfh(2),
                         RRead({ sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(8), RPutfh(2),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }) }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            // Another client's session: the delegation stateid designates
            // no state of client 1 (RFC 8881 15.1.5.2).
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }) }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            // The holder sends the same stateid for everything else it does
            // to the file: an attribute-only SETATTR (nfs4_do_setattr copies
            // the delegation stateid for every SETATTR under a write
            // delegation; the stateid is not consulted and either kind is
            // OK), READ_PLUS, WRITE_SAME, ALLOCATE and DEALLOCATE -- the
            // writes refused through a read delegation, as WRITE is.
            .then(runC([ seq0(9), RPutfh(1),
                         RSetattr({ mode: 384, sizeBlocks: -1,
                                    sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).mode == 384)
            .then(runC([ seq0(10), RPutfh(2),
                         RSetattr({ mode: 448, sizeBlocks: -1,
                                    sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and fsGet(fs, 2).mode == 448)
            .then(runC([ seq0(11), RPutfh(2),
                         RAllocate({ sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }),
                                     off: 0, len: 1 }) ]))
            .expect(lastStatus == E_OPENMODE)
            .then(runC([ seq0(12), RPutfh(2),
                         RDeallocate({ sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }),
                                       off: 0, len: 1 }) ]))
            .expect(lastStatus == E_OPENMODE)
            .then(runC([ seq0(13), RPutfh(2),
                         RWriteSame({ sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }),
                                      off: 0, blocks: 1, pat: 2, blocknum: false }) ]))
            .expect(lastStatus == E_OPENMODE)
            .then(runC([ seq0(14), RPutfh(2),
                         RReadPlus({ sel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }),
                                     off: 0, len: 1 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(15), RPutfh(1),
                         RWriteSame({ sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                      off: 0, blocks: 1, pat: 3, blocknum: false }) ]))
            // WRITE_SAME stamped block 0 with pattern 3.
            .expect(lastStatus == OK and
                    blockSym(blockAt(fsGet(fs, 1), 0)) == 3)
            .then(runC([ seq0(16), RPutfh(1),
                         RAllocate({ sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                     off: 1, len: 1 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 2)
            .then(runC([ seq0(17), RPutfh(1),
                         RDeallocate({ sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                       off: 0, len: 1 }) ]))
            // DEALLOCATE punched block 0 back to a hole (reads as symbol 0).
            .expect(lastStatus == OK and
                    blockSym(blockAt(fsGet(fs, 1), 0)) == 0)
            .then(runC([ seq0(18), RPutfh(1),
                         RReadPlus({ sel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                     off: 0, len: 2 }) ]))
            .expect(lastStatus == OK)
            // COPY carries a delegation stateid for the endpoint the client
            // holds a delegation on (copy_file_range).  The source is judged
            // as READ against the saved filehandle, the destination as WRITE
            // against the current one: either delegation type sources a copy,
            // a write delegation is a valid destination, a read delegation is
            // NFS4ERR_OPENMODE, and a delegation of another file is
            // NFS4ERR_BAD_STATEID.  File 1 holds data (sizeBlocks 2); file 2
            // is empty until the first copy writes to it.
            // Source through the write delegation (sid 1, file 1, read-valid)
            // against the saved filehandle; destination file 2 anonymous.  A
            // block lands in file 2.
            .then(runC([ seq0(19), RPutfh(1), RSavefh, RPutfh(2),
                         RCopy({ srcSel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                 dstSel: SelAnon,
                                 srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 2).sizeBlocks == 1)
            // Destination through the write delegation (sid 1, file 1); source
            // file 2 (now 1 block) anonymous.  A block lands in file 1.
            .then(runC([ seq0(20), RPutfh(2), RSavefh, RPutfh(1),
                         RCopy({ srcSel: SelAnon,
                                 dstSel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                 srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == OK)
            // Destination through the read delegation (sid 3, file 2):
            // NFS4ERR_OPENMODE, and file 2 is left unchanged (still 1 block).
            .then(runC([ seq0(21), RPutfh(1), RSavefh, RPutfh(2),
                         RCopy({ srcSel: SelAnon,
                                 dstSel: SelRef({ sid: 3, kind: KDeleg, argSeq: 0 }),
                                 srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_OPENMODE and fsGet(fs, 2).sizeBlocks == 1)
            // Destination stateid is the delegation of file 1, but the current
            // filehandle is file 2: NFS4ERR_BAD_STATEID.
            .then(runC([ seq0(22), RPutfh(1), RSavefh, RPutfh(2),
                         RCopy({ srcSel: SelAnon,
                                 dstSel: SelRef({ sid: 1, kind: KDeleg, argSeq: 0 }),
                                 srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)

    // --- pNFS ---------------------------------------------------------

    run layoutLifecycleTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            // First LAYOUTGET uses the open stateid; layout stateid is
            // born with seqid 1.
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 4,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and asLayoutget(resAt(2)).seq == 1)
            // Second LAYOUTGET uses the layout stateid; seqid advances.
            .then(runC([ seq0(4), RPutfh(1),
                         RLayoutget({ rw: true, lo: 4, hi: 6,
                                      sel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and asLayoutget(resAt(2)).seq == 2)
            // LAYOUTCOMMIT over a held RW range: it publishes the client's
            // high-water mark, so the file grows to it.
            .then(runC([ seq0(5), RPutfh(1),
                         RLayoutcommit({ sid: 2, lo: 0, hi: 2 }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutcommit(resAt(2)).newSizeBlocks == 2)
            .expect(fsGet(fs, 1).sizeBlocks == 2)
            // ... and never shrinks it: a commit below the current size
            // reports the size unchanged.
            .then(runC([ seq0(6), RPutfh(1),
                         RLayoutcommit({ sid: 2, lo: 0, hi: 1 }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutcommit(resAt(2)).newSizeBlocks == 2)
            .expect(fsGet(fs, 1).sizeBlocks == 2)
            // A zero seqid is the "current stateid" wildcard everywhere
            // else, but NOT on LAYOUTRETURN4_FILE (RFC 8881 18.44.3).
            .then(runC([ seq0(7), RPutfh(1),
                         RLayoutreturn({ sid: 2, argSeq: 0, lo: 0, hi: 3 }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            .expect(sdb.layouts.keys().size() == 1)
            // A stale seqid is OLD_STATEID.
            .then(runC([ seq0(8), RPutfh(1),
                         RLayoutreturn({ sid: 2, argSeq: 1, lo: 0, hi: 3 }) ]))
            .expect(lastStatus == E_OLD_STATEID)
            // This profile is layoutWholeFile: there is one whole-file
            // layout, so returning any sub-range of it retires all of it.
            .then(runC([ seq0(9), RPutfh(1),
                         RLayoutreturn({ sid: 2, argSeq: 2, lo: 0, hi: 3 }) ]))
            .expect(lastStatus == OK and not(asLayoutreturn(resAt(2)).present))
            .expect(sdb.layouts.keys().size() == 0)
            // LAYOUTCOMMIT with no layout -> BAD_STATEID (freed sid).
            .then(runC([ seq0(10), RPutfh(1),
                         RLayoutcommit({ sid: 2, lo: 0, hi: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)

    // A read-only layout carries no writes to publish, so LAYOUTCOMMIT
    // against one is NFS4ERR_BADLAYOUT (RFC 8881 18.42.3) -- and a SETATTR
    // that changes size revokes every layout on the file (12.5.5).
    run layoutReadOnlyCommitTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: false, lo: 0, hi: 4,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(4), RPutfh(1),
                         RLayoutcommit({ sid: 2, lo: 0, hi: 2 }) ]))
            .expect(lastStatus == E_BADLAYOUT)
            // Widening the same layout to RW makes the commit legal.
            .then(runC([ seq0(5), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 4,
                                      sel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(6), RPutfh(1),
                         RLayoutcommit({ sid: 2, lo: 0, hi: 2 }) ]))
            .expect(lastStatus == OK)
            // A size change recalls and revokes it.
            .then(runC([ seq0(7), RPutfh(1),
                         RSetattr({ mode: -1, sizeBlocks: 1,
                                    sel: SelRef({ sid: 0, kind: KOpen,
                                                  argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .expect(sdb.layouts.keys().size() == 0)
            .then(runC([ seq0(8), RPutfh(1),
                         RLayoutcommit({ sid: 2, lo: 0, hi: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)

    // REMOVE of the last link of an open file changes no layout state.  RFC
    // 8881 12.5.5 lets a server recall the layouts at the REMOVE, at the last
    // close or not at all, so the model commits to none of these: the layout
    // stays in place but becomes uncertain, the generator presents neither it
    // nor a LAYOUTGET on the file, and a LAYOUTGET that reaches the file
    // anyway accepts every answer those choices allow.  NFS4ERR_BAD_STATEID is
    // among them only when the stateid presented is a layout stateid.
    run layoutRemoveLastLinkTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .expect(asLayoutget(resAt(2)).stAccept == Set(OK))
            .expect(usableLayouts.contains(2) and layoutgetOpens.contains(0))
            // A second open of the file, closed again, leaves a freed open
            // stateid to present after the REMOVE.  It comes with a read
            // delegation (sid 4), returned so that only open 0 pins the file.
            .then(runC([ seq0(4), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and asOpen(resAt(2)).sid == 3)
            .then(runC([ seq0(5), RPutfh(1),
                         RClose({ sid: 3, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and sdb.freedSids.contains(3))
            .then(runC([ seq0(6), RPutfh(1),
                         RDelegreturn({ sid: 4, kind: KDeleg, argSeq: 0 }) ]))
            .expect(lastStatus == OK and sdb.delegs.keys().size() == 0)
            .then(runC([ seq0(7), RPutrootfh, RRemove("f") ]))
            .expect(lastStatus == OK)
            // Layout state is exactly as it was before the REMOVE.
            .expect(sdb.layouts.keys() == Set(2) and
                    not(sdb.freedSids.contains(2)) and
                    sdb.layouts.get(2).file == 1 and
                    sdb.layouts.get(2).seq == 1)
            // The open pins the orphan; the layout does not.
            .expect(fsLive(fs, 1) and fsGet(fs, 1).nlink == 0)
            // The layout is uncertain and out of generation, and so is any
            // LAYOUTGET on the file.
            .expect(layoutUncertain(fs, sdb, 2))
            .expect(not(usableLayouts.contains(2)))
            .expect(usableOpens.contains(0) and not(layoutgetOpens.contains(0)))
            // The layout stateid: every answer, BAD_STATEID included.
            .then(runC([ seq0(8), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutget(resAt(2)).stAccept ==
                    Set(OK, E_RECALLCONFLICT, E_LAYOUTUNAVAILABLE,
                        E_BAD_STATEID))
            // The open stateid: every status.
            .then(runC([ seq0(9), RPutfh(1),
                         RLayoutget({ rw: false, lo: 0, hi: 1,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutget(resAt(2)).stAccept ==
                    Set(OK, E_RECALLCONFLICT, E_LAYOUTUNAVAILABLE))
            // A freed open stateid or a made-up one is BAD_STATEID at every
            // server, and nothing else is accepted.
            .then(runC([ seq0(10), RPutfh(1),
                         RLayoutget({ rw: false, lo: 0, hi: 1,
                                      sel: SelRef({ sid: 3, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            .expect(asLayoutget(resAt(2)).stAccept == Set(E_BAD_STATEID))
            .then(runC([ seq0(11), RPutfh(1),
                         RLayoutget({ rw: false, lo: 0, hi: 1,
                                      sel: SelRef({ sid: 99, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            .expect(asLayoutget(resAt(2)).stAccept == Set(E_BAD_STATEID))
            // Last close reaps it, as before; the layout is left in place.
            .then(runC([ seq0(12), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and not(fsLive(fs, 1)))
            .expect(sdb.layouts.keys() == Set(2) and layoutUncertain(fs, sdb, 2))

    // A client whose only state left is a layout on a removed and reaped file
    // is CLIENTID_BUSY at a server that kept the layout and destroyable at
    // one that dropped it.  DESTROY_CLIENTID accepts both and is not
    // generated for that client; while a session or an open remains, the
    // answer is CLIENTID_BUSY alone.
    run layoutDestroyClientidTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .then(runC([ seq0(4), RPutrootfh, RRemove("f") ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(5), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and not(fsLive(fs, 1)))
            .expect(sdb.layouts.keys() == Set(2))
            // The session alone keeps the client busy at every server.
            .expect(not(destroyClientidUncertain(fs, sdb, 0)))
            .expect(destroyableClients.contains(0))
            .then(runC([ RDestroyClientid(0) ]))
            .expect(lastStatus == E_CLIENTID_BUSY)
            .expect(asDestroyClientid(resAt(0)).stAccept ==
                    Set(E_CLIENTID_BUSY))
            .then(runC([ RDestroySession(0) ]))
            .expect(lastStatus == OK)
            // Now only the uncertain layout remains.
            .expect(destroyClientidUncertain(fs, sdb, 0))
            .expect(not(destroyableClients.contains(0)))
            .then(runC([ RDestroyClientid(0) ]))
            .expect(lastStatus == E_CLIENTID_BUSY)
            .expect(asDestroyClientid(resAt(0)).stAccept ==
                    Set(E_CLIENTID_BUSY, OK))
            .expect(sdb.clients.keys().contains(0) and
                    sdb.layouts.keys() == Set(2))

    // The state right after the REMOVE of a file that is still open and has
    // a layout: open 0 on the unlinked file, layout 2 uncertain.
    run layoutRemovedSetup =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .then(runC([ seq0(4), RPutrootfh, RRemove("f") ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .expect(fsLive(fs, 1) and fsGet(fs, 1).nlink == 0)
            .expect(layoutUncertain(fs, sdb, 2) and usableOpens.contains(0))

    // The layout actions draw from the filtered sets, so none is generated
    // for an uncertain layout.  Each run fails when its action has no
    // enabled step, which is what points the action back at an unfiltered
    // set would break.
    run layoutgetNotGeneratedOnUnlinkedTest =
        layoutRemovedSetup.then(pnfsLayoutget).fail()

    run layoutreturnNotGeneratedOnUncertainTest =
        layoutRemovedSetup.then(pnfsLayoutreturn).fail()

    run layoutcommitNotGeneratedOnUncertainTest =
        layoutRemovedSetup.then(pnfsLayoutcommit).fail()

    // Only an uncertain layout is left, so a server may already have dropped
    // its device ID (RFC 8881 12.2.10, 18.40.3 NFS4ERR_NOENT).
    run deviceinfoNotGeneratedOnUncertainTest =
        layoutRemovedSetup.then(pnfsDeviceinfo).fail()

    run destroyClientidNotGeneratedOnUncertainTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .then(runC([ seq0(4), RPutrootfh, RRemove("f") ]))
            .then(runC([ seq0(5), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .then(runC([ RDestroySession(0) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .expect(destroyClientidUncertain(fs, sdb, 0))
            .then(destroyClientid).fail()

    // A LINK back to a file with no links left would make its layout certain
    // again, so with pNFS on such a source is never generated and the layout
    // stays out of generation.  (The op itself is still accepted when a
    // trace carries it; only the generator keeps away.)
    run layoutUnlinkedNoLinkBackTest =
        layoutRemovedSetup
            .expect(not(linkSources.contains(1)))
            .expect(linkSources.contains(0))
            .expect(not(usableLayouts.contains(2)) and
                    not(layoutgetOpens.contains(0)))
            // The generated LINK never takes the unlinked file as its source,
            // whichever source and names it draws.
            .then(nsLink)
            .expect(fsGet(fs, 1).nlink == 0 and layoutUncertain(fs, sdb, 2))
            .expect(not(usableLayouts.contains(2)) and
                    not(layoutgetOpens.contains(0)))

    // RENAME over the last link of a regular file changes no layout state
    // either: the replaced file, still open, keeps its layout, which is now
    // uncertain exactly as after REMOVE.
    run layoutRenameLastLinkTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .then(runC([ seq0(4), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(5), RPutrootfh, RSavefh, RPutrootfh,
                         RRename({ oldname: "g", newname: "f" }) ]))
            .expect(lastStatus == OK)
            .expect(sdb.layouts.keys() == Set(2) and
                    not(sdb.freedSids.contains(2)) and
                    sdb.layouts.get(2).seq == 1)
            .expect(fsLive(fs, 1) and fsGet(fs, 1).nlink == 0)
            .expect(layoutUncertain(fs, sdb, 2))
            .expect(not(usableLayouts.contains(2)) and
                    not(layoutgetOpens.contains(0)))
            .then(runC([ seq0(6), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutget(resAt(2)).stAccept ==
                    Set(OK, E_RECALLCONFLICT, E_LAYOUTUNAVAILABLE,
                        E_BAD_STATEID))
            .then(runC([ seq0(7), RPutfh(1),
                         RLayoutget({ rw: false, lo: 0, hi: 1,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutget(resAt(2)).stAccept ==
                    Set(OK, E_RECALLCONFLICT, E_LAYOUTUNAVAILABLE))

    // RENAME onto the source itself, or onto another hard link of it, is a
    // POSIX no-op: nothing is replaced, the file keeps a link, and its
    // layout stays certain and in generation.
    run layoutRenameSameFileTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .then(runC([ seq0(4), RPutrootfh, RSavefh, RPutrootfh,
                         RRename({ oldname: "f", newname: "f" }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .expect(not(layoutUncertain(fs, sdb, 2)) and
                    usableLayouts.contains(2))
            .then(runC([ seq0(5), RPutfh(1), RSavefh, RPutrootfh,
                         RLink("h") ]))
            .expect(lastStatus == OK and fsGet(fs, 1).nlink == 2)
            .then(runC([ seq0(6), RPutrootfh, RSavefh, RPutrootfh,
                         RRename({ oldname: "h", newname: "f" }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .expect(fsGet(fs, 1).nlink == 2)
            .expect(not(layoutUncertain(fs, sdb, 2)) and
                    usableLayouts.contains(2) and
                    layoutgetOpens.contains(0))
            // A linked file's LAYOUTGET has the one answer.
            .then(runC([ seq0(7), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .expect(asLayoutget(resAt(2)).stAccept == Set(OK))

    // CLONE resolves its stateids as concrete open/lock/delegation state
    // (cloneSidGate), and a layout stateid carries none of those -- it
    // authorizes pNFS layout recall, not I/O (RFC 8881 12.5.2).  So a
    // layout stateid used as either CLONE endpoint is NFS4ERR_BAD_STATEID,
    // not merely a stateid that fails the access-mode check.
    run cloneLayoutStateidTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(4), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 0, len: 1, pat: 2,
                                  stable: 0 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(5), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            // Source endpoint is the layout stateid (sid 2, file 1): BAD_STATEID.
            .then(runC([ seq0(6), RPutfh(1), RSavefh, RPutfh(2),
                         RClone({ srcSel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }),
                                  dstSel: SelAnon,
                                  srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            // Destination endpoint is the layout stateid: BAD_STATEID too.
            // File 2 is only the destination here (not file 1, which would
            // make this a same-file overlapping-range CLONE and conflate
            // the stateid check with the overlap check).
            .then(runC([ seq0(7), RPutfh(2), RSavefh, RPutfh(1),
                         RClone({ srcSel: SelAnon,
                                  dstSel: SelRef({ sid: 2, kind: KLayout,
                                                    argSeq: 0 }),
                                  srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)

    // --- 4.2 sparse ops + COPY ----------------------------------------

    run sparseOpsTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 3, len: 1, pat: 2,
                                  stable: 0 }) ]))
            .expect(lastStatus == OK)
            // SEEK for data from 0 skips the leading hole.
            .then(runC([ seq0(3), RPutfh(1),
                         RSeek({ sel: SelAnon, off: 0, whatData: true }) ]))
            .expect(lastStatus == OK and asSeek(resAt(2)).offset == 3)
            // SEEK for hole from 3: block 3 is data, next hole is EOF...
            // no: size is 4, so the virtual hole is at 4.
            .then(runC([ seq0(4), RPutfh(1),
                         RSeek({ sel: SelAnon, off: 3, whatData: false }) ]))
            .expect(lastStatus == OK and asSeek(resAt(2)).offset == 4)
            // SEEK at/after EOF -> NXIO.
            .then(runC([ seq0(5), RPutfh(1),
                         RSeek({ sel: SelAnon, off: 4, whatData: true }) ]))
            .expect(lastStatus == E_NXIO)
            // ALLOCATE extends and materializes zero blocks (data for
            // SEEK); DEALLOCATE punches a hole but keeps the size.
            .then(runC([ seq0(6), RPutfh(1),
                         RAllocate({ sel: SelAnon, off: 4, len: 2 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 6)
            .then(runC([ seq0(7), RPutfh(1),
                         RSeek({ sel: SelAnon, off: 4, whatData: true }) ]))
            .expect(lastStatus == OK and asSeek(resAt(2)).offset == 4)
            .then(runC([ seq0(8), RPutfh(1),
                         RDeallocate({ sel: SelAnon, off: 3, len: 1 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 6)
            .then(runC([ seq0(9), RPutfh(1),
                         RRead({ sel: SelAnon, off: 3, len: 1 }) ]))
            .expect(lastStatus == OK and asRead(resAt(2)).blocks == [ 0 ])

    run copyTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 0, len: 2, pat: 2,
                                  stable: 0 }) ]))
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            // COPY src=f (ino 1) dst=g (ino 2), whole file via cnt=0.
            .then(runC([ seq0(4), RPutfh(1), RSavefh, RPutfh(2),
                         RCopy({ srcSel: SelAnon, dstSel: SelAnon,
                                 srcOff: 0, dstOff: 1, cnt: 0 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 2).sizeBlocks == 3)
            // Same-file COPY -> INVAL.
            .then(runC([ seq0(5), RPutfh(1), RSavefh, RPutfh(1),
                         RCopy({ srcSel: SelAnon, dstSel: SelAnon,
                                 srcOff: 0, dstOff: 4, cnt: 1 }) ]))
            .expect(lastStatus == E_INVAL)
            // Source range beyond EOF -> INVAL.
            .then(runC([ seq0(6), RPutfh(1), RSavefh, RPutfh(2),
                         RCopy({ srcSel: SelAnon, dstSel: SelAnon,
                                 srcOff: 5, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_INVAL)

    // --- RFC 7862 data operations ---------------------------------------

    run dataOps42Test =
        openCreateRun
            // f (ino 1): block 0 written, block 1 left a hole, block 2 written.
            .then(runC([ seq0(2), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 0, len: 1, pat: 2,
                                  stable: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 2, len: 1, pat: 3,
                                  stable: 0 }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 3)
            // READ_PLUS classifies the range block by block: DATA, HOLE, DATA.
            .then(runC([ seq0(4), RPutfh(1),
                         RReadPlus({ sel: SelAnon, off: 0, len: 3 }) ]))
            .expect(match resAt(2) {
                | SReadPlus(x) => x.st == OK and x.count == 3 and
                                  x.isData == [ true, false, true ] and
                                  x.blocks == [ 2, 0, 3 ] and x.eof
                | _ => false })
            // At EOF: no segment, eof set.
            .then(runC([ seq0(5), RPutfh(1),
                         RReadPlus({ sel: SelAnon, off: 3, len: 2 }) ]))
            .expect(match resAt(2) {
                | SReadPlus(x) => x.st == OK and x.count == 0 and x.eof
                | _ => false })
            // IO_ADVISE is a validating no-op.
            .then(runC([ seq0(6), RPutfh(1),
                         RIoAdvise({ sel: SelAnon, off: 0, len: 1,
                                     hint: 2 }) ]))
            .expect(lastStatus == OK)
            // WRITE_SAME fills the hole and extends the file.
            .then(runC([ seq0(7), RPutfh(1),
                         RWriteSame({ sel: SelAnon, off: 1, blocks: 3,
                                      pat: 1, blocknum: false }) ]))
            .expect(lastStatus == OK and fsGet(fs, 1).sizeBlocks == 4 and
                    match resAt(2) {
                        | SWriteSame(x) => x.count == 3
                        | _ => false })
            // Per-block-number stamping is the unsupported arm of the union,
            // rejected ahead of every other check.
            .then(runC([ seq0(8), RPutfh(1),
                         RWriteSame({ sel: SelAnon, off: 0, blocks: 1,
                                      pat: 1, blocknum: true }) ]))
            .expect(lastStatus == E_UNION_NOTSUPP)
            // CLONE accepts the special stateids like COPY does: the server
            // derives the access check from the filehandles, and any share
            // reservation gets enforced separately (NFS4ERR_LOCKED, tolerating
            // NFS4ERR_ACCESS -- see opClone's comment) below.
            .then(runC([ seq0(9), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(10), RPutfh(1), RSavefh, RPutfh(2),
                         RClone({ srcSel: SelAnon, dstSel: SelAnon,
                                  srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == OK)
            // A deny reservation held by any open still gates the special
            // stateids: a READ open of a third file ("h") by a third
            // open-owner of client 0, with deny=WRITE, blocks an anonymous
            // CLONE that would write to it. (A cross-client variant is
            // covered separately in cloneCrossClientDenyTest.)
            .then(runC([ seq0(11), RPutrootfh,
                         ROpen({ client: 0, owner: 3, oseq: 0,
                                 claim: OCNull("h"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 2 }), RGetfh ]))
            .expect(lastStatus == OK)
            .expect(anyDeny(sdb, 3, 2))
            .then(runC([ seq0(12), RPutfh(1), RSavefh, RPutfh(3),
                         RClone({ srcSel: SelAnon, dstSel: SelAnon,
                                  srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_LOCKED)
            .expect(fsGet(fs, 3).sizeBlocks == 0)
            // The same deny also blocks the bypass stateid used as the
            // destination selector.
            .then(runC([ seq0(13), RPutfh(1), RSavefh, RPutfh(3),
                         RClone({ srcSel: SelBypass, dstSel: SelBypass,
                                  srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_LOCKED)
            .expect(fsGet(fs, 3).sizeBlocks == 0)

    // CLONE's special-stateid share-deny check (opClone) looks at every
    // open on the file regardless of owning client, so a genuine
    // cross-client conflict needs its own session: client 1 is bootstrapped
    // with EXCHANGE_ID + CREATE_SESSION + RECLAIM_COMPLETE (RFC 8881
    // 18.35/18.36/18.51) and issues its OPEN on its own session, unlike the
    // earlier same-client-owner check in dataOps42Test.
    run cloneCrossClientDenyTest =
        openCreateRun
            // Client 0 opens "h" for READ only, so its own share
            // reservation can't conflict with client 1's deny=WRITE OPEN
            // below; the only conflict this test wants to exercise is
            // CLONE's own anyDeny() check against client 1's reservation.
            .then(runC([ seq0(2), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("h"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            // Bootstrap client 1 on session 1.
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .then(runC([ RCreateSession({ client: 1, csaSeq: 1,
                                          backChan: true }) ]))
            .then(runC([ RSequence({ sess: 1, slot: 1, seq: 1,
                                     cacheThis: false }),
                         RReclaimComplete ]))
            .expect(lastStatus == OK)
            // Client 1 opens "h" for READ with deny=WRITE on its own
            // session. Client 0's own READ-only open (and any read
            // delegation it holds) doesn't conflict with this.
            .then(runC([ RSequence({ sess: 1, slot: 0, seq: 1,
                                     cacheThis: true }), RPutrootfh,
                         ROpen({ client: 1, owner: 1, oseq: 0,
                                 claim: OCNull("h"), how: HNoCreate,
                                 access: 1, deny: 2 }) ]))
            .expect(lastStatus == OK)
            .expect(anyDeny(sdb, 2, 2))
            // Client 0's anonymous CLONE into "h" is refused by client 1's
            // deny=WRITE reservation.
            .then(runC([ seq0(3), RPutfh(1), RSavefh, RPutfh(2),
                         RClone({ srcSel: SelAnon, dstSel: SelAnon,
                                  srcOff: 0, dstOff: 0, cnt: 1 }) ]))
            .expect(lastStatus == E_LOCKED)
            .expect(fsGet(fs, 2).sizeBlocks == 0)

    // RFC 7862 15.13.3 requires NFS4ERR_INVAL when the source offset
    // exceeds the source file's size -- with no exception for cl_count == 0.
    // This exercises all three boundary cases (before, exactly at, and
    // beyond EOF) against the fixed opClone oracle. "f" ends up 2 blocks
    // long.
    run cloneSrcOffsetEofBoundaryTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RWrite({ sel: SelAnon, off: 0, len: 2, pat: 1,
                                  stable: 0 }) ]))
            .expect(lastStatus == OK)
            .expect(fsGet(fs, 1).sizeBlocks == 2)
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 0,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            // Before EOF, cl_count == 0: derives "to EOF" (1 block), OK.
            .then(runC([ seq0(4), RPutfh(1), RSavefh, RPutfh(2),
                         RClone({ srcSel: SelAnon, dstSel: SelAnon,
                                  srcOff: 1, dstOff: 0, cnt: 0 }) ]))
            .expect(lastStatus == OK)
            .expect(fsGet(fs, 2).sizeBlocks == 1)
            // Exactly at EOF, cl_count == 0: derived count is 0, a no-op
            // success -- the offset itself is not "beyond" the size.
            .then(runC([ seq0(5), RPutfh(1), RSavefh, RPutfh(2),
                         RClone({ srcSel: SelAnon, dstSel: SelAnon,
                                  srcOff: 2, dstOff: 0, cnt: 0 }) ]))
            .expect(lastStatus == OK)
            // Beyond EOF, cl_count == 0: NFS4ERR_INVAL per RFC 7862
            // 15.13.3/15.2.3, regardless of the zero count.
            .then(runC([ seq0(6), RPutfh(1), RSavefh, RPutfh(2),
                         RClone({ srcSel: SelAnon, dstSel: SelAnon,
                                  srcOff: 3, dstOff: 0, cnt: 0 }) ]))
            .expect(lastStatus == E_INVAL)

    // CI needs a local alias for the imported concrete-stateid/content run;
    // keep it in 4.2 because CLONE is OP_ILLEGAL in earlier minor versions.
    run cloneEofBoundaryTest = cloneEofBoundaryRegression

    // --- xattrs -------------------------------------------------------

    run xattrTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RSetxattr({ name: "xa", sym: 1, how: XsCreate }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(3), RPutfh(1),
                         RSetxattr({ name: "xa", sym: 2, how: XsCreate }) ]))
            .expect(lastStatus == E_EXIST)
            .then(runC([ seq0(4), RPutfh(1),
                         RSetxattr({ name: "xb", sym: 2, how: XsReplace }) ]))
            .expect(lastStatus == E_NOXATTR)
            .then(runC([ seq0(5), RPutfh(1),
                         RSetxattr({ name: "xa", sym: 3, how: XsEither }) ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(6), RPutfh(1), RGetxattr("xa") ]))
            .expect(lastStatus == OK and
                    match resAt(2) { | SGetxattr(x) => x.sym == 3 | _ => false })
            .then(runC([ seq0(7), RPutfh(1), RListxattrs ]))
            .expect(match resAt(2) {
                | SListxattrs(x) => x.names == Set("xa")
                | _ => false })
            .then(runC([ seq0(8), RPutfh(1), RRemovexattr("xa") ]))
            .expect(lastStatus == OK)
            .then(runC([ seq0(9), RPutfh(1), RGetxattr("xa") ]))
            .expect(lastStatus == E_NOXATTR)

    // --- namespace matrix (spot checks; the v3-style matrix lives in the
    //     fs layer and is exercised by the random walk) ----------------

    run renameMatrixTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         RCreate({ ctype: FDir, name: "a", mode: 493,
                                   target: "" }) ]))
            .then(runC([ seq0(2), RPutrootfh,
                         RCreate({ ctype: FDir, name: "c", mode: 493,
                                   target: "" }) ]))
            .then(runC([ seq0(3), RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 0,
                                 claim: OCNull("b"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            // file over dir -> ISDIR (target of rename); dir over file ->
            // NOTDIR; dir into own subtree -> INVAL.
            .then(runC([ seq0(4), RPutrootfh, RSavefh, RPutrootfh,
                         RRename({ oldname: "b", newname: "a" }) ]))
            .expect(lastStatus == E_ISDIR)
            .then(runC([ seq0(5), RPutrootfh, RSavefh, RPutrootfh,
                         RRename({ oldname: "a", newname: "b" }) ]))
            .expect(lastStatus == E_NOTDIR)
            .then(runC([ seq0(6), RPutrootfh, RSavefh, RPutfh(1),
                         RRename({ oldname: "a", newname: "d" }) ]))
            .expect(lastStatus == E_INVAL)
            // dir over empty dir succeeds; the target dies.
            .then(runC([ seq0(7), RPutrootfh, RSavefh, RPutrootfh,
                         RRename({ oldname: "a", newname: "c" }) ]))
            .expect(lastStatus == OK and not(fsLive(fs, 2)))
            // REMOVE of a non-empty directory -> NOTEMPTY.
            .then(runC([ seq0(8), RPutfh(1),
                         RCreate({ ctype: FDir, name: "s", mode: 493,
                                   target: "" }) ]))
            .then(runC([ seq0(9), RPutrootfh, RRemove("c") ]))
            .expect(lastStatus == E_NOTEMPTY)
            // LOOKUPP walks back up.
            .then(runC([ seq0(10), RPutfh(4), RLookupp, RGetfh ]))
            .expect(lastStatus == OK and
                    match resAt(3) { | SGetfh(x) => x.ino == 1 | _ => false })
            // LINK of a directory -> ISDIR.
            .then(runC([ seq0(11), RPutfh(1), RSavefh, RPutrootfh,
                         RLink("z") ]))
            .expect(lastStatus == E_ISDIR)

    // --- stale and bad filehandles ------------------------------------
    // The model predicts the longer compound -- PUTFH succeeds, the first
    // use refuses -- and accepts the refusal at PUTFH.

    // A directory (ino 1) and a symbolic link (ino 2), created and removed.
    run staleFhSetup =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         RCreate({ ctype: FDir, name: "d", mode: 493,
                                   target: "" }), RGetfh ]))
            .expect(lastStatus == OK and fsLive(fs, 1))
            .then(runC([ seq0(2), RPutrootfh,
                         RCreate({ ctype: FLnk, name: "l", mode: 511,
                                   target: "t" }), RGetfh ]))
            .expect(lastStatus == OK and fsLive(fs, 2))
            .expect(staleInos == Set())
            .then(runC([ seq0(3), RPutrootfh, RRemove("d") ]))
            .then(runC([ seq0(4), RPutrootfh, RRemove("l") ]))
            .expect(lastStatus == OK and staleInos == Set(1, 2))

    // PUTFH of each succeeds with NFS4ERR_STALE in its accept set, and the
    // operation behind it answers NFS4ERR_STALE.  A live handle's PUTFH
    // accepts OK alone.
    run staleFhTest =
        staleFhSetup
            .then(runC([ seq0(5), RPutfh(1), RGetattr ]))
            .expect(lastStatus == E_STALE and lastResults.length() == 3)
            .expect(statusOf(resAt(1)) == OK and
                    fhAccept(resAt(1)) == Set(OK, E_STALE) and
                    statusOf(resAt(2)) == E_STALE)
            .then(runC([ seq0(6), RPutfh(2), RGetfh ]))
            .expect(lastStatus == E_STALE and lastResults.length() == 3)
            .expect(fhAccept(resAt(1)) == Set(OK, E_STALE))
            .then(runC([ seq0(7), RPutfh(ROOT), RGetattr ]))
            .expect(lastStatus == OK and fhAccept(resAt(1)) == Set(OK))

    // Bytes that are not a filehandle: NFS4ERR_BADHANDLE at PUTFH, so the
    // GETATTR behind it has no result.
    run badFhTest =
        bootRcRun
            .then(runC([ seq0(1), RPutfhBad, RGetattr ]))
            .expect(lastStatus == E_BADHANDLE and lastResults.length() == 2)
            .expect(statusOf(resAt(1)) == E_BADHANDLE and
                    fhAccept(resAt(1)) == Set(E_BADHANDLE))
            .then(runC([ seq0(2), RPutrootfh, RGetattr ]))
            .expect(lastStatus == OK)

    // A file removed while it is open is not stale: its filehandle works
    // until the last close reaps it, and only then is it a stale one.
    run staleFhOpenFileTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutrootfh, RRemove("f") ]))
            .expect(lastStatus == OK and fsLive(fs, 1))
            .expect(staleInos == Set())
            .then(runC([ seq0(4), RPutfh(1), RGetattr ]))
            .expect(lastStatus == OK and fhAccept(resAt(1)) == Set(OK))
            .then(runC([ seq0(5), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and not(fsLive(fs, 1)))
            .expect(staleInos == Set(1))
            .then(runC([ seq0(6), RPutfh(1), RGetattr ]))
            .expect(lastStatus == E_STALE and lastResults.length() == 3)
            .expect(fhAccept(resAt(1)) == Set(OK, E_STALE))

    // A removed and reaped file that a layout still names is not presented:
    // whether its filehandle is stale is the server's choice (usableLayouts).
    run staleFhLayoutHeldBackTest =
        openCreateRun
            .then(runC([ seq0(2), RPutfh(1),
                         RDelegreturn({ sid: 1, kind: KDeleg, argSeq: 0 }) ]))
            .then(runC([ seq0(3), RPutfh(1),
                         RLayoutget({ rw: true, lo: 0, hi: 2,
                                      sel: SelRef({ sid: 0, kind: KOpen,
                                                    argSeq: 0 }) }) ]))
            .expect(lastStatus == OK and sdb.layouts.keys() == Set(2))
            .then(runC([ seq0(4), RPutrootfh, RRemove("f") ]))
            .then(runC([ seq0(5), RPutfh(1),
                         RClose({ sid: 0, argSeq: 0, oseq: 0 }) ]))
            .expect(lastStatus == OK and not(fsLive(fs, 1)))
            .expect(fs.removed.contains(1) and staleInos == Set())

    // A handle that goes stale inside one compound: PUTFH accepted it while
    // its object was there, so its accept set is OK alone.  RESTOREFH brings
    // it back after the REMOVE and may refuse it itself (RFC 7530 13.2 /
    // RFC 8881 15.2 list NFS4ERR_STALE for it); the model predicts the
    // GETATTR behind it refusing and accepts the refusal at RESTOREFH.
    // (Not generated -- see putfhStale.)
    run staleFhInsideCompoundTest =
        bootRcRun
            .then(runC([ seq0(1), RPutrootfh,
                         RCreate({ ctype: FDir, name: "d", mode: 493,
                                   target: "" }), RGetfh ]))
            .then(runC([ seq0(2), RPutfh(1), RSavefh, RPutrootfh,
                         RRemove("d"), RRestorefh, RGetattr ]))
            .expect(lastStatus == E_STALE and lastResults.length() == 7)
            .expect(fhAccept(resAt(1)) == Set(OK) and
                    statusOf(resAt(5)) == OK and
                    fhAccept(resAt(5)) == Set(OK, E_STALE) and
                    statusOf(resAt(6)) == E_STALE)

    // A long random walk preserves the structural invariants.
    run randomWalkTest =
        init.then(120.reps(_ => all { inv, step }))

    // The state-heavy and data-heavy flavors hold the invariants too.
    run randomStateWalkTest =
        init.then(80.reps(_ => all { inv, stepState }))

    run randomDataWalkTest =
        init.then(80.reps(_ => all { inv, stepData }))

    // The state workload with TEST_STATEID drawn in between: the only walk
    // in this repository that runs testStateid and its pool (tsLiveSids,
    // tsSel, tsPool), since no cell here has a stepStateid batch.
    run randomStateidWalkTest =
        init.then(80.reps(_ => all { inv, stepStateid }))

    // So does the namespace walk with invalid filehandles mixed in.
    run randomFilehandleWalkTest =
        init.then(120.reps(_ => all { inv, stepFilehandle }))
}

// ---------------------------------------------------------------------
// NFSv4.0 instance: SETCLIENTID machinery, owner seqids, OPEN_CONFIRM
// ---------------------------------------------------------------------
module nfs4Test40 {
    import nfs4fs.* from "./nfs4_fs"
    import nfs4state.* from "./nfs4_state"
    import nfs4ops.* from "./nfs4_ops"
    import nfs4(
        MINOR = 0,
        F_PNFS = FeatOff,
        F_READ_DELEG = FeatMandatory,
        F_WRITE_DELEG = FeatMandatory,
        F_XATTR = FeatOff,
        F_SPARSE = FeatOff,
        F_COPY = FeatOff,
        F_READ_PLUS = FeatOff,
        F_IO_ADVISE = FeatOff,
        F_WRITE_SAME = FeatOff,
        F_CLONE = FeatOff,
        P_CONFLICT_DELAYS = true,
        P_CLOSE_FREES_LOCKS = true,
        P_LAYOUT_WHOLE_FILE = true,
        // The self-tests exercise the exported tree, never the server
        // namespace above it, so they take the root-export shape: ROOT is
        // the root of the namespace served and there is no pseudo-root to
        // walk onto.  The named-export shape is covered by a cell
        // (configs/nfs4_memfs41.json), which is where it can be replayed
        // against a server that really is deployed that way.
        P_ROOT_EXPORT = true,
        // The self-tests assert the STANDARD, always: no deviation is
        // enabled and no tolerance relaxed, so a model branch that only a
        // deviating implementation takes can never shape what they check.
        DEVS = Set(),
        HAZARDS = Set(),
        T_HOLE_TRACKING = false,
        T_XATTR_CHANGE = false,
        T_RENEW_LAPSED = false,
        T_RFLAGS_CONFIRM = false,
        T_WIDE_ATTR_REFUSAL = false
    ).* from "./nfs4"

    def lastStatus: int =
        match lastOp {
            | LCompound(l) => l.status
            | LInit(x) => -1
            | LLeaseLost(x) => -1
        }

    def lastResults: List[OpRes] =
        match lastOp {
            | LCompound(l) => l.results
            | LInit(x) => []
            | LLeaseLost(x) => []
        }

    def resAt(i: int): OpRes = lastResults[i]

    // The statuses the model accepts from a PUTFH or a RESTOREFH.
    pure def fhAccept(r: OpRes): Set[int] =
        match r {
            | SPutfh(x) => x.stAccept
            | SRestorefh(x) => x.stAccept
            | _ => Set()
        }

    def asOpen(r) =
        match r {
            | SOpen(x) => x
            | _ => { st: -999, sid: -1, seq: 0, needConfirm: false,
                     needConfirmAccept: Set(false), stAccept: Set(),
                     cinfo: { before: 0, after: 0, opaque: false }, deleg: DNone,
                     recalls: Set(), attrsetTimes: false }
        }

    // SETCLIENTID / SETCLIENTID_CONFIRM matrix (RFC 7530 16.33/16.34).
    run clientBootstrapTest =
        init
            .then(runC([ RSetclientid({ ownerSym: 1, verfSym: 1, tok: 100 }) ]))
            .expect(lastStatus == OK and sdb.clients.keys() == Set(0))
            // Confirm with a bogus token -> STALE_CLIENTID.
            .then(runC([ RSetclientidConfirm({ client: 0, tok: 999 }) ]))
            .expect(lastStatus == E_STALE_CLIENTID)
            .then(runC([ RSetclientidConfirm({ client: 0, tok: 100 }) ]))
            .expect(lastStatus == OK and sdb.clients.get(0).confirmed)
            // Retransmit of the confirm: idempotent success.
            .then(runC([ RSetclientidConfirm({ client: 0, tok: 100 }) ]))
            .expect(lastStatus == OK)
            // Reboot: same owner, new verifier -> fresh unconfirmed
            // record; old confirmed record survives until the confirm.
            .then(runC([ RSetclientid({ ownerSym: 1, verfSym: 2, tok: 101 }) ]))
            .expect(lastStatus == OK and sdb.clients.keys() == Set(0, 1))
            .then(runC([ RSetclientidConfirm({ client: 1, tok: 101 }) ]))
            .expect(lastStatus == OK)
            .expect(sdb.clients.keys() == Set(1) and
                    sdb.clients.get(1).confirmed)
            // RENEW of a dead clientid -> STALE_CLIENTID.
            .then(runC([ RRenew(0) ]))
            .expect(lastStatus == E_STALE_CLIENTID)
            .then(runC([ RRenew(1) ]))
            .expect(lastStatus == OK)

    // A confirmed client for the remaining tests.
    run boot40 =
        init
            .then(runC([ RSetclientid({ ownerSym: 1, verfSym: 1, tok: 100 }) ]))
            .then(runC([ RSetclientidConfirm({ client: 0, tok: 100 }) ]))
            .expect(sdb.clients.get(0).confirmed)

    // RFC 7530 9.6.3.2: after a lease is cancelled and the client's state
    // released, the old stateids are EXPIRED; SETCLIENTID with the same
    // owner AND the same verifier (client did not reboot) must establish
    // a NEW clientid, and OPEN under it must succeed.
    run expiredClientRecoverTest =
        boot40
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 1,
                                 claim: OCNull("f"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            .then(runC([ RPutfh(1), ROpenConfirm({ sid: 0, oseq: 2 }) ]))
            .expect(lastStatus == OK)
            .then(leaseLostOf(0))
            .expect(sdb.opens.keys() == Set() and sdb.lostClients == Set(0))
            // RENEW of the dead clientid is never OK.
            .then(runC([ RRenew(0) ]))
            .expect(lastStatus == E_EXPIRED)
            // A retransmitted confirm of the dead clientid does not succeed.
            .then(runC([ RSetclientidConfirm({ client: 0, tok: 100 }) ]))
            .expect(lastStatus == E_STALE_CLIENTID)
            // Old open stateid -> EXPIRED.
            .then(runC([ RPutfh(1), RClose({ sid: 0, argSeq: 0, oseq: 3 }) ]))
            .expect(lastStatus == E_EXPIRED)
            // Old clientid -> EXPIRED.
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 4,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }) ]))
            .expect(lastStatus == E_EXPIRED)
            // Re-register: same owner, same verifier -> a NEW clientid.
            .then(runC([ RSetclientid({ ownerSym: 1, verfSym: 1, tok: 200 }) ]))
            .expect(lastStatus == OK and sdb.clients.keys() == Set(0, 1))
            .then(runC([ RSetclientidConfirm({ client: 1, tok: 200 }) ]))
            .expect(lastStatus == OK and sdb.clients.get(1).confirmed)
            // The recovered client can open again.
            .then(runC([ RPutrootfh,
                         ROpen({ client: 1, owner: 1, oseq: 1,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            .then(runC([ RPutfh(2), ROpenConfirm({ sid: 1, oseq: 2 }) ]))
            .expect(lastStatus == OK)
            .expect(expiredRecovered)
            // After recovery the old clientid is still dead, and the new
            // client's confirm did not purge the tombstone.
            .expect(sdb.clients.keys() == Set(0, 1))
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 5,
                                 claim: OCNull("h"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }) ]))
            .expect(lastStatus == E_EXPIRED)
            .then(runC([ RRenew(0) ]))
            .expect(lastStatus == E_EXPIRED)

    // 4.0 open-owner discipline: first open demands OPEN_CONFIRM; the
    // stateid is unusable until confirmed; wrong confirm seqid kills the
    // open; delegation never accompanies a to-be-confirmed open.
    run openConfirmTest =
        boot40
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 1,
                                 claim: OCNull("f"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK)
            .expect(asOpen(resAt(1)).needConfirm)
            .expect(match asOpen(resAt(1)).deleg { | DNone => true | _ => false })
            // Using the unconfirmed stateid -> BAD_STATEID.
            .then(runC([ RPutfh(1),
                         RRead({ sel: SelRef({ sid: 0, kind: KOpen,
                                               argSeq: 0 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            // OPEN_CONFIRM with the right owner seqid (open used 1 -> 2).
            .then(runC([ RPutfh(1), ROpenConfirm({ sid: 0, oseq: 2 }) ]))
            .expect(lastStatus == OK and not(sdb.opens.get(0).needConfirm))
            // Now I/O works, and a second OPEN by the same owner does not
            // demand confirmation.
            .then(runC([ RPutfh(1),
                         RRead({ sel: SelRef({ sid: 0, kind: KOpen,
                                               argSeq: 0 }),
                                 off: 0, len: 1 }) ]))
            .expect(lastStatus == OK)
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 3,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK and not(asOpen(resAt(1)).needConfirm))

    // RFC 7530 16.18.5: the server holds an unconfirmed OPEN until
    // OPEN_CONFIRM, an out-of-sequence OPEN, or lease expiry.  An
    // in-sequence second OPEN by the same unconfirmed owner is none of the
    // three, so the first open survives and can still be confirmed.
    run unconfirmedOwnerSecondOpenKeepsFirstTest =
        boot40
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 1,
                                 claim: OCNull("a"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and asOpen(resAt(1)).needConfirm)
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 2,
                                 claim: OCNull("b"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .expect(lastStatus == OK and sdb.opens.keys().contains(0))
            .then(runC([ RPutfh(1), ROpenConfirm({ sid: 0, oseq: 3 }) ]))
            .expect(lastStatus == OK)

    // A 4.0 CLOSE presenting a superseded stateid seqid is refused with
    // OLD_STATEID and the open survives -- and the refusal CONSUMES the
    // owner seqid: RFC 7530 9.1.7 exempts BAD_STATEID from advancing it,
    // not OLD_STATEID, so the owner's next request carries the following
    // seqid and a server that does not advance it answers that request
    // BAD_SEQID.
    run closeStaleSeqidConsumesTest =
        boot40
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 1,
                                 claim: OCNull("f"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .then(runC([ RPutfh(1), ROpenConfirm({ sid: 0, oseq: 2 }) ]))
            .expect(lastStatus == OK and sdb.opens.get(0).seq == 2)
            .then(runC([ RPutfh(1), RClose({ sid: 0, argSeq: 1, oseq: 3 }) ]))
            .expect(lastStatus == E_OLD_STATEID)
            .expect(sdb.opens.keys().contains(0))
            // Owner seqid 4, not 3: the refused CLOSE consumed 3.
            .then(runC([ RPutfh(1), RClose({ sid: 0, argSeq: 2, oseq: 4 }) ]))
            .expect(lastStatus == OK)
            .expect(not(sdb.opens.keys().contains(0)))

    run badSeqidTest =
        boot40
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 1,
                                 claim: OCNull("f"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }) ]))
            // OPEN_CONFIRM against the wrong current filehandle ->
            // BAD_STATEID (which does not consume the owner seqid).
            .then(runC([ RPutrootfh, ROpenConfirm({ sid: 0, oseq: 2 }) ]))
            .expect(lastStatus == E_BAD_STATEID)
            .then(runC([ RPutfh(1), ROpenConfirm({ sid: 0, oseq: 2 }) ]))
            .expect(lastStatus == OK)
            // Skipped owner seqid -> BAD_SEQID, and the failed op does NOT
            // consume a seqid: the next in-sequence op still works.
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 9,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == E_BAD_SEQID)
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 3,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK)
            // An error that consumes the seqid: SHARE_DENIED from a
            // deny-conflicting second owner.
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 1,
                                 claim: OCNull("f"), how: HNoCreate,
                                 access: 1, deny: 3 }) ]))
            .expect(lastStatus == E_SHARE_DENIED)
            // owner 2's next request must use seqid 2 (the SHARE_DENIED
            // consumed 1)...
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 2, oseq: 2,
                                 claim: OCNull("g"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 1, deny: 0 }) ]))
            .expect(lastStatus == OK)

    // RFC 7530 16.10.5: new_lock_owner=TRUE from a lock-owner that already
    // holds locks on the file is BAD_SEQID, even with both seqids in
    // sequence, and the refusal consumes neither: the lock-owner's next
    // request through its lock stateid still carries seqid 2.
    run lockNewOwnerWhileHoldingTest =
        boot40
            .then(runC([ RPutrootfh,
                         ROpen({ client: 0, owner: 1, oseq: 1,
                                 claim: OCNull("f"),
                                 how: HGuarded({ mode: 420 }),
                                 access: 3, deny: 0 }), RGetfh ]))
            .then(runC([ RPutfh(1), ROpenConfirm({ sid: 0, oseq: 2 }) ]))
            .then(runC([ RPutfh(1),
                         RLock({ wr: false, lo: 0, hi: 2, newOwner: true,
                                 openSid: 0, lockSid: -1, lockOwner: 6,
                                 oseq: 3, lseq: 1 }) ]))
            .expect(lastStatus == OK and sdb.locks.keys().contains(1))
            .then(runC([ RPutfh(1),
                         RLock({ wr: false, lo: 2, hi: 4, newOwner: true,
                                 openSid: 0, lockSid: -1, lockOwner: 6,
                                 oseq: 4, lseq: 2 }) ]))
            .expect(lastStatus == E_BAD_SEQID)
            .then(runC([ RPutfh(1),
                         RLock({ wr: false, lo: 2, hi: 4, newOwner: false,
                                 openSid: -1, lockSid: 1, lockOwner: 6,
                                 oseq: 0, lseq: 2 }) ]))
            .expect(lastStatus == OK)

    // 4.1-only ops inside a 4.0 compound are unknown opcodes.
    run minorGateTest =
        boot40
            .then(runC([ RExchangeId({ ownerSym: 2, verfSym: 1 }) ]))
            .expect(lastStatus == E_OP_ILLEGAL)
            .then(runC([ RPutrootfh, RGetxattr("xa") ]))
            .expect(lastStatus == E_OP_ILLEGAL)

    // TEST_STATEID is a 4.1 operation (RFC 8881 18.48).
    run testStateidMinorGateTest =
        boot40
            .then(runC([ RTestStateid([ SelAnon ]) ]))
            .expect(lastStatus == E_OP_ILLEGAL and lastResults.length() == 1)

    // --- stale and bad filehandles at 4.0 -------------------------------
    // As at 4.2: a stale handle may be refused at PUTFH or at its first
    // use, a bad one is refused at PUTFH.

    // PUTFH of a removed directory and of a removed symbolic link succeed;
    // GETATTR and GETFH behind them answer NFS4ERR_STALE.
    run staleFhDeferredTest =
        boot40
            .then(runC([ RPutrootfh,
                         RCreate({ ctype: FDir, name: "d", mode: 493,
                                   target: "" }), RGetfh ]))
            .then(runC([ RPutrootfh,
                         RCreate({ ctype: FLnk, name: "l", mode: 511,
                                   target: "t" }), RGetfh ]))
            .then(runC([ RPutrootfh, RRemove("d") ]))
            .then(runC([ RPutrootfh, RRemove("l") ]))
            .expect(lastStatus == OK and staleInos == Set(1, 2))
            .then(runC([ RPutfh(1) ]))
            .expect(lastStatus == OK and lastResults.length() == 1)
            .expect(fhAccept(resAt(0)) == Set(OK, E_STALE))
            .then(runC([ RPutfh(1), RGetattr ]))
            .expect(lastStatus == E_STALE and lastResults.length() == 2)
            .expect(statusOf(resAt(0)) == OK and
                    statusOf(resAt(1)) == E_STALE)
            .then(runC([ RPutfh(2), RGetfh ]))
            .expect(lastStatus == E_STALE and lastResults.length() == 2)
            .expect(statusOf(resAt(0)) == OK and
                    fhAccept(resAt(0)) == Set(OK, E_STALE))

    // At 4.0 too PUTFH refuses bytes that are not a filehandle: RFC 7530
    // 13.1.2.1 says a handle PUTFH accepted cannot later produce
    // NFS4ERR_BADHANDLE.  The next compound starts clean.
    run badFh40Test =
        boot40
            .then(runC([ RPutfhBad, RGetattr ]))
            .expect(lastStatus == E_BADHANDLE and lastResults.length() == 1)
            .expect(fhAccept(resAt(0)) == Set(E_BADHANDLE))
            .then(runC([ RPutrootfh, RGetattr ]))
            .expect(lastStatus == OK)

    // RESTOREFH with no saved handle: NFS4ERR_RESTOREFH alone at 4.0
    // (RFC 7530 16.29.4); 4.1 is in compoundThreadingTest.
    run restorefhNoSaved40Test =
        boot40
            .then(runC([ RPutrootfh, RRestorefh ]))
            .expect(lastStatus == E_RESTOREFH and lastResults.length() == 2)
            .expect(fhAccept(resAt(1)) == Set(E_RESTOREFH))

    run randomWalk40Test =
        init.then(120.reps(_ => all { inv, step }))

    // The same walk with lease loss enabled, so the lost-lease state
    // (tombstones, expired stateids, the orphan reap) runs under inv.
    run randomLeaseWalk40Test =
        init.then(120.reps(_ => all { inv, stepLease }))

    // The namespace walk with invalid filehandles mixed in, at 4.0, where a
    // bad handle reaches the operation behind its PUTFH too.
    run randomFilehandleWalk40Test =
        init.then(120.reps(_ => all { inv, stepFilehandle }))
}
