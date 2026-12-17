// SPDX-FileCopyrightText: 2026 The Quint Specs Authors
//
// SPDX-License-Identifier: MIT

// Quint model of an NFSv4 server (RFC 7530 / RFC 8881 / RFC 7862 /
// RFC 8276), used for model-based testing -- the NFSv4 sibling of nfs3.qnt.
//
// Every step is one COMPOUND: the transition label `lastOp` records the
// request ops, the expected per-op results and the expected compound
// status; the replay harness sends the compound to a live server and
// compares.  See DESIGN-NFS4.md for the architecture, the identity
// indirections the harness maintains (Ino -> filehandle, model stateid ->
// wire stateid, abstract change values -> consistency checks), and the
// feature-gating contract.
//
// The module is parameterized by the minor version under test and a
// FeatureMode per optional feature (see nfs4_ops.qnt); nfs4_run.qnt holds
// the concrete instances that `quint run` executes.

module nfs4 {

    import nfs4fs.* from "./nfs4_fs"
    import nfs4state.* from "./nfs4_state"
    import nfs4ops.* from "./nfs4_ops"

    // ------------------------------------------------------------------
    // Configuration
    // ------------------------------------------------------------------

    // Minor version under test: 0, 1 or 2.
    const MINOR: int

    // Optional-feature modes.  pNFS requires MINOR >= 1; xattrs and the
    // 4.2 ops require MINOR >= 2 -- an instance combining FeatMandatory
    // with a minor version that cannot carry the feature is a
    // configuration error (init downgrades the capability to false).
    const F_PNFS: FeatureMode
    const F_READ_DELEG: FeatureMode
    const F_WRITE_DELEG: FeatureMode
    const F_XATTR: FeatureMode
    const F_SPARSE: FeatureMode
    const F_COPY: FeatureMode
    const F_READ_PLUS: FeatureMode
    const F_IO_ADVISE: FeatureMode
    const F_WRITE_SAME: FeatureMode
    const F_CLONE: FeatureMode

    // Server-policy profile knobs (both choices are RFC-conformant; the
    // trace pins the assumption and the harness verifies it holds):
    //  - P_CONFLICT_DELAYS: a delegation-conflicting op returns
    //    NFS4ERR_DELAY while the recall is outstanding (vs blocking).
    //  - P_CLOSE_FREES_LOCKS: CLOSE with live byte-range locks frees them
    //    (vs NFS4ERR_LOCKS_HELD).
    //  - P_LAYOUT_WHOLE_FILE: the server keeps one whole-file layout per
    //    (client, file), so a LAYOUTRETURN of a sub-range retires all of it
    //    and LAYOUTCOMMIT ignores the committed range (vs per-range
    //    accounting).
    //  - P_ROOT_EXPORT: the cell's filesystem is the "/" export, so PUTROOTFH
    //    lands on its root and the model's ROOT is the root of the namespace
    //    served (vs a NAMED export, one entry in the server's pseudo-
    //    filesystem, with the pseudo-root above it).  The two shapes give
    //    LOOKUPP at ROOT different -- and both conformant -- answers; see
    //    Caps.rootExport and opLookupp.
    const P_CONFLICT_DELAYS: bool
    const P_CLOSE_FREES_LOCKS: bool
    const P_LAYOUT_WHOLE_FILE: bool
    const P_ROOT_EXPORT: bool

    // Known divergences the implementation under test still carries, named by
    // the consumer's config rather than forgiven by the replay harness after
    // the fact.  A harness that forgives cannot say what it forgave, and an
    // entry that outlives its fix keeps forgiving the same divergence
    // everywhere else it appears; a model that DESCRIBES produces a trace
    // whose expectation already IS the implementation's behaviour, so replay
    // is an exact match and the harness needs no registry.
    //
    // One Set constant rather than a constant per deviation: adding one then
    // costs no schema signature change, and a config names only what it
    // enables.  Every id must be declared, with its citation, in
    // quint/nfs4/corpus.schema.json before a config may switch it on.
    const DEVS: Set[str]

    pure def dev(id: str): bool = DEVS.contains(id)

    // A TOLERANCE is not a deviation: it is a place where the standard itself
    // permits several answers per call, so no boolean pins which one is right.
    // T_HOLE_TRACKING is the one nfs4 has.  The model, like memfs, reads every
    // byte below EOF as data and puts the sole hole at EOF; a backend that
    // tracks holes for real legitimately refines that -- SEEK_HOLE may find a
    // genuine hole earlier, SEEK_DATA may skip a never-written range to a
    // later offset or answer NFS4ERR_NXIO when nothing but holes remain below
    // EOF.  All of those satisfy RFC 7862 15.11.  With this on, SEEK's results
    // carry `stAccept` / `offsetAccept` / `eofAccept` sets and the harness
    // membership-tests instead of comparing for equality.
    const T_HOLE_TRACKING: bool


    // RFC 8276 leaves it to the server whether writing an extended attribute
    // advances the object's change attribute, and chimera's backends answer
    // differently (memfs and diskfs advance it, cairn does not).  With this on
    // the model stops predicting an inode's change attribute once an extended
    // attribute has been written to it, which is the only honest thing one
    // corpus replayed against every backend can say.
    const T_XATTR_CHANGE: bool

    // RFC 7530 13.2 lists BOTH NFS4ERR_EXPIRED and NFS4ERR_STALE_CLIENTID
    // for RENEW (16.28), and 9.6.3 leaves it to the server how long a client id whose
    // lease has lapsed survives -- so a late RENEW may equally be refused as a
    // stale id, refused as an expired lease, or simply succeed.  The model
    // retires a client id the moment a superseding SETCLIENTID replaces its
    // incarnation and answers NFS4ERR_STALE_CLIENTID; with this on RENEW's
    // reply carries all three conformant answers in `stAccept`.
    const T_RENEW_LAPSED: bool

    // RFC 8881 18.16 makes OPEN4_RESULT_CONFIRM meaningful only for the 4.0
    // OPEN_CONFIRM handshake; on 4.1+ the flag is inert and a server may set
    // it or not without any observable consequence.  The model predicts
    // needConfirm = false there.  With this on, OPEN's reply carries both
    // values in `needConfirmAccept` for a minor version that has no
    // OPEN_CONFIRM.  Off below 4.1, where the flag drives the handshake and
    // has to be exact.
    const T_RFLAGS_CONFIRM: bool


    // TOLERANCE: RFC 8881 18.7.3 lets a server answer NFS4ERR_INVAL for an
    // attribute combination it cannot satisfy, and the wide GETATTR asks for
    // every attribute the server advertises.  See opGetattrWide.
    const T_WIDE_ATTR_REFUSAL: bool

    // TOLERANCE: a server's pNFS role is server-wide, set by EXCHANGE_ID
    // (RFC 8881 13.1), but layouts are per file system (fs_layout_type,
    // 5.12.1, 12.6).  So a server can advertise EXCHGID4_FLAG_USE_PNFS_MDS
    // and still offer no layouts on the file system under test: LAYOUTGET
    // then MUST answer NFS4ERR_LAYOUTUNAVAILABLE (18.43.3), and a
    // GETDEVICEINFO for a device id it never issued answers NFS4ERR_NOENT
    // (15.2 lists it).  The Linux server is one: it sets the flag whenever
    // it is built with pNFS, whatever the export.  With this on, a cell whose
    // pNFS feature is unsupported accepts the flag in either state and those
    // two answers beside NFS4ERR_NOTSUPP.  Off below 4.1, which has no pNFS.
    const T_PNFS_MDS_NO_LAYOUTS: bool



    // HAZARDS: input patterns the implementation under test cannot SURVIVE.
    //
    // The fifth knob kind, and the only one that changes what the corpus
    // CONTAINS rather than what it predicts.  A feature says what the server
    // offers, a policy which legal behaviour it chose, a tolerance which
    // answers are all conformant, a deviation what it does wrong -- and every
    // one of those still produces a reply the model can state.  A hazard is
    // the case where there is no reply to state because the server dies, so
    // the only thing the model can do is not send the pattern.
    //
    // Declared, cited and measured in the family schema like any other id,
    // gated by tools/devliveness.py like any other id -- a hazard the corpus
    // never reaches is DEAD and fails the build, so it cannot outlive the fix
    // upstream.  And CLEARED IN THE STRICT TWIN, like DEVS: the extended tier
    // goes on generating the pattern, so the crash stays measured even while
    // the gating tier steers around it.
    const HAZARDS: Set[str]

    pure def haz(id: str): bool = HAZARDS.contains(id)

    // ------------------------------------------------------------------
    // Bounded universes
    // ------------------------------------------------------------------

    pure val NAMES = Set("a", "b", "c", "d")
    // Hostile component names: abstract sentinels the harness materializes
    // into bytes a JSON trace cannot carry (embedded NUL, invalid UTF-8, 256
    // chars) -- see v4_expand_name in nfs4_mbt_replay.c and nameStatus in
    // nfs4_ops.qnt.  Every op that names a component runs chimera's
    // validator, and the corpus had never driven it off its success path.
    pure val BAD_NAMES = Set("NEMPTY", "NLONG", "NDOT", "NDOTDOT",
                             "NSLASH", "NNUL",
                             // one per reject branch of the UTF-8 validator
                             "NUTF8", "NUTF8B", "NUTF8C", "NUSUR", "NUNCH",
                             "NU4OV", "NU4HI", "NUF5", "NUTRUNC", "NUBADC",
                             // multi-character: valid prefix, malformed tail
                             "NUMIXB", "NUMIXT", "NUMIXS")
    // Valid multi-byte UTF-8 component names.  These are legal and behave
    // like any other name -- the point is the validator's ACCEPT paths for
    // 2-, 3- and 4-byte sequences (and the U+0800 / U+D7FF / U+10FFFF
    // boundaries), which every name the model generated before this was pure
    // ASCII and therefore skipped.  Kept out of NAMES so the ordinary
    // namespace stays small and collisions stay frequent; they enter the
    // namespace only through nsUtf8Name.
    pure val UTF8_NAMES = Set("NU2", "NU3", "NU4", "NU3E", "NU3S", "NU4M",
                              // multi-character: mixed widths in one name,
                              // and a repeated 2-byte character, so the
                              // validator's loop actually iterates
                              "NUMIX", "NUREP")
    // 0644, 0755, 0600, 0700, 0777.  Plain permission bits only: the
    // set-user-ID / set-group-ID / sticky bits are deliberately excluded
    // because the model does not pin whether a backend preserves them, and a
    // mismatch there would be a backend question rather than a protocol one.
    pure val MODES = Set(420, 493, 384, 448, 511)
    // Every NFSv4 object type the model can name.  CREATE draws from this set
    // directly: NF4REG is not creatable through CREATE and must draw
    // NFS4ERR_BADTYPE (RFC 7530 16.4.4), which is a modeled answer, not a
    // malformed request.
    pure val FTYPES = Set(FReg, FDir, FLnk, FFifo, FSock, FBlk, FChr)
    pure val MAX_OBJECTS = 12
    pure val MAX_BLOCKS = 6
    // Symbol 0 is reserved for holes/zeroes; see nfs4_fs.qnt.
    pure val BLOCK_SYMS = 1.to(3)

    // io_advise_type4 bit numbers (RFC 7862 15.5): NORMAL, SEQUENTIAL,
    // RANDOM, WILLNEED, DONTNEED.  Advisory, so the value only has to be a
    // legal hint -- the server may honor none of them.
    pure val IO_ADVISE_HINTS = Set(1, 2, 3, 4, 5)
    pure val STABLE_LEVELS = Set(0, 1, 2)   // UNSTABLE4/DATA_SYNC4/FILE_SYNC4
    pure val ACCESS_MASKS = Set(1, 32, 63)
    // Byte-range lock space [0, LOCK_BYTES); a lock reaching LOCK_BYTES is
    // sent as a to-EOF lock by the harness.
    pure val LOCK_BYTES = 8
    // Client-owner symbols (two model clients -- conflicts between clients
    // are where most NFSv4 semantics live), per-client open-owner and
    // lock-owner symbols, boot/exclusive-create verifiers.
    pure val CLIENT_OWNERS = Set(1, 2)
    pure val OPEN_OWNERS = Set(1, 2)
    pure val LOCK_OWNERS = Set(6, 7)
    pure val VERFS = Set(1, 2)
    pure val XATTR_NAMES = Set("xa", "xb")
    pure val XATTR_SYMS = 1.to(3)

    // ------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------

    type Label =
        | LInit({ minor: int, caps: Caps })
        // `tag` is the compound's identity (an int the harness formats as
        // "t<N>").  `tagName` overrides the wire tag with a sentinel the
        // harness materializes -- "" means use the default.
        | LCompound({ tag: int, tagName: str, ops: List[OpReq], status: int,
                      results: List[OpRes] })
        // Environment event, not a compound: the server cancels this
        // client's lease and releases its state.  The harness must make the
        // real server do the same before the next compound.
        | LLeaseLost({ client: int })

    var fs: Fs
    var sdb: StateDB
    var caps: Caps
    var tag: int
    /// The compound just sent, so that a retransmit can be exactly that
    /// compound again: the same operations, the same slot and sequence id, and
    /// the same request identity.  A request built afresh that happened to
    /// look similar would not be a retransmit and a replier is right to treat
    /// it as new.
    var prev: { valid: bool, tag: int, ops: List[OpReq] }
    var lastOp: Label
    // Which deviations shaped the step just taken.  This is what makes a
    // deviation falsifiable: tools/devliveness.py fails the build when a
    // config enables one that no trace in its corpus ever records here, so a
    // deviation that has been fixed cannot sit on quietly forgiving the same
    // divergence somewhere else.
    var devHits: Set[str]

    // Open stateids an IO_ADVISE has been sent against.  Generation-side
    // bookkeeping for the G4-close-after-io-advise-segv hazard and nothing
    // else: the protocol model has no reason to care, so this stays out of
    // StateDB.
    var advisedOpens: Set[Sid]

    action init = {
        nondet cPnfs = oneOf(capChoices(F_PNFS))
        nondet cRd = oneOf(capChoices(F_READ_DELEG))
        nondet cWd = oneOf(capChoices(F_WRITE_DELEG))
        nondet cXa = oneOf(capChoices(F_XATTR))
        nondet cSp = oneOf(capChoices(F_SPARSE))
        nondet cCp = oneOf(capChoices(F_COPY))
        // Resolved deterministically rather than drawn.  A nondet draw here
        // would consume from the same random stream the step actions use, so
        // adding one regenerates EVERY existing trace in the corpus for every
        // instance and flavor -- a corpus-wide churn that buries whatever the
        // new operations actually change.  The instances that feed the ctest
        // corpus pin these FeatMandatory or FeatOff, so there is no profile
        // to explore; FeatIfAdvertised resolves to "unsupported", which the
        // harness reconciles against the live advertisement as usual.
        val cRp = F_READ_PLUS == FeatMandatory
        val cIa = F_IO_ADVISE == FeatMandatory
        val cWs = F_WRITE_SAME == FeatMandatory
        val cCl = F_CLONE == FeatMandatory
        val c: Caps = {
            pnfs: cPnfs and MINOR >= 1,
            readDeleg: cRd,
            writeDeleg: cWd,
            xattr: cXa and MINOR >= 2,
            sparse: cSp and MINOR >= 2,
            copy: cCp and MINOR >= 2,
            readPlus: cRp and MINOR >= 2,
            ioAdvise: cIa and MINOR >= 2,
            writeSame: cWs and MINOR >= 2,
            clone: cCl and MINOR >= 2,
            conflictDelays: P_CONFLICT_DELAYS,
            closeFreesLocks: P_CLOSE_FREES_LOCKS,
            layoutWholeFile: P_LAYOUT_WHOLE_FILE,
            rootExport: P_ROOT_EXPORT,
            // Threaded through Caps rather than passed beside it: every
            // evaluation step already carries Caps, so a deviating branch can
            // ask `hasDev(a, "...")` wherever the divergence actually is
            // without a new parameter on forty functions.
            devs: DEVS,
            tolHoleTracking: T_HOLE_TRACKING,
            tolXattrChange: T_XATTR_CHANGE,
            tolRenewLapsed: T_RENEW_LAPSED,
            tolRflagsConfirm: T_RFLAGS_CONFIRM and MINOR >= 1,
            tolWideAttrRefusal: T_WIDE_ATTR_REFUSAL,
            tolPnfsMdsNoLayouts: T_PNFS_MDS_NO_LAYOUTS and MINOR >= 1
        }
        all {
            // ref: in-memory share roots are 0777; the root mode is not
            // asserted by the harness (backend-specific).
            fs' = fsInit(511),
            sdb' = sdbInit,
            caps' = c,
            tag' = 1,
            prev' = { valid: false, tag: 0, ops: [] },
            // The harness reads the assumed capability profile from this
            // label and reconciles it against the live advertisement
            // before replaying step 1 (skip on mismatch unless the
            // feature is FeatMandatory -- then mismatch is a failure).
            lastOp' = LInit({ minor: MINOR, caps: c }),
            devHits' = Set(),
            advisedOpens' = Set(),
        }
    }

    // ------------------------------------------------------------------
    // Generator plumbing
    // ------------------------------------------------------------------

    // The one transition shape: evaluate a compound, record the label.
    // The open stateids a compound aimed an IO_ADVISE at.  Only KOpen counts:
    // an anonymous IO_ADVISE names no state and cannot be the one the CLOSE
    // later trips over.
    pure def advisedIn(ops: List[OpReq]): Set[Sid] =
        ops.foldl(Set(), (acc, o) =>
            match o {
                | RIoAdvise(x) =>
                    match x.sel {
                        | SelRef(r) => if (r.kind == KOpen) acc.union(Set(r.sid))
                                       else acc
                        | _ => acc
                    }
                | _ => acc
            })

    // G4-close-after-io-advise-segv: an open stateid this trace has already
    // aimed an IO_ADVISE at must not be CLOSEd -- see the hazard's entry in
    // the schema.  Recorded as a hit whenever the state the fence exists for
    // has actually been reached, so devliveness can tell a live fence from one
    // whose bug was fixed upstream.
    def fencedOpens: Set[Sid] =
        if (haz("G4-close-after-io-advise-segv")) advisedOpens else Set()

    def fenceHit: Set[str] =
        if (fencedOpens.intersect(usableOpens).size() > 0)
            Set("G4-close-after-io-advise-segv") else Set()

    action runC(ops: List[OpReq]): bool = {
        val out = evalCompound(fs, sdb, MINOR, caps, tag, ops)
        all {
            fs' = out.fs2,
            sdb' = out.sdb2,
            caps' = caps,
            tag' = tag + 1,
            prev' = { valid: true, tag: tag, ops: ops },
            lastOp' = LCompound({ tag: tag, tagName: "", ops: ops,
                                  status: out.status,
                                  results: out.results }),
            devHits' = out.devHits.union(fenceHit),
            advisedOpens' = advisedOpens.union(advisedIn(ops)),
        }
    }

    // The COMPOUND tag (RFC 7530 16.2.3 / RFC 8881 16.2.3) is a utf8str_cs
    // that chimera validates *before any operation runs*: a malformed tag is
    // NFS4ERR_INVAL with an EMPTY result array (nfs4_proc_compound.c), a
    // compound shape the model had no way to express.  Nothing executes, so
    // no filesystem or state changes -- and, importantly, no SEQUENCE slot
    // advances, which is why these compounds carry no SEQUENCE at all.
    //
    // The tag is checked against the UTF-8 rules only, not the component-name
    // rules: "." or a 256-byte tag is a perfectly legal tag, and a zero-length
    // tag skips validation entirely (chimera guards on `args->tag.len &&`).
    // A well-formed tag -- including multi-byte -- is accepted and the
    // compound runs normally, which is what reaches the validator's accept
    // paths.
    pure def tagUtf8Bad(t: str): bool =
        t == "NUTF8" or t == "NUTF8B" or t == "NUTF8C" or t == "NUSUR" or
        t == "NUNCH" or t == "NU4OV" or t == "NU4HI" or t == "NUF5" or
        t == "NUTRUNC" or t == "NUBADC" or t == "NUMIXB" or
        t == "NUMIXT" or t == "NUMIXS"

    // S4-compound-tag-unvalidated: RFC 8881 2.2 leaves the COMPOUND tag an
    // opaque utf8str_cs the server need not police, and neither NFS-Ganesha
    // nor the Linux server rejects a malformed one -- the compound runs and
    // its result array is the ordinary one.  With the deviation on the model
    // stops rejecting the tag, so the whole compound (and every later step
    // that depends on what it did) stays in step with the server instead of
    // parting at the first tagged compound.
    //
    // G4-compound-tag-length-limit: the opposite direction, and independent of
    // the above -- RFC 8881 2.2 sets NO maximum tag length, but ganesha caps
    // the tag below 256 bytes and answers NFS4ERR_INVAL for the whole
    // compound.  (The Linux server rejects the same message at the RPC layer
    // with GARBAGE_ARGS, which never reaches a COMPOUND status at all and so
    // is not something the model can state.)
    pure def tagStatus(t: str): int =
        if (t == "NLONG" and dev("G4-compound-tag-length-limit")) E_INVAL
        else if (tagUtf8Bad(t) and not(dev("S4-compound-tag-unvalidated"))) E_INVAL
        else OK

    pure def tagDevs(t: str): Set[str] =
        (if (tagUtf8Bad(t) and dev("S4-compound-tag-unvalidated"))
             Set("S4-compound-tag-unvalidated") else Set())
        .union(if (t == "NLONG" and dev("G4-compound-tag-length-limit"))
                   Set("G4-compound-tag-length-limit") else Set())

    // Tagged compounds are not recorded for retransmission: replayPrev
    // rebuilds the request with an empty tag name, so only untagged compounds
    // are eligible, and a tagged one in between invalidates the record rather
    // than leaving `prev` pointing at a compound that is no longer the
    // previous one on the wire.
    action runTagged(t: str, ops: List[OpReq]): bool =
        if (tagStatus(t) != OK)
            all {
                fs' = fs,
                sdb' = sdb,
                caps' = caps,
                tag' = tag + 1,
                prev' = { valid: false, tag: 0, ops: [] },
                lastOp' = LCompound({ tag: tag, tagName: t, ops: ops,
                                      status: E_INVAL, results: [] }),
                devHits' = tagDevs(t).union(fenceHit),
                advisedOpens' = advisedOpens.union(advisedIn(ops)),
            }
        else {
            val out = evalCompound(fs, sdb, MINOR, caps, tag, ops)
            all {
                fs' = out.fs2,
                sdb' = out.sdb2,
                caps' = caps,
                tag' = tag + 1,
                prev' = { valid: false, tag: 0, ops: [] },
                lastOp' = LCompound({ tag: tag, tagName: t, ops: ops,
                                      status: out.status,
                                      results: out.results }),
                devHits' = out.devHits.union(tagDevs(t)).union(fenceHit),
                advisedOpens' = advisedOpens.union(advisedIn(ops)),
            }
        }

    /**
     * Send the previous compound again, unchanged.
     *
     * This is the only way to reach the session reply cache, and until there
     * was a step for it the cache was specified and never exercised: every
     * other step takes the slot's next sequence id, so no two requests ever
     * shared one.  RFC 8881 Section 2.10.6.2 is what a client is allowed to do
     * here -- retry after losing a connection -- and Section 2.10.6.1 is what
     * the replier must then do: recognise the sequence id as the one already
     * recorded on the slot and answer from the cache without executing.
     *
     * The request identity is `prev.tag` and not a fresh one, because this is
     * the same request.  The model's evaluation of it is what predicts the
     * replay; the harness compares the server's reply against the one it
     * recorded for the original, which is the property that matters and is not
     * something the model can state for it.
     */
    action replayPrev: bool = all {
        prev.valid,
        MINOR > 0,
        {
            val out = evalCompound(fs, sdb, MINOR, caps, prev.tag, prev.ops)
            all {
                fs' = out.fs2,
                sdb' = out.sdb2,
                caps' = caps,
                tag' = tag,
                prev' = prev,
                lastOp' = LCompound({ tag: prev.tag, tagName: "",
                                      ops: prev.ops,
                                      status: out.status,
                                      results: out.results }),
                devHits' = out.devHits.union(fenceHit),
                // A retransmission replays prev.ops; anything it advised was
                // advised the first time round.
                advisedOpens' = advisedOpens,
            }
        },
    }

    // Newest session of a client; -1 if none.
    def sessOf(c: ClientId): SessId =
        sdb.sessions.keys().filter(s => sdb.sessions.get(s).client == c)
            .fold(-1, (acc, s) => imax(acc, s))

    // Clients whose state machinery is usable: 4.0 needs a confirmed
    // clientid, 4.1+ additionally a session.
    def readyClients: Set[ClientId] =
        sdb.clients.keys().filter(c =>
            sdb.clients.get(c).confirmed and (MINOR == 0 or sessOf(c) != -1) and
            // A lease-lost tombstone gets no new state from the generator.
            // nsRenew still draws from every client, so the walk does RENEW
            // tombstones, which keeps opRenew's lease-lost gate reachable;
            // expiredClientRecoverTest pins what the old clientid answers.
            not(sdb.lostClients.contains(c)))

    // SEQUENCE prefix for a 4.1+ compound: slot 0, next slot seqid.
    // (List(..) rather than a [..] literal: a bracket after a val binding
    // would parse as list indexing.)
    def withSess(c: ClientId, body: List[OpReq]): List[OpReq] =
        if (MINOR == 0) body
        else List(RSequence({ sess: sessOf(c), slot: 0,
                              seq: sdb.sessions.get(sessOf(c)).slots[0].seq + 1,
                              cacheThis: true })).concat(body)

    // 4.0 owner-seqid arguments (ignored by the evaluator for 4.1+).
    def oseqFor(c: ClientId, owner: int): int =
        if (sdb.oo40.keys().contains((c, owner)))
            sdb.oo40.get((c, owner)).seqid + 1
        else 1

    def lseqFor(c: ClientId, owner: int): int =
        if (sdb.lo40.keys().contains((c, owner)))
            sdb.lo40.get((c, owner)).seqid + 1
        else 1

    def dirs = fsDirs(fs)
    def files = fsFiles(fs)
    def symlinks = fsSymlinks(fs)
    def liveInos = fs.inodes.keys()

    // Live objects of type `t`, or the whole namespace when the type is
    // currently unrepresented (so a draw is never made from an empty set).
    def ofTypeOr(t: Ftype): Set[Ino] = {
        val s = liveInos.filter(i => fs.inodes.get(i).ftype == t)
        if (s.size() > 0) s else liveInos
    }

    // Target draw for a type-gated op.  Three draws in four hand the op the
    // object type it likes, so the deep behavior behind the gate -- block
    // maps, share state, lock ranges, cinfo -- is not starved; the fourth
    // hands it an object of the separately drawn TYPE, so the evaluator's
    // type gates (dataTypeGate, opSetattr's non-regular size gate,
    // opReadlink's non-symlink arms, the parent-must-be-a-directory gates in
    // fsRemove/fsRename/fsLink/openResolve) are reached by the walk instead
    // of being unreachable code.  Drawing the TYPE first and the object
    // second is deliberate: a uniform draw over liveInos would hit the
    // specials only at population frequency (one block device among eight
    // regular files), which is exactly the starvation this closes.
    def wide(typed: Set[Ino], m: int, t: Ftype): Set[Ino] =
        if (m == 0 or typed.size() == 0) ofTypeOr(t) else typed

    // Files delegated to a client other than `cid`.  Mutating such a file
    // through SETATTR/WRITE/LINK/xattr/sparse ops is EXCLUDED from
    // generation: the reference implementation recalls but COMPLETES those
    // ops (empirically probed), a state-mutating divergence from the
    // RFC's recall-then-DELAY discipline (DEVIATIONS-NFS4.md D4-12), so
    // the model neither predicts nor randomly exercises it.  OPEN and
    // REMOVE/RENAME conflicts follow the DELAY discipline and stay in
    // generation -- they are the delegation-break workload.
    def delegOther(f: Ino, cid: ClientId): bool =
        sdb.delegs.keys().exists(s => {
            val d = sdb.delegs.get(s)
            d.file == f and d.client != cid
        })

    // Files delegated to `cid` itself.  A client's own REMOVE/RENAME of
    // a file it holds a delegation on triggers a recall of its OWN
    // delegation and an unresolvable NFS4ERR_DELAY in the reference
    // implementation (the
    // namespace-op lease-conflict path does not recognize the requester
    // as the holder, unlike the OPEN path -- DEVIATIONS-NFS4.md D4-13),
    // so generation diverts those; the OPEN-path self-exemption is
    // empirically pinned.
    def delegSelf(f: Ino, cid: ClientId): bool =
        sdb.delegs.keys().exists(s => {
            val d = sdb.delegs.get(s)
            d.file == f and d.client == cid
        })

    // Same, write delegations only (reads conflict only with those).
    def delegOtherWrite(f: Ino, cid: ClientId): bool =
        sdb.delegs.keys().exists(s => {
            val d = sdb.delegs.get(s)
            d.file == f and d.client != cid and d.isWrite
        })

    // (dir, name) pairs currently naming inode f (for OPEN upgrades and
    // open-over-existing coverage).
    def namePairsOf(f: Ino): Set[{ d: Ino, n: Name }] =
        dirs.fold(Set(), (acc, d) =>
            acc.union(fs.inodes.get(d).ents.keys()
                .filter(n => fs.inodes.get(d).ents.get(n) == f)
                .map(n => { d: d, n: n })))

    // A client the generator can still drive: 4.1+ needs a live session
    // (DESTROY_SESSION may strand state until a new session is created --
    // legal server state, but such state can't be exercised meanwhile).
    def clientUsable(c: ClientId): bool =
        MINOR == 0 or sessOf(c) != -1

    // CLONE pairs: a source open and a destination open held by ONE client
    // on DISTINCT files, the source readable and the destination writable.
    // Having such a pair lets the walk draw a CLONE with real open state on
    // both ends (CLONE also accepts the special stateids, see cloneRange
    // below) -- drawing two opens at random almost never satisfies it.
    def clonePairs: Set[{ src: Sid, dst: Sid }] =
        usableOpens.fold(Set(), (acc, sp) => {
            val so = sdb.opens.get(sp)
            if (not(bitsOverlap(so.access, 1))) acc
            else acc.union(usableOpens.fold(Set(), (a2, dp) => {
                val dofs = sdb.opens.get(dp)
                if (bitsOverlap(dofs.access, 2) and
                    dofs.client == so.client and
                    dofs.file != so.file)
                    a2.union(Set({ src: sp, dst: dp }))
                else a2
            }))
        })

    // Opens usable for I/O: 4.0 unconfirmed opens and stranded-client
    // opens are excluded from generation.
    def usableOpens: Set[Sid] =
        sdb.opens.keys().filter(s =>
            not(sdb.opens.get(s).needConfirm) and
            clientUsable(sdb.opens.get(s).client))

    def usableLocks: Set[Sid] =
        sdb.locks.keys().filter(s => clientUsable(sdb.locks.get(s).client))

    def usableDelegs: Set[Sid] =
        sdb.delegs.keys().filter(s => clientUsable(sdb.delegs.get(s).client))

    // Layouts do not pin their file (see pinnedInos), so one can outlive the
    // inode it describes.  Such a layout is unusable for generation: reaching
    // it means a PUTFH of a removed ino that a layout still names, and
    // whether that filehandle is stale is the server's choice -- one that
    // reaped the file at its last close refuses it, one that counts the
    // layout as a reference to the file still serves it -- so the generator
    // must not present one (staleInos leaves those inodes out too).  A layout
    // on a file that is still open but has lost its last link is held back too:
    // RFC 8881 12.5.5 lets a server recall it at the REMOVE, at the last close
    // or never (layoutUncertain), and those choices leave different layout
    // state behind.  Nothing is held back because some server gets it wrong.
    def usableLayouts: Set[Sid] =
        sdb.layouts.keys().filter(s =>
            clientUsable(sdb.layouts.get(s).client) and
            not(layoutUncertain(fs, sdb, s)))

    // Inodes whose filehandle every server must refuse as stale: the object
    // was removed and reaped (fs.removed; nextIno never hands a number out
    // twice, so a removed ino stays removed), and no layout still names it.
    // An unlinked file that is still open or delegated is not here at all --
    // it is live until its last pin goes (pinnedInos) -- and one a layout
    // names is left out because servers differ on it (usableLayouts).
    def staleInos: Set[Ino] =
        fs.removed.exclude(
            sdb.layouts.keys().map(s => sdb.layouts.get(s).file))

    // Opens a LAYOUTGET may be issued through: not one on a file with no
    // links left, for the reason usableLayouts gives (see opLayoutget).
    def layoutgetOpens: Set[Sid] =
        usableOpens.filter(s => fsGet(fs, sdb.opens.get(s).file).nlink > 0)

    // Inodes a LINK may take as its source.  Where pNFS is on, not one with no
    // links left: a LINK back would make its uncertain layouts certain again
    // (layoutUncertain reads the link count), and the generator must not
    // present an op whose answer depends on one.  Without pNFS no layout
    // exists, and every live inode stays a candidate.
    def linkSources: Set[Ino] =
        if (caps.pnfs) liveInos.filter(i => fs.inodes.get(i).nlink > 0)
        else liveInos

    // Clients DESTROY_CLIENTID may be issued for: not one that is busy only
    // through uncertain layouts, where a server that kept them and one that
    // dropped them answer differently (destroyClientidUncertain).
    def destroyableClients: Set[ClientId] =
        sdb.clients.keys().filter(c => not(destroyClientidUncertain(fs, sdb, c)))

    def openSel(s: Sid): SidSel =
        SelRef({ sid: s, kind: KOpen, argSeq: 0 })

    def lockSel(s: Sid): SidSel =
        SelRef({ sid: s, kind: KLock, argSeq: 0 })

    def delegSel(s: Sid): SidSel =
        SelRef({ sid: s, kind: KDeleg, argSeq: 0 })

    // The stateid an I/O-class op is sent through, with the client it
    // belongs to (-1 for the anonymous stateid, which any ready client may
    // send).
    type IoVia = { sel: SidSel, cid: ClientId }

    // The largest of a set of stateids, -1 for none: the "newest" one, which
    // is what the I/O draw has always picked among a file's opens.
    pure def newestSid(ss: Set[Sid]): Sid =
        ss.fold(-1, (acc, s) => imax(acc, s))

    // The stateids an I/O-class op on file f may be sent through: the
    // anonymous stateid, plus the file's newest usable open, lock and
    // delegation stateid, each paired with the client that owns it.  The
    // lock stateid is what a Linux client sends while a process holds a
    // POSIX lock on the file (nfs4_select_rw_stateid() prefers it to the
    // open stateid), and the delegation stateid is what it falls back to
    // when it holds a delegation and no lock.  A kind the file has no state
    // of contributes nothing, so a file with no state keeps drawing the
    // anonymous stateid and a file with only an open keeps the even
    // anonymous/open split the draw had before locks and delegations
    // joined it.
    def ioVias(f: Ino): Set[IoVia] = {
        val o = newestSid(usableOpens.filter(s => sdb.opens.get(s).file == f))
        val l = newestSid(usableLocks.filter(s => sdb.locks.get(s).file == f))
        val d = newestSid(usableDelegs.filter(s => sdb.delegs.get(s).file == f))
        Set({ sel: SelAnon, cid: -1 })
            .union(if (o == -1) Set() else
                   Set({ sel: openSel(o), cid: sdb.opens.get(o).client }))
            .union(if (l == -1) Set() else
                   Set({ sel: lockSel(l), cid: sdb.locks.get(l).client }))
            .union(if (d == -1) Set() else
                   Set({ sel: delegSel(d), cid: sdb.delegs.get(d).client }))
    }

    // Files a usable client currently holds a delegation on, plus who
    // holds each, and the ready clients that could break it (any ready
    // client other than the holder).  These drive the deleg-break
    // actions below, which deterministically construct the
    // A-holds / B-breaks conflict the random walk almost never hits on
    // its own (both clients must target the exact same file while a
    // delegation is live).
    def delegatedFiles: Set[Ino] =
        usableDelegs.map(s => sdb.delegs.get(s).file)

    def holderOf(f: Ino): ClientId =
        usableDelegs.fold(-1, (acc, s) =>
            if (sdb.delegs.get(s).file == f) sdb.delegs.get(s).client
            else acc)

    def breakersOf(f: Ino): Set[ClientId] =
        readyClients.filter(c => c != holderOf(f))

    def breakableDelegs: Set[Ino] =
        delegatedFiles.filter(f => breakersOf(f).size() > 0)

    // ------------------------------------------------------------------
    // Client bootstrap
    // ------------------------------------------------------------------

    action setupSetclientid = all {
        MINOR == 0,
        {
            nondet ow = oneOf(CLIENT_OWNERS)
            nondet vf = oneOf(VERFS)
            // The confirm token must be fresh per request; the step tag is.
            runC([ RSetclientid({ ownerSym: ow, verfSym: vf, tok: tag }) ])
        },
    }

    action setupSetclientidConfirm = all {
        MINOR == 0,
        sdb.clients.keys().exists(c => not(sdb.clients.get(c).confirmed)),
        {
            nondet c = oneOf(sdb.clients.keys().filter(c =>
                not(sdb.clients.get(c).confirmed)))
            runC([ RSetclientidConfirm({ client: c,
                                         tok: sdb.clients.get(c).confirmTok }) ])
        },
    }

    action setupExchangeId = all {
        MINOR >= 1,
        {
            nondet ow = oneOf(CLIENT_OWNERS)
            nondet vf = oneOf(VERFS)
            runC([ RExchangeId({ ownerSym: ow, verfSym: vf }) ])
        },
    }

    action setupCreateSession = all {
        MINOR >= 1,
        sdb.clients.keys().size() > 0,
        {
            nondet c = oneOf(sdb.clients.keys())
            runC([ RCreateSession({ client: c,
                                    csaSeq: sdb.clients.get(c).csSeq,
                                    backChan: true }) ])
        },
    }

    action reclaimComplete = all {
        MINOR >= 1,
        readyClients.exists(c => not(sdb.clients.get(c).reclaimDone)),
        {
            nondet c = oneOf(readyClients.filter(c =>
                not(sdb.clients.get(c).reclaimDone)))
            runC(withSess(c, [ RReclaimComplete ]))
        },
    }

    // 4.1+: until a client sends its global RECLAIM_COMPLETE, every
    // lock-obtaining op is NFS4ERR_GRACE (RFC 8881 18.51.3 -- the gate at
    // the top of opOpen).  A flavor that never generates one therefore
    // emits a trace of nothing but GRACE, and every OPEN/LOCK/CLOSE and
    // stateid-I/O behavior it was written to cover is vacuous.  So the
    // flavors are reclaim-first: while a ready client still owes its
    // reclaim, that is nearly the only thing generated.  MINOR == 0 has no
    // grace window, so this is false there and the wrapper is inert.
    def reclaimPending: bool =
        MINOR >= 1 and
        readyClients.exists(c => not(sdb.clients.get(c).reclaimDone))

    // Negative (4.1+): a non-reclaim OPEN before the client's global
    // RECLAIM_COMPLETE -> NFS4ERR_GRACE, no state touched (RFC 8881
    // 18.51.3).  Reachable only from inside the reclaim window, which the
    // reclaim-first wrapper otherwise closes immediately.
    action openBeforeReclaim = all {
        MINOR >= 1,
        readyClients.exists(c => not(sdb.clients.get(c).reclaimDone)),
        {
            nondet c = oneOf(readyClients.filter(c =>
                not(sdb.clients.get(c).reclaimDone)))
            nondet ow = oneOf(OPEN_OWNERS)
            nondet d = oneOf(dirs)
            nondet n = oneOf(NAMES)
            runC(withSess(c,
                [ RPutfh(d),
                  ROpen({ client: c, owner: ow, oseq: oseqFor(c, ow),
                          claim: OCNull(n), how: HNoCreate,
                          access: 1, deny: 0 }) ]))
        },
    }

    // Negative (4.1+): a second RECLAIM_COMPLETE from a client that has
    // already reclaimed -> NFS4ERR_COMPLETE_ALREADY (RFC 8881 18.51.3).
    // reclaimComplete filters those clients out, so opReclaimComplete's
    // COMPLETE_ALREADY arm is unreachable in generation without this.
    action reclaimAgain = all {
        MINOR >= 1,
        readyClients.exists(c => sdb.clients.get(c).reclaimDone),
        {
            nondet c = oneOf(readyClients.filter(c =>
                sdb.clients.get(c).reclaimDone))
            runC(withSess(c, [ RReclaimComplete ]))
        },
    }

    // Inside the grace window the generator sends the RECLAIM_COMPLETE,
    // but takes the chance to probe the gate itself first: an OPEN inside
    // the window MUST be NFS4ERR_GRACE.  The 3:1 weighting keeps the
    // window ~1.3 extra steps wide per client rather than the ~27 steps a
    // flat draw over the whole flavor would cost.
    action reclaimFirst = any {
        reclaimComplete, reclaimComplete, reclaimComplete,
        openBeforeReclaim,
    }

    // Negative: SEQUENCE with a skipped slot seqid -> NFS4ERR_SEQ_MISORDERED
    // (state must be untouched, RFC 8881 2.10.6.1).
    action seqMisordered = all {
        MINOR >= 1,
        readyClients.size() > 0,
        {
            nondet c = oneOf(readyClients)
            val s = sessOf(c)
            val slot = sdb.sessions.get(s).slots[0]
            runC([ RSequence({ sess: s, slot: 0, seq: slot.seq + 2,
                               cacheThis: true }),
                   RPutrootfh ])
        },
    }

    action destroySession = all {
        MINOR >= 1,
        sdb.sessions.keys().size() > 0,
        {
            nondet s = oneOf(sdb.sessions.keys())
            runC([ RDestroySession(s) ])
        },
    }

    // DESTROY_CLIENTID: CLIENTID_BUSY while sessions/state exist, OK on a
    // bare client record.  A client busy only through uncertain layouts is
    // left out (destroyableClients).
    action destroyClientid = all {
        MINOR >= 1,
        destroyableClients.size() > 0,
        {
            nondet c = oneOf(destroyableClients)
            runC([ RDestroyClientid(c) ])
        },
    }

    // ------------------------------------------------------------------
    // Namespace / attribute compounds (need a ready client only for the
    // 4.1 SEQUENCE prefix)
    // ------------------------------------------------------------------

    def genReady: bool = MINOR == 0 or readyClients.size() > 0

    def anyReady: ClientId =
        if (MINOR == 0) -1
        else readyClients.fold(-1, (acc, c) => imax(acc, c))

    action nsLookup = all {
        genReady,
        {
            nondet d = oneOf(liveInos)
            nondet n = oneOf(NAMES)
            runC(withSess(anyReady, [ RPutfh(d), RLookup(n), RGetfh ]))
        },
    }

    action nsLookupp = all {
        genReady,
        {
            nondet d = oneOf(liveInos)
            runC(withSess(anyReady, [ RPutfh(d), RLookupp, RGetfh ]))
        },
    }

    action nsGetattr = all {
        genReady,
        {
            nondet o = oneOf(liveInos)
            runC(withSess(anyReady, [ RPutfh(o), RGetattr ]))
        },
    }

    action nsAccess = all {
        genReady,
        {
            nondet o = oneOf(liveInos)
            nondet m = oneOf(ACCESS_MASKS)
            runC(withSess(anyReady, [ RPutfh(o), RAccess(m) ]))
        },
    }

    action nsReaddir = all {
        genReady,
        {
            nondet o = oneOf(liveInos)
            runC(withSess(anyReady, [ RPutfh(o), RReaddir ]))
        },
    }

    // READLINK against any object type: symlink -> OK, directory -> ISDIR,
    // any other type -> INVAL (RFC 7530 16.25.4/.5, R-CORE-86).  The
    // symlinks-must-exist guard is gone: the non-symlink arms are the point.
    action nsReadlink = all {
        genReady,
        {
            nondet m = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet l = oneOf(wide(symlinks, m, wt))
            runC(withSess(anyReady, [ RPutfh(l), RReadlink ]))
        },
    }

    // RENEW (RFC 7530 16.28): explicit 4.0 lease renewal; 4.1+ renews
    // implicitly through SEQUENCE, so the op answers NFS4ERR_NOTSUPP there.
    // Both arms were modeled and neither was ever generated, which is why
    // chimera's whole renew path sat unexercised.  Drawing the *argument*
    // clientid from every record (not just the confirmed ones) also reaches
    // the NFS4ERR_STALE_CLIENTID arm, while the SEQUENCE prefix -- when there
    // is one -- rides on a ready client as usual.
    // 4.0 only: RENEW (op 30) was *removed* in NFSv4.1, so a 4.1+ server
    // answers with a resop of OP_ILLEGAL rather than a RENEW result -- a wire
    // shape the harness has no decoder for.  Generating it there aborts the
    // replay instead of testing anything, so the minor gate lives here; the
    // evaluator's own minor arm stays as the specification of the answer.
    // Drives chimera's full attribute marshaller (see opGetattrWide): the
    // harness asks for every attribute the server advertises as supported,
    // and the oracle checks only the status.  Aimed at every object type,
    // since several attributes (RAWDEV, SPACE_*, TIME_*) are type-dependent.
    // SECINFO, plus the NFS4ERR_NOFILEHANDLE it strands behind it.  Half the
    // draws trail a GETFH: SECINFO consumes the current filehandle, so that
    // GETFH must fail NOFILEHANDLE -- currently the model's only route to
    // chimera's cfh-less path, and one of the error codes the corpus never
    // produced.  The parent is a `wide` draw so the NOTDIR arm is reached too.
    // BIND_CONN_TO_SESSION.  Two shapes: as the lone op in a compound (the
    // normal form, which reaches the bind path and the INVAL direction arm),
    // and paired with a second op and no SEQUENCE, which must answer
    // NFS4ERR_NOT_ONLY_OP.  Direction 5 is not a channel_dir_from_client4
    // value (the valid ones are 1/2/3/7), so it drives the INVAL arm.
    // Compound-position rules for the session-management ops (RFC 8881
    // 18.35.3 / 18.36.3 / 18.37.3 / 18.50.3).  EXCHANGE_ID and CREATE_SESSION
    // become ordinary operations once a SEQUENCE is present; DESTROY_SESSION
    // and DESTROY_CLIENTID must additionally be the *last* op.  None of these
    // shapes was ever generated, which is why the model could carry the wrong
    // gate on all four ops without a single trace noticing.
    //
    // The two destroy ops are generated only in the *illegal* position: they
    // answer NFS4ERR_NOT_ONLY_OP and so tear nothing down, which keeps this
    // action free of side effects on the rest of the walk.
    action nsSessionPosition = all {
        MINOR >= 1,
        readyClients.size() > 0,
        {
            nondet c = oneOf(readyClients)
            nondet ow = oneOf(CLIENT_OWNERS)
            nondet vf = oneOf(VERFS)
            nondet which = oneOf(0.to(3))
            if (which == 0)
                runC(withSess(c, [ RExchangeId({ ownerSym: ow, verfSym: vf }),
                                   RPutrootfh ]))
            else if (which == 1)
                runC(withSess(c, [ RCreateSession({ client: c,
                                                    csaSeq: sdb.clients.get(c).csSeq,
                                                    backChan: true }),
                                   RPutrootfh ]))
            else if (which == 2)
                runC(withSess(c, [ RDestroySession(sessOf(c)), RPutrootfh ]))
            else
                runC(withSess(c, [ RDestroyClientid(c), RPutrootfh ]))
        },
    }

    action nsBindConnToSession = all {
        MINOR >= 1,
        sdb.sessions.keys().size() > 0,
        {
            nondet s = oneOf(sdb.sessions.keys())
            nondet d = oneOf(Set(1, 2, 3, 7, 5))
            nondet lone = oneOf(Set(false, false, true))
            if (lone)
                runC([ RBindConnToSession({ sess: s, dir: d }), RPutrootfh ])
            else
                runC([ RBindConnToSession({ sess: s, dir: d }) ])
        },
    }

    // Wide VERIFY/NVERIFY -- see opVerifyWide.  Aimed at every object type,
    // since a good part of the attribute marshaller is type-dependent
    // (RAWDEV for device nodes, the SPACE_* and TIME_* families).
    // Aim a hostile name at each op that names a component.  This is the only
    // generator of NFS4ERR_BADNAME, NFS4ERR_BADCHAR and NFS4ERR_NAMETOOLONG,
    // all three of which had zero occurrences across the whole corpus, and it
    // drives chimera_nfs4_validate_name / chimera_nfs4_utf8_valid off the
    // success path they had always taken.
    // Compound tags: malformed ones (rejected whole, zero results) and valid
    // multi-byte ones (accepted, compound runs).  Deliberately SEQUENCE-free:
    // a rejected compound advances no slot, and keeping the session out of it
    // means the two cases differ only in the tag.
    action nsCompoundTag = all {
        MINOR == 0 or readyClients.size() > 0,
        {
            nondet t = oneOf(BAD_NAMES.union(UTF8_NAMES))
            runTagged(t, [ RPutrootfh ])
        },
    }

    action nsBadName = all {
        genReady,
        {
            nondet bn = oneOf(BAD_NAMES)
            nondet gn = oneOf(NAMES)
            nondet d = oneOf(dirs)
            nondet o = oneOf(liveInos)
            nondet which = oneOf(0.to(6))
            if (which == 0)
                runC(withSess(anyReady, [ RPutfh(d), RLookup(bn) ]))
            else if (which == 1)
                runC(withSess(anyReady, [ RPutfh(d), RRemove(bn) ]))
            else if (which == 2)
                runC(withSess(anyReady,
                    [ RPutfh(d), RCreate({ ctype: FDir, name: bn,
                                           mode: 493, target: "t" }) ]))
            else if (which == 3)
                runC(withSess(anyReady,
                    [ RPutfh(o), RSavefh, RPutfh(d), RLink(bn) ]))
            else if (which == 4)
                // hostile source name
                runC(withSess(anyReady,
                    [ RPutfh(d), RSavefh, RPutfh(d),
                      RRename({ oldname: bn, newname: gn }) ]))
            else if (which == 5)
                // hostile target name -- reached only after the source name
                // validates, so it pins the two-step order chimera uses
                runC(withSess(anyReady,
                    [ RPutfh(d), RSavefh, RPutfh(d),
                      RRename({ oldname: gn, newname: bn }) ]))
            else
                runC(withSess(anyReady, [ RPutfh(d), RSecinfo(bn) ]))
        },
    }

    // Legal multi-byte names through the full namespace lifecycle: created,
    // looked up, linked, renamed and enumerated.  This is what drives
    // chimera_nfs4_utf8_valid's accept paths, and it also pushes multi-byte
    // bytes through READDIR's per-entry name encoding.
    action nsUtf8Name = all {
        genReady,
        liveInos.size() < MAX_OBJECTS,
        {
            nondet un = oneOf(UTF8_NAMES)
            nondet gn = oneOf(NAMES)
            nondet d = oneOf(dirs)
            nondet which = oneOf(0.to(4))
            if (which == 0)
                // RGetfh matters: without it the harness never learns the new
                // object's filehandle and a later PUTFH on it cannot be sent.
                runC(withSess(anyReady,
                    [ RPutfh(d), RCreate({ ctype: FDir, name: un,
                                           mode: 493, target: "t" }),
                      RGetfh, RGetattr ]))
            else if (which == 1)
                runC(withSess(anyReady, [ RPutfh(d), RLookup(un), RGetfh ]))
            else if (which == 2)
                runC(withSess(anyReady, [ RPutfh(d), RRemove(un) ]))
            else if (which == 3)
                runC(withSess(anyReady,
                    [ RPutfh(d), RSavefh, RPutfh(d),
                      RRename({ oldname: gn, newname: un }) ]))
            else
                runC(withSess(anyReady, [ RPutfh(d), RReaddir ]))
        },
    }

    // SETATTR carrying every writable attribute chimera accepts except SIZE
    // and ACL.  The model treats it as exactly a mode-only SETATTR (identical
    // oracle, so the change attribute bumps the same way); the extra
    // attributes exist to drive SETATTR's own copy of
    // chimera_nfs4_unmarshall_attrs, which a mode/size-only model leaves at a
    // fraction of its regions.  The delegation guard mirrors nsSetattrMode:
    // mutating another client's delegated file is excluded from generation
    // (D4-12).
    action nsSetattrWide = all {
        genReady,
        {
            nondet o = oneOf(liveInos)
            nondet m = oneOf(MODES)
            if (delegOther(o, anyReady))
                runC(withSess(anyReady, [ RPutfh(o), RGetattr ]))
            else
                runC(withSess(anyReady, [ RPutfh(o), RSetattrWide(m), RGetattr ]))
        },
    }

    action nsVerifyWide = all {
        genReady,
        {
            nondet o = oneOf(liveInos)
            nondet neg = oneOf(Set(false, true))
            runC(withSess(anyReady,
                [ RPutfh(o), if (neg) RNverifyWide else RVerifyWide ]))
        },
    }

    action nsSecinfo = all {
        genReady,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet d = oneOf(wide(dirs, wm, wt))
            nondet n = oneOf(NAMES)
            nondet trail = oneOf(Set(false, true))
            if (trail)
                runC(withSess(anyReady, [ RPutfh(d), RSecinfo(n), RGetfh ]))
            else
                runC(withSess(anyReady, [ RPutfh(d), RSecinfo(n) ]))
        },
    }

    action nsGetattrWide = all {
        genReady,
        {
            nondet o = oneOf(liveInos)
            runC(withSess(anyReady, [ RPutfh(o), RGetattrWide ]))
        },
    }

    action nsRenew = all {
        MINOR == 0,
        genReady,
        sdb.clients.keys().size() > 0,
        {
            nondet c = oneOf(sdb.clients.keys())
            runC([ RRenew(c) ])
        },
    }

    // PUTFH of a filehandle whose object is gone (NFS4ERR_STALE, RFC 7530
    // 13.1.2.7 / RFC 8881 15.1.2.7), followed by an operation that would use
    // it.  The model predicts that PUTFH succeeds and the second operation
    // is refused -- GETATTR, GETFH, READDIR or LOOKUPP, each through fhGate
    // -- and PUTFH's accept set lets a server refuse at PUTFH instead, which
    // ends the compound one operation earlier (opPutfh).  The second
    // operation must use the current filehandle: one that did not would
    // succeed in the model's compound and never run in the shorter one.
    // The handle is always one that was stale before the compound began: a
    // handle whose object is removed between its PUTFH and its use inside
    // one compound is not generated, because servers that hold the object
    // referenced for the length of the compound answer it differently.
    //
    // Drawn only by stepFilehandle, as putfhBad is (see testStateid for why
    // an action does not join an existing flavour's list).
    action putfhStale = all {
        genReady,
        staleInos.size() > 0,
        {
            nondet o = oneOf(staleInos)
            nondet w = oneOf(0.to(3))
            val use = if (w == 0) RGetattr
                      else if (w == 1) RGetfh
                      else if (w == 2) RReaddir
                      else RLookupp
            runC(withSess(anyReady, [ RPutfh(o), use ]))
        },
    }

    // PUTFH of bytes that are not a filehandle (NFS4ERR_BADHANDLE, RFC 7530
    // 13.1.2.1 / RFC 8881 15.1.2.1).  The compound ends at the PUTFH at
    // every minor version and the GETATTR behind it is never evaluated
    // (opPutfhBad says why 4.0 is no exception).
    action putfhBad = all {
        genReady,
        runC(withSess(anyReady, [ RPutfhBad, RGetattr ])),
    }

    // RESTOREFH (RFC 7530 16.31 / RFC 8881 18.30): with a SAVEFH earlier in
    // the compound the saved handle comes back and GETFH observes it; with no
    // saved handle the op must answer NFS4ERR_RESTOREFH.  SAVEFH was already
    // generated (inside RENAME and LINK) but RESTOREFH never was, so neither
    // arm -- nor the compound-scoped save register itself -- was under test.
    action nsRestorefh = all {
        genReady,
        {
            nondet o1 = oneOf(liveInos)
            nondet o2 = oneOf(liveInos)
            nondet saved = oneOf(Set(false, true))
            if (saved)
                runC(withSess(anyReady,
                    [ RPutfh(o1), RSavefh, RPutfh(o2), RRestorefh, RGetfh ]))
            else
                runC(withSess(anyReady, [ RPutfh(o1), RRestorefh ]))
        },
    }

    action nsCreate = all {
        genReady,
        liveInos.size() < MAX_OBJECTS,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet d = oneOf(wide(dirs, wm, wt))
            nondet n = oneOf(NAMES)
            nondet m = oneOf(MODES)
            // FReg draws NFS4ERR_BADTYPE (CREATE cannot make regular files,
            // RFC 7530 16.4.4); FBlk/FChr are device nodes the harness and
            // chimera already encode.
            nondet ct = oneOf(FTYPES)
            runC(withSess(anyReady,
                [ RPutfh(d),
                  RCreate({ ctype: ct, name: n, mode: m, target: "t" }),
                  RGetfh, RGetattr ]))
        },
    }

    action nsRemove = all {
        genReady,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet d = oneOf(wide(dirs, wm, wt))
            nondet n = oneOf(NAMES)
            val victim = if (fsHasEnt(fs, d, n)) fsChild(fs, d, n) else -1
            if (victim != -1 and delegSelf(victim, anyReady))
                runC(withSess(anyReady, [ RPutfh(d), RGetattr ]))
            else
                runC(withSess(anyReady, [ RPutfh(d), RRemove(n) ]))
        },
    }

    action nsRename = all {
        genReady,
        {
            // Two independent (mode, type) pairs, so a mistyped *source*
            // parent and a mistyped *target* parent both arise.
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet wm2 = oneOf(0.to(3))
            nondet wt2 = oneOf(FTYPES)
            nondet sd = oneOf(wide(dirs, wm, wt))
            nondet sn = oneOf(NAMES)
            nondet td = oneOf(wide(dirs, wm2, wt2))
            nondet tn = oneOf(NAMES)
            val srcObj = if (fsHasEnt(fs, sd, sn)) fsChild(fs, sd, sn) else -1
            val tgtObj = if (fsHasEnt(fs, td, tn)) fsChild(fs, td, tn) else -1
            if ((srcObj != -1 and delegSelf(srcObj, anyReady)) or
                (tgtObj != -1 and delegSelf(tgtObj, anyReady)))
                runC(withSess(anyReady, [ RPutfh(sd), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(sd), RSavefh, RPutfh(td),
                      RRename({ oldname: sn, newname: tn }) ]))
        },
    }

    action nsLink = all {
        genReady,
        linkSources.size() > 0,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet o = oneOf(linkSources)
            nondet d = oneOf(wide(dirs, wm, wt))
            nondet n = oneOf(NAMES)
            if (delegOther(o, anyReady))
                runC(withSess(anyReady, [ RPutfh(o), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(o), RSavefh, RPutfh(d), RLink(n) ]))
        },
    }

    action nsSetattrMode = all {
        genReady,
        {
            // A mode set is valid on every object type, so no `wide` draw is
            // needed here -- the whole namespace is already the right domain.
            nondet o = oneOf(liveInos)
            nondet m = oneOf(MODES)
            if (delegOther(o, anyReady))
                runC(withSess(anyReady, [ RPutfh(o), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(o),
                      RSetattr({ mode: m, sizeBlocks: -1, sel: SelAnon }) ]))
        },
    }

    // VERIFY/NVERIFY of the size attribute, followed by GETATTR so the
    // continue-on-match path is observable.
    action nsVerify = all {
        genReady,
        files.size() > 0,
        {
            nondet f = oneOf(files)
            nondet sz = oneOf(0.to(MAX_BLOCKS))
            nondet neg = oneOf(Set(false, true))
            runC(withSess(anyReady,
                [ RPutfh(f),
                  if (neg) RNverifySize(sz) else RVerifySize(sz),
                  RGetattr ]))
        },
    }

    // ------------------------------------------------------------------
    // OPEN family
    // ------------------------------------------------------------------

    action openNew = all {
        readyClients.size() > 0,
        liveInos.size() < MAX_OBJECTS,
        {
            nondet c = oneOf(readyClients)
            nondet ow = oneOf(OPEN_OWNERS)
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet d = oneOf(wide(dirs, wm, wt))
            nondet n = oneOf(NAMES)
            nondet acc = oneOf(Set(1, 2, 3))
            nondet dny = oneOf(Set(0, 1, 2, 3))
            nondet m = oneOf(MODES)
            nondet vf = oneOf(VERFS)
            nondet how = oneOf(Set(
                HNoCreate,
                HUnchecked({ mode: m, truncate: false }),
                HUnchecked({ mode: m, truncate: true }),
                HGuarded({ mode: m }),
                HExclusive({ verf: vf })))
            runC(withSess(c,
                [ RPutfh(d),
                  ROpen({ client: c, owner: ow, oseq: oseqFor(c, ow),
                          claim: OCNull(n), how: how,
                          access: acc, deny: dny }),
                  RGetfh ]))
        },
    }

    // Deny-free open used by the delegation flavor: grants a read/write
    // delegation without the deny-mode share state whose cross-client
    // accounting is exercised (and diverges, pending analysis) elsewhere.
    action delegOpenNew = all {
        readyClients.size() > 0,
        liveInos.size() < MAX_OBJECTS,
        {
            nondet c = oneOf(readyClients)
            nondet ow = oneOf(OPEN_OWNERS)
            nondet d = oneOf(dirs)
            nondet n = oneOf(NAMES)
            nondet acc = oneOf(Set(1, 2))
            nondet m = oneOf(MODES)
            runC(withSess(c,
                [ RPutfh(d),
                  ROpen({ client: c, owner: ow, oseq: oseqFor(c, ow),
                          claim: OCNull(n),
                          how: HUnchecked({ mode: m, truncate: false }),
                          access: acc, deny: 0 }),
                  RGetfh ]))
        },
    }

    // CLAIM_FH re-open of an already-open file (4.1+).
    action openFh = all {
        MINOR >= 1,
        readyClients.size() > 0,
        usableOpens.size() > 0,
        {
            nondet s = oneOf(usableOpens)
            val o = sdb.opens.get(s)
            nondet acc = oneOf(Set(1, 2, 3))
            runC(withSess(o.client,
                [ RPutfh(o.file),
                  ROpen({ client: o.client, owner: o.owner, oseq: 0,
                          claim: OCFh, how: HNoCreate,
                          access: acc, deny: 0 }),
                  RGetfh ]))
        },
    }

    // 4.0: confirm a fresh open-owner's first open.
    action openConfirm = all {
        MINOR == 0,
        sdb.opens.keys().exists(s => sdb.opens.get(s).needConfirm),
        {
            nondet s = oneOf(sdb.opens.keys().filter(s =>
                sdb.opens.get(s).needConfirm))
            val o = sdb.opens.get(s)
            runC([ RPutfh(o.file),
                   ROpenConfirm({ sid: s, oseq: oseqFor(o.client, o.owner) }) ])
        },
    }

    action openDowngrade = all {
        genReady,
        usableOpens.size() > 0,
        {
            nondet s = oneOf(usableOpens)
            val o = sdb.opens.get(s)
            nondet acc = oneOf(Set(1, 2, 3))
            nondet dny = oneOf(Set(0, 1, 2, 3))
            runC(withSess(o.client,
                [ RPutfh(o.file),
                  ROpenDowngrade({ sid: s, argSeq: 0, access: acc, deny: dny,
                                   oseq: oseqFor(o.client, o.owner) }) ]))
        },
    }

    action closeOpen = all {
        genReady,
        usableOpens.exclude(fencedOpens).size() > 0,
        {
            nondet s = oneOf(usableOpens.exclude(fencedOpens))
            val o = sdb.opens.get(s)
            // The exact seqid, the wildcard, or -- once the open's seqid has
            // advanced (an OPEN upgrade, OPEN_CONFIRM or OPEN_DOWNGRADE) --
            // the one before it.  A client that pipelines CLOSE behind a
            // re-OPEN presents exactly that, and the server must refuse it
            // (OLD_STATEID) rather than destroy the open the client is
            // still using.
            nondet pick = oneOf(Set(0, 1, 2))
            val argSeq = if (pick == 1) o.seq
                         else if (pick == 2 and o.seq > 1) o.seq - 1
                         else 0
            runC(withSess(o.client,
                [ RPutfh(o.file),
                  RClose({ sid: s, argSeq: argSeq,
                           oseq: oseqFor(o.client, o.owner) }) ]))
        },
    }

    // Negative (4.0): OPEN with a skipped owner seqid -> NFS4ERR_BAD_SEQID,
    // no seqid consumed.
    // OPEN whose CLAIM_NULL name is malformed, or a valid multi-byte name.
    // OPEN was the one name-taking op the hostile-name work skipped, because
    // its error path also has to settle the 4.0 open-owner seqid: INVAL,
    // BADNAME, BADCHAR and NAMETOOLONG all consume it (RFC 7530 9.1.7), so
    // this exercises the name validator and that settling path together.
    // Drawing valid multi-byte names too covers the accept side, where the
    // OPEN then proceeds to an ordinary NOENT.
    action openOddName = all {
        readyClients.size() > 0,
        {
            nondet c = oneOf(readyClients)
            nondet ow = oneOf(OPEN_OWNERS)
            nondet d = oneOf(dirs)
            nondet n = oneOf(BAD_NAMES.union(UTF8_NAMES))
            runC(withSess(c,
                [ RPutfh(d),
                  ROpen({ client: c, owner: ow, oseq: oseqFor(c, ow),
                          claim: OCNull(n), how: HNoCreate,
                          access: 1, deny: 0 }) ]))
        },
    }

    action openBadSeqid = all {
        MINOR == 0,
        readyClients.size() > 0,
        sdb.oo40.keys().size() > 0,
        {
            nondet k = oneOf(sdb.oo40.keys())
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet d = oneOf(wide(dirs, wm, wt))
            nondet n = oneOf(NAMES)
            runC([ RPutfh(d),
                   ROpen({ client: k._1, owner: k._2,
                           oseq: sdb.oo40.get(k).seqid + 2,
                           claim: OCNull(n), how: HNoCreate,
                           access: 1, deny: 0 }) ])
        },
    }

    // ------------------------------------------------------------------
    // Data I/O
    // ------------------------------------------------------------------

    action ioRead = all {
        genReady,
        files.size() > 0,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet off = oneOf(0.to(MAX_BLOCKS))
            nondet len = oneOf(1.to(2))
            nondet via = oneOf(ioVias(f))
            val sel = via.sel
            val cid = if (via.cid == -1) anyReady else via.cid
            val rcid = if (MINOR == 0) -1 else
                       (if (cid == -1) anyReady else cid)
            if (delegOtherWrite(f, if (rcid == -1) anyReady else rcid))
                runC(withSess(rcid, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(rcid,
                    [ RPutfh(f), RRead({ sel: sel, off: off, len: len }) ]))
        },
    }

    action ioWrite = all {
        genReady,
        files.size() > 0,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet off = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(2))
            nondet pat = oneOf(BLOCK_SYMS)
            nondet stable = oneOf(STABLE_LEVELS)
            nondet via = oneOf(ioVias(f))
            val sel = via.sel
            val cid = if (via.cid == -1) anyReady else via.cid
            val wcid = if (MINOR == 0) -1 else
                       (if (cid == -1) anyReady else cid)
            if (delegOther(f, if (wcid == -1) anyReady else wcid))
                runC(withSess(wcid, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(wcid,
                    [ RPutfh(f),
                      RWrite({ sel: sel, off: off,
                               len: imin(len, MAX_BLOCKS - off), pat: pat,
                               stable: stable }) ]))
        },
    }

    action ioCommit = all {
        genReady,
        files.size() > 0,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            runC(withSess(anyReady, [ RPutfh(f), RCommit ]))
        },
    }

    action ioSetattrSize = all {
        genReady,
        files.size() > 0,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet sz = oneOf(0.to(MAX_BLOCKS))
            nondet via = oneOf(ioVias(f))
            val sel = via.sel
            // Sent under the newest ready client rather than the stateid's
            // owner, on purpose: on 4.1+ that is how the cross-client
            // NFS4ERR_BAD_STATEID answer gets generated (the stateid names
            // no state of the sending client), and lockIo supplies the
            // same-client case.
            if (delegOther(f, anyReady))
                runC(withSess(anyReady, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(f),
                      RSetattr({ mode: -1, sizeBlocks: sz, sel: sel }) ]))
        },
    }

    // ------------------------------------------------------------------
    // Byte-range locks
    // ------------------------------------------------------------------

    def lockRange: { lo: int, hi: int } = { lo: 0, hi: LOCK_BYTES }

    action lockNew = all {
        genReady,
        usableOpens.size() > 0,
        {
            nondet s = oneOf(usableOpens)
            val o = sdb.opens.get(s)
            nondet lown = oneOf(LOCK_OWNERS)
            nondet lo = oneOf(0.to(LOCK_BYTES - 2))
            nondet len = oneOf(1.to(3))
            // WRITE_LT only under a write-capable open: whether a WRITE_LT
            // under a read-only open draws NFS4ERR_OPENMODE is
            // server-dependent (RFC 8881 9.1.2 discretion) -- not generated.
            nondet wr = oneOf(if (o.access >= 2) Set(false, true)
                              else Set(false))
            runC(withSess(o.client,
                [ RPutfh(o.file),
                  RLock({ wr: wr, lo: lo, hi: imin(lo + len, LOCK_BYTES),
                          newOwner: true, openSid: s, lockSid: -1,
                          lockOwner: lown,
                          oseq: oseqFor(o.client, o.owner),
                          lseq: lseqFor(o.client, lown) }) ]))
        },
    }

    action lockExist = all {
        genReady,
        usableLocks.size() > 0,
        {
            nondet s = oneOf(usableLocks)
            val l = sdb.locks.get(s)
            val o = sdb.opens.get(l.openSid)
            nondet lo = oneOf(0.to(LOCK_BYTES - 2))
            nondet len = oneOf(1.to(3))
            nondet wr = oneOf(if (o.access >= 2) Set(false, true)
                              else Set(false))
            runC(withSess(l.client,
                [ RPutfh(l.file),
                  RLock({ wr: wr, lo: lo, hi: imin(lo + len, LOCK_BYTES),
                          newOwner: false, openSid: -1, lockSid: s,
                          lockOwner: l.owner, oseq: 0,
                          lseq: lseqFor(l.client, l.owner) }) ]))
        },
    }

    action lockCheck = all {
        genReady,
        readyClients.size() > 0,
        files.size() > 0,
        {
            nondet c = oneOf(readyClients)
            nondet lown = oneOf(LOCK_OWNERS)
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet lo = oneOf(0.to(LOCK_BYTES - 2))
            nondet len = oneOf(1.to(3))
            nondet wr = oneOf(Set(false, true))
            runC(withSess(c,
                [ RPutfh(f),
                  RLockt({ client: c, lockOwner: lown, wr: wr,
                           lo: lo, hi: imin(lo + len, LOCK_BYTES) }) ]))
        },
    }

    action lockUnlock = all {
        genReady,
        usableLocks.size() > 0,
        {
            nondet s = oneOf(usableLocks)
            val l = sdb.locks.get(s)
            nondet lo = oneOf(0.to(LOCK_BYTES - 2))
            nondet len = oneOf(1.to(4))
            // Also unlock the whole file (offset 0, length to-EOF).  The
            // sub-range draws above cannot reach it -- len tops out at 4, so
            // a to-EOF unlock only ever starts at lo >= 4 -- yet it is the
            // shape a client sends for fcntl F_UNLCK with l_len 0, and the
            // one nfstest_lock uses between its two-process cases.
            nondet whole = oneOf(Set(false, true))
            val ulo = if (whole) 0 else lo
            val uhi = if (whole) LOCK_BYTES else imin(lo + len, LOCK_BYTES)
            runC(withSess(l.client,
                [ RPutfh(l.file),
                  RLocku({ sid: s, argSeq: 0, lseq: lseqFor(l.client, l.owner),
                           lo: ulo, hi: uhi }) ]))
        },
    }

    action lockFree = all {
        MINOR >= 1,
        usableLocks.size() > 0,
        {
            nondet s = oneOf(usableLocks)
            val l = sdb.locks.get(s)
            runC(withSess(l.client,
                [ RFreeStateid({ sid: s, kind: KLock, argSeq: 0 }) ]))
        },
    }

    // FREE_STATEID against an *open* stateid.  Only lock stateids were ever
    // fed to the op, so the model's open/delegation arms -- and chimera's
    // NFS4_SLOT_TYPE_OPEN branch -- were both unreachable.  A live open still
    // has state, so the answer is NFS4ERR_LOCKS_HELD, not BAD_STATEID.
    action freeStateidOpen = all {
        MINOR >= 1,
        usableOpens.size() > 0,
        {
            nondet s = oneOf(usableOpens)
            val o = sdb.opens.get(s)
            runC(withSess(o.client,
                [ RFreeStateid({ sid: s, kind: KOpen, argSeq: 0 }) ]))
        },
    }

    // Live stateids TEST_STATEID may be asked about.  A delegation under
    // recall is left out: the server revokes it at the recall deadline, after
    // which the answer is NFS4ERR_DELEG_REVOKED, and the model does not track
    // that deadline.
    def tsLiveSids: Set[Sid] =
        usableOpens.union(usableLocks)
            .union(usableDelegs.filter(s => not(sdb.delegs.get(s).recalled)))
            .union(usableLayouts)

    // One of those stateids as TEST_STATEID will be handed it.  pick chooses
    // the seqid: 0 an argSeq of zero, 1 the current seqid, 2 the one before
    // it (NFS4ERR_OLD_STATEID), 3 the one after it (NFS4ERR_BAD_STATEID).
    //
    // Picks 0 and 1 are both predicted NFS4_OK: an argSeq of zero is the
    // model's "current seqid, no staleness check" (checkSid).  Whether they
    // differ on the wire is the replayer's doing.  harness/nfs/nfs4_replay.py
    // sends the server's current seqid for a zero argSeq (wire_seq), never a
    // literal zero, so against the servers it replays the two picks are one
    // request: half of the live entries in tsPool are sent twice, and the
    // seqid-zero rule of RFC 8881 8.2.2 is not put to those servers by
    // TEST_STATEID.  A replayer that sends the model's seqid as it stands
    // does test it.
    //
    // Pick 2 on a stateid still at seqid 1 has no earlier seqid to present
    // and falls through to argSeq zero, which is predicted NFS4_OK.
    //
    // A layout stateid is presented with its current seqid whatever the
    // pick, so neither its earlier seqids (which have rules of their own,
    // RFC 8881 12.5.3) nor a later one is tested.  stepStateid does not
    // reach that branch at all: stepStateBody draws no LAYOUTGET, so no
    // layout is in tsLiveSids there.  It is for a flavour that holds
    // layouts and draws testStateid.
    def tsSel(s: Sid, pick: int): SidSel = {
        val k = sidKindOf(sdb, s)
        val cur = sidSeqOf(sdb, s, k)
        SelRef({ sid: s, kind: k,
                 argSeq: if (k == KLayout or pick == 1) cur
                         else if (pick == 2 and cur > 1) cur - 1
                         else if (pick == 3) cur + 1
                         else 0 })
    }

    // Everything the walk tests: the two special stateids, which are always
    // NFS4ERR_BAD_STATEID here, and every live stateid under each seqid.
    def tsPool: Set[SidSel] =
        Set(0, 1, 2, 3).fold(Set(SelAnon, SelBypass), (acc, pick) =>
            acc.union(tsLiveSids.map(s => tsSel(s, pick))))

    // TEST_STATEID (RFC 8881 18.48) of one to three stateids.  The asking
    // client is drawn independently of the stateids, on purpose: with two
    // clients that is how "another client's stateid" (NFS4ERR_BAD_STATEID,
    // the stateids are judged for the client of the session) gets generated
    // next to the client's own.
    //
    // Drawn only by stepStateid.  It is deliberately not a member of any
    // other flavour's list: adding an action to a list re-rolls every walk
    // of that flavour, in every cell and for every implementation replayed.
    action testStateid = all {
        MINOR >= 1,
        readyClients.size() > 0,
        {
            nondet c = oneOf(readyClients)
            nondet s1 = oneOf(tsPool)
            nondet s2 = oneOf(tsPool)
            nondet s3 = oneOf(tsPool)
            nondet n = oneOf(Set(1, 2, 3))
            runC(withSess(c, [ RTestStateid([ s1, s2, s3 ].slice(0, n)) ]))
        },
    }

    action lockReleaseOwner = all {
        MINOR == 0,
        sdb.locks.keys().size() > 0,
        {
            nondet s = oneOf(sdb.locks.keys())
            val l = sdb.locks.get(s)
            runC([ RReleaseLockowner({ client: l.client,
                                       lockOwner: l.owner }) ])
        },
    }

    // I/O through a byte-range lock stateid, sent by the client that holds
    // the lock: READ, WRITE or a size-changing SETATTR.  This is what a
    // Linux client sends while a process holds a POSIX lock on the file
    // (nfs4_select_rw_stateid() prefers the lock stateid to the open
    // stateid), and the random draw in ioRead / ioWrite / ioSetattrSize
    // reaches it only when the file it happened to pick is locked.
    // Starting from the lock makes every flavour that creates locks also
    // send I/O through them.  READ is drawn only under an open with read
    // access: READ via a write-only open is a MAY (RFC 8881 9.1.2) that this
    // action leaves to the random draw in ioRead, where a lock inherits its
    // open's mode and the model predicts NFS4ERR_OPENMODE, and a reference
    // server that takes the MAY is forgiven by its registry (KN-11, GD-15)
    // rather than by the model.  WRITE and SETATTR under a read-only open
    // draw NFS4ERR_OPENMODE, a MUST, and stay generated.
    action lockIo = all {
        genReady,
        usableLocks.size() > 0,
        {
            nondet s = oneOf(usableLocks)
            val l = sdb.locks.get(s)
            val o = sdb.opens.get(l.openSid)
            nondet which = oneOf(if (bitsOverlap(o.access, 1)) Set(0, 1, 2)
                                 else Set(1, 2))
            nondet off = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(2))
            nondet pat = oneOf(BLOCK_SYMS)
            nondet stable = oneOf(STABLE_LEVELS)
            nondet sz = oneOf(0.to(MAX_BLOCKS))
            val op = if (which == 0)
                         RRead({ sel: lockSel(s), off: off, len: len })
                     else if (which == 1)
                         RWrite({ sel: lockSel(s), off: off,
                                  len: imin(len, MAX_BLOCKS - off), pat: pat,
                                  stable: stable })
                     else
                         RSetattr({ mode: -1, sizeBlocks: sz, sel: lockSel(s) })
            if (delegOther(l.file, l.client))
                runC(withSess(l.client, [ RPutfh(l.file), RGetattr ]))
            else
                runC(withSess(l.client, [ RPutfh(l.file), op ]))
        },
    }

    // I/O through a delegation stateid, sent by the client that holds the
    // delegation: READ, WRITE, a size-changing SETATTR, an attribute-only
    // SETATTR, and at 4.2 READ_PLUS, WRITE_SAME, ALLOCATE, DEALLOCATE and
    // SEEK (lseek(SEEK_DATA/SEEK_HOLE) on a delegated file).
    // This is what a Linux client sends while it holds a delegation on the
    // file and no POSIX lock (nfs4_select_rw_stateid() falls back to the
    // delegation stateid before the open stateid; truncate(2) with no open
    // context tries nfs4_copy_delegation_stateid() before the anonymous
    // one; nfs4_do_setattr() copies it for every SETATTR under a write
    // delegation, so a chmod or utimes carries it too; a 4.2 client's
    // ordinary read is READ_PLUS; fallocate and punch-hole send it in
    // ALLOCATE and DEALLOCATE).  The random draws in ioRead / ioWrite /
    // ioSetattrSize reach the delegation arm of ioVias only when the file
    // they picked is delegated, the sparse generators never send a
    // delegation stateid, and the delegation flavour runs none of those
    // actions, so this is what generates the shape there.  A read delegation
    // grants READ and READ_PLUS and answers NFS4ERR_OPENMODE to every write,
    // a MUST either way, and no other client can hold a write delegation on a
    // file the sender holds a delegation on.  Only the attribute-only SETATTR
    // arm is diverted (see the mode arm below): a chmod mutates metadata and
    // recalls OTHER clients' delegations on the file, a cross-client recall
    // the model does not track, so it falls back to a GETATTR when another
    // client holds a delegation on the file.  A server that refuses the
    // stateid with NFS4ERR_BAD_STATEID while TEST_STATEID reports it valid
    // livelocks the client, and one that recalls the holder's own delegation
    // for its own I/O revokes it at the recall deadline; the replay sees both.
    action delegIo = all {
        genReady,
        usableDelegs.size() > 0,
        {
            nondet which = oneOf(if (MINOR >= 2) Set(0, 1, 2, 3, 4, 5, 6, 7, 8)
                                 else Set(0, 1, 2, 3))
            // Two-level draw: pick the op shape, then steer the delegation
            // type so every shape samples both a write delegation and a read
            // one when both exist, rather than leaving the mix to whichever
            // delegations happen to be live.  A write/size/write_same/
            // allocate/deallocate through a read delegation is NFS4ERR_OPENMODE
            // (which==1,2,5,6,7).  READ, READ_PLUS and SEEK (which==0,4,8) are
            // read arms and are OK through either delegation type, and a chmod
            // (which==3) is OK through either kind but must be seen through
            // both so coverage can tell them apart -- without steering, a 2-hit -openmode or a missing
            // -readdeleg bucket is one generator shift away from the gate.
            // The read preference is the minority (one draw in three) so the
            // OK path -- the common case, and the one a write delegation
            // reaches -- stays the better-populated of the two for the sparse
            // write ops (deallocate, write_same), while the read path still
            // gets a reliable share for the -openmode twin.
            val writeDelegs = usableDelegs.filter(x => sdb.delegs.get(x).isWrite)
            val readDelegs = usableDelegs.filter(x => not(sdb.delegs.get(x).isWrite))
            // A Set carries no multiplicity, so weight the coin with an
            // integer draw: read is preferred on one draw in three.
            nondet readRoll = oneOf(0.to(2))
            val preferRead = readRoll == 0
            val pool = if (preferRead and readDelegs.size() > 0) readDelegs
                       else if (writeDelegs.size() > 0) writeDelegs
                       else usableDelegs
            nondet s = oneOf(pool)
            val d = sdb.delegs.get(s)
            nondet off = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(2))
            nondet pat = oneOf(BLOCK_SYMS)
            nondet stable = oneOf(STABLE_LEVELS)
            nondet sz = oneOf(0.to(MAX_BLOCKS))
            nondet m = oneOf(MODES)
            nondet whatData = oneOf(Set(false, true))
            val op = if (which == 0)
                         RRead({ sel: delegSel(s), off: off, len: len })
                     else if (which == 1)
                         RWrite({ sel: delegSel(s), off: off,
                                  len: imin(len, MAX_BLOCKS - off), pat: pat,
                                  stable: stable })
                     else if (which == 2)
                         RSetattr({ mode: -1, sizeBlocks: sz, sel: delegSel(s) })
                     else if (which == 3)
                         RSetattr({ mode: m, sizeBlocks: -1, sel: delegSel(s) })
                     else if (which == 4)
                         RReadPlus({ sel: delegSel(s), off: off, len: len })
                     else if (which == 5)
                         RWriteSame({ sel: delegSel(s), off: off,
                                      blocks: imin(len, MAX_BLOCKS - off),
                                      pat: pat, blocknum: false })
                     else if (which == 6)
                         RAllocate({ sel: delegSel(s), off: off,
                                     len: imin(len, MAX_BLOCKS - off) })
                     else if (which == 7)
                         RDeallocate({ sel: delegSel(s), off: off, len: len })
                     else
                         RSeek({ sel: delegSel(s), off: off, whatData: whatData })
            // An attribute-only SETATTR (a chmod) through the holder's own
            // delegation mutates the file's metadata, which recalls every
            // OTHER client's delegation on the file -- a cross-client recall
            // the model does not yet track (the data-path/recall-flush
            // follow-on deferred by chimera-nas/specs#49).  Divert it to a
            // GETATTR when another client holds a delegation on the file, as
            // the sparse generators divert their mutations (delegOther); the
            // sole-holder case, which is the common one, still generates the
            // chmod.  Every other arm is safe: a read mutates nothing, a
            // write/size/allocate/deallocate/write_same through a read
            // delegation is refused NFS4ERR_OPENMODE before it mutates, and
            // through a write delegation no other client can hold one.
            if (which == 3 and delegOther(d.file, d.client))
                runC(withSess(d.client, [ RPutfh(d.file), RGetattr ]))
            else
                runC(withSess(d.client, [ RPutfh(d.file), op ]))
        },
    }

    // COPY carries the delegation stateid for the endpoint the client holds a
    // delegation on (copy_file_range), the same way delegIo covers the
    // single-filehandle ops.  The destination is the delegated file, judged
    // for WRITE against the current filehandle -- a write delegation is OK,
    // a read delegation is NFS4ERR_OPENMODE; the source is another file the
    // client reads anonymously, so no second stateid is needed.  A source
    // with data keeps the OK path a real copy rather than a zero-length one.
    // Diverted to a GETATTR when another client holds a delegation on the
    // destination (delegOther: a write to it recalls that delegation, the
    // cross-client recall the model does not track) or a write delegation on
    // the source, exactly as copyRange and the delegIo mode arm divert.
    action delegCopy = all {
        MINOR >= 2,
        genReady,
        usableDelegs.size() > 0,
        {
            nondet s = oneOf(usableDelegs)
            val d = sdb.delegs.get(s)
            val srcFiles = files.filter(f =>
                f != d.file and fsGet(fs, f).sizeBlocks > 0)
            all {
                srcFiles.size() > 0,
                {
                    nondet f2 = oneOf(srcFiles)
                    if (delegOther(d.file, d.client) or
                        delegOtherWrite(f2, d.client))
                        runC(withSess(d.client, [ RPutfh(d.file), RGetattr ]))
                    else
                        runC(withSess(d.client,
                            [ RPutfh(f2), RSavefh, RPutfh(d.file),
                              RCopy({ srcSel: SelAnon, dstSel: delegSel(s),
                                      srcOff: 0, dstOff: 0, cnt: 1 }) ]))
                },
            }
        },
    }

    // ------------------------------------------------------------------
    // Delegations
    // ------------------------------------------------------------------

    // Voluntary or post-recall DELEGRETURN.  Recalls themselves are
    // triggered inside conflicting OPENs (see opOpen), which return
    // NFS4ERR_DELAY and mark the delegation recalled; the harness observes
    // the CB_RECALL and this action generates the client's return.
    action delegReturn = all {
        genReady,
        usableDelegs.size() > 0,
        {
            nondet s = oneOf(usableDelegs)
            val d = sdb.delegs.get(s)
            runC(withSess(d.client,
                [ RPutfh(d.file),
                  RDelegreturn({ sid: s, kind: KDeleg, argSeq: 0 }) ]))
        },
    }

    // A different ready client opens (CLAIM_FH) a file the holder has a
    // delegation on: forces a recall + NFS4ERR_DELAY (the break half of
    // the delegation lifecycle; RFC 8881 10.4.3).
    action delegBreakOpen = all {
        MINOR >= 1,
        breakableDelegs.size() > 0,
        {
            nondet f = oneOf(breakableDelegs)
            nondet c = oneOf(breakersOf(f))
            nondet ow = oneOf(OPEN_OWNERS)
            nondet acc = oneOf(Set(1, 2, 3))
            runC(withSess(c,
                [ RPutfh(f),
                  ROpen({ client: c, owner: ow, oseq: oseqFor(c, ow),
                          claim: OCFh, how: HNoCreate,
                          access: acc, deny: 0 }),
                  RGetfh ]))
        },
    }

    // A different ready client removes the holder's delegated file:
    // forces a recall + NFS4ERR_DELAY on REMOVE (modeled in opRemove).
    action delegBreakRemove = all {
        breakableDelegs.size() > 0,
        {
            nondet f = oneOf(breakableDelegs)
            val d = fsGet(fs, f).parent
            nondet n = oneOf(fsGet(fs, d).ents.keys()
                             .filter(nm => fsGet(fs, d).ents.get(nm) == f))
            nondet c = oneOf(breakersOf(f))
            runC(withSess(c, [ RPutfh(d), RRemove(n) ]))
        },
    }

    // ------------------------------------------------------------------
    // pNFS
    // ------------------------------------------------------------------

    action pnfsLayoutget = all {
        MINOR >= 1,
        caps.pnfs,
        layoutgetOpens.size() > 0,
        {
            nondet s = oneOf(layoutgetOpens)
            val o = sdb.opens.get(s)
            nondet rw = oneOf(Set(false, true))
            nondet lo = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(3))
            // First LAYOUTGET presents an open stateid; afterwards the
            // layout stateid (RFC 8881 12.5.3).
            val lay = layoutByClient(sdb, o.client, o.file)
            val sel = if (lay != -1)
                          SelRef({ sid: lay, kind: KLayout, argSeq: 0 })
                      else openSel(s)
            runC(withSess(o.client,
                [ RPutfh(o.file),
                  RLayoutget({ rw: rw, lo: lo,
                               hi: imin(lo + len, MAX_BLOCKS), sel: sel }) ]))
        },
    }

    // The presented seqid is drawn from {current, stale, zero}: current is
    // the ordinary return, and the other two are the two rejections a layout
    // stateid has that no other stateid does (RFC 8881 12.5.3 / 18.44.3), so
    // both are worth reaching.
    action pnfsLayoutreturn = all {
        MINOR >= 1,
        usableLayouts.size() > 0,
        {
            nondet s = oneOf(usableLayouts)
            val l = sdb.layouts.get(s)
            nondet lo = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(MAX_BLOCKS))
            nondet k = oneOf(0.to(6))
            val sq = if (k < 5) l.seq else if (k == 5) l.seq - 1 else 0
            runC(withSess(l.client,
                [ RPutfh(l.file),
                  RLayoutreturn({ sid: s, argSeq: sq, lo: lo,
                                  hi: imin(lo + len, MAX_BLOCKS) }) ]))
        },
    }

    action pnfsLayoutcommit = all {
        MINOR >= 1,
        usableLayouts.size() > 0,
        {
            nondet s = oneOf(usableLayouts)
            val l = sdb.layouts.get(s)
            nondet lo = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(2))
            runC(withSess(l.client,
                [ RPutfh(l.file),
                  RLayoutcommit({ sid: s, lo: lo,
                                  hi: imin(lo + len, MAX_BLOCKS) }) ]))
        },
    }

    // GETDEVICEINFO takes a deviceid4, and the only way a client learns one
    // is from a layout it already holds (RFC 8881 12.2.10 / 18.40): there is
    // no "enumerate the devices" op a client may rely on (GETDEVICELIST is
    // deprecated).  So against a pNFS server this is only reachable once some
    // layout exists -- that is when a harness driving a real MDS has a real
    // deviceid to send.  Against a server without pNFS the deviceid is never
    // looked at: the op is rejected as unsupported first, and that rejection
    // is worth generating, so the gate applies only where pNFS is on.
    action pnfsDeviceinfo = all {
        MINOR >= 1,
        not(caps.pnfs) or usableLayouts.size() > 0,
        readyClients.size() > 0,
        {
            nondet c = oneOf(readyClients)
            runC(withSess(c, [ RGetdeviceinfo ]))
        },
    }

    // A pNFS op against a non-pNFS profile: NFS4ERR_NOTSUPP expected.
    action pnfsNotsupp = all {
        MINOR >= 1,
        not(caps.pnfs),
        readyClients.size() > 0,
        files.size() > 0,
        {
            nondet c = oneOf(readyClients)
            nondet f = oneOf(files)
            runC(withSess(c,
                [ RPutfh(f),
                  RLayoutget({ rw: false, lo: 0, hi: 1, sel: SelAnon }) ]))
        },
    }

    // ------------------------------------------------------------------
    // NFSv4.2 + xattrs
    // ------------------------------------------------------------------

    action sparseAllocate = all {
        MINOR >= 2,
        files.size() > 0,
        genReady,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet off = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(2))
            if (delegOther(f, anyReady))
                runC(withSess(anyReady, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(f),
                      RAllocate({ sel: SelAnon, off: off,
                                  len: imin(len, MAX_BLOCKS - off) }) ]))
        },
    }

    action sparseDeallocate = all {
        MINOR >= 2,
        files.size() > 0,
        genReady,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet off = oneOf(0.to(MAX_BLOCKS - 1))
            nondet len = oneOf(1.to(2))
            if (delegOther(f, anyReady))
                runC(withSess(anyReady, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(f),
                      RDeallocate({ sel: SelAnon, off: off, len: len }) ]))
        },
    }

    action sparseSeek = all {
        MINOR >= 2,
        files.size() > 0,
        genReady,
        {
            nondet wm = oneOf(0.to(3))
            nondet wt = oneOf(FTYPES)
            nondet f = oneOf(wide(files, wm, wt))
            nondet off = oneOf(0.to(MAX_BLOCKS))
            nondet whatData = oneOf(Set(false, true))
            if (delegOtherWrite(f, anyReady))
                runC(withSess(anyReady, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(f),
                      RSeek({ sel: SelAnon, off: off, whatData: whatData }) ]))
        },
    }

    // COPY draws from the same pair set as CLONE so it runs against real
    // files with real open state.  It deliberately does NOT generate the
    // anonymous stateid: the model accepts it there but the reference server
    // rejects it (see opCopy), and that divergence is not this corpus's to
    // assert.
    action copyRange = all {
        MINOR >= 2,
        genReady,
        clonePairs.size() > 0,
        {
            nondet p = oneOf(clonePairs)
            val so = sdb.opens.get(p.src)
            val dofs = sdb.opens.get(p.dst)
            nondet dstOff = oneOf(0.to(MAX_BLOCKS - 1))
            nondet cnt = oneOf(1.to(2))
            // COPY has two outcome classes and only a handful of draws per
            // corpus to reach both, so pick between them rather than hoping a
            // uniform offset lands in each.  Drawing srcOff over the block
            // space alone did produce both -- the files these walks build are
            // a few blocks long, so most offsets ran past the source EOF --
            // but only barely, and any shift in the walk starved one class and
            // cost the ratchet a bucket.
            //
            // One draw in three aims inside the source, for NFS4_OK.  The rest
            // range over the block space, where a source offset past the
            // source size is NFS4ERR_INVAL (RFC 7862 15.2.3): opCopy predicts
            // that and the server validates the range, so the corpus asserts
            // it rather than suppressing the shape.
            val srcSize = fsGet(fs, so.file).sizeBlocks
            nondet wideOff = oneOf(0.to(MAX_BLOCKS - 1))
            nondet nearOff = oneOf(0.to(imax(0, srcSize - cnt)))
            nondet aimInside = oneOf(0.to(2))
            val srcOff = if (aimInside == 0 and srcSize >= cnt) nearOff
                         else wideOff
            if (delegOther(dofs.file, dofs.client) or
                delegOtherWrite(so.file, so.client))
                runC(withSess(dofs.client, [ RPutfh(dofs.file), RGetattr ]))
            else
                runC(withSess(dofs.client,
                    [ RPutfh(so.file), RSavefh, RPutfh(dofs.file),
                      RCopy({ srcSel: openSel(p.src), dstSel: openSel(p.dst),
                              srcOff: srcOff, dstOff: dstOff,
                              cnt: cnt }) ]))
        },
    }

    // READ_PLUS over a range that straddles written blocks, holes and EOF:
    // the interesting classifications all live near a sparse file's edges.
    action sparseReadPlus = all {
        MINOR >= 2,
        files.size() > 0,
        genReady,
        {
            nondet f = oneOf(files)
            nondet off = oneOf(0.to(MAX_BLOCKS))
            nondet len = oneOf(1.to(3))
            // Only opens carrying the read bit: READ (and so READ_PLUS)
            // through a write-only open is a MAY the model resolves as
            // NFS4ERR_OPENMODE, and the generator avoids that discretion
            // rather than assert either answer (see opRead).
            val opensOfF = usableOpens.filter(s =>
                sdb.opens.get(s).file == f and
                bitsOverlap(sdb.opens.get(s).access, 1))
            nondet useOpen = oneOf(Set(false, true))
            val sid = opensOfF.fold(-1, (a2, s) => imax(a2, s))
            val sel = if (useOpen and sid != -1) openSel(sid) else SelAnon
            val cid = if (useOpen and sid != -1) sdb.opens.get(sid).client
                      else anyReady
            val rcid = if (MINOR == 0) -1 else
                       (if (cid == -1) anyReady else cid)
            if (delegOtherWrite(f, if (rcid == -1) anyReady else rcid))
                runC(withSess(rcid, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(rcid,
                    [ RPutfh(f),
                      RReadPlus({ sel: sel, off: off, len: len }) ]))
        },
    }

    // IO_ADVISE is advisory and never mutates state, so it is generated
    // freely: it validates only a filehandle and a stateid.
    action ioAdvise = all {
        MINOR >= 2,
        files.size() > 0,
        genReady,
        {
            nondet f = oneOf(files)
            nondet off = oneOf(0.to(MAX_BLOCKS))
            nondet len = oneOf(1.to(2))
            nondet hint = oneOf(IO_ADVISE_HINTS)
            val opensOfF = usableOpens.filter(s => sdb.opens.get(s).file == f)
            nondet useOpen = oneOf(Set(false, true))
            val sid = opensOfF.fold(-1, (a2, s) => imax(a2, s))
            val sel = if (useOpen and sid != -1) openSel(sid) else SelAnon
            val cid = if (useOpen and sid != -1) sdb.opens.get(sid).client
                      else anyReady
            val acid = if (MINOR == 0) -1 else
                       (if (cid == -1) anyReady else cid)
            runC(withSess(acid,
                [ RPutfh(f),
                  RIoAdvise({ sel: sel, off: off, len: len, hint: hint }) ]))
        },
    }

    // WRITE_SAME, including the per-block-number arm the server rejects with
    // NFS4ERR_UNION_NOTSUPP before it looks at anything else.
    action writeSame = all {
        MINOR >= 2,
        files.size() > 0,
        genReady,
        {
            nondet f = oneOf(files)
            nondet off = oneOf(0.to(MAX_BLOCKS - 1))
            nondet blocks = oneOf(1.to(2))
            nondet pat = oneOf(BLOCK_SYMS)
            // Set literals deduplicate, so weight with an int draw: one in
            // four WRITE_SAMEs takes the per-block-number arm.
            nondet bnDraw = oneOf(0.to(3))
            val blocknum = (bnDraw == 0)
            val opensOfF = usableOpens.filter(s =>
                sdb.opens.get(s).file == f and
                bitsOverlap(sdb.opens.get(s).access, 2))
            nondet useOpen = oneOf(Set(false, true))
            val sid = opensOfF.fold(-1, (a2, s) => imax(a2, s))
            val sel = if (useOpen and sid != -1) openSel(sid) else SelAnon
            val cid = if (useOpen and sid != -1) sdb.opens.get(sid).client
                      else anyReady
            val wcid = if (MINOR == 0) -1 else
                       (if (cid == -1) anyReady else cid)
            if (delegOther(f, if (wcid == -1) anyReady else wcid))
                runC(withSess(wcid, [ RPutfh(f), RGetattr ]))
            else
                runC(withSess(wcid,
                    [ RPutfh(f),
                      RWriteSame({ sel: sel, off: off,
                                   blocks: imin(blocks, MAX_BLOCKS - off),
                                   pat: pat, blocknum: blocknum }) ]))
        },
    }

    // CLONE needs ONE client holding opens on TWO different files.  openNew
    // draws its client uniformly from readyClients, so two concurrent opens
    // almost never share a client and the pair never forms by chance.  This
    // action grows an existing client's open set instead, opening for BOTH
    // read and write so the new open can serve as either clone end.
    action cloneOpenPair = all {
        MINOR >= 2,
        usableOpens.size() > 0,
        liveInos.size() < MAX_OBJECTS,
        {
            nondet sp = oneOf(usableOpens)
            val o = sdb.opens.get(sp)
            nondet ow = oneOf(OPEN_OWNERS)
            nondet d = oneOf(dirs)
            nondet n = oneOf(NAMES)
            nondet m = oneOf(MODES)
            runC(withSess(o.client,
                [ RPutfh(d),
                  ROpen({ client: o.client, owner: ow,
                          oseq: oseqFor(o.client, ow),
                          claim: OCNull(n),
                          how: HUnchecked({ mode: m, truncate: false }),
                          access: 3, deny: 0 }),
                  RGetfh ]))
        },
    }

    // CLONE reflinks a source range into another file.  A minority of draws
    // use the anonymous stateid as the source instead of the open stateid,
    // which CLONE accepts as READ does (RFC 7862 15.13.3 -> RFC 8881 9.1.2).
    // Since stepData42 only opens with deny 0, the share-deny refusal
    // (anyDeny, NFS4ERR_LOCKED) is unreachable from this walk; the named
    // regressions cover it instead.
    action cloneRange = all {
        MINOR >= 2,
        genReady,
        clonePairs.size() > 0,
        {
            nondet p = oneOf(clonePairs)
            val so = sdb.opens.get(p.src)
            val dofs = sdb.opens.get(p.dst)
            nondet srcOff = oneOf(0.to(MAX_BLOCKS - 1))
            nondet dstOff = oneOf(0.to(MAX_BLOCKS - 1))
            nondet cnt = oneOf(0.to(2))
            // As above: one clone in four uses the anonymous stateid to
            // exercise CLONE's special-stateid acceptance path alongside the
            // ordinary open-stateid path, without starving either.
            nondet anonDraw = oneOf(0.to(3))
            val anon = (anonDraw == 0)
            val srcSel = if (anon) SelAnon else openSel(p.src)
            if (delegOther(dofs.file, dofs.client) or
                delegOtherWrite(so.file, so.client))
                runC(withSess(dofs.client, [ RPutfh(dofs.file), RGetattr ]))
            else
                runC(withSess(dofs.client,
                    [ RPutfh(so.file), RSavefh, RPutfh(dofs.file),
                      RClone({ srcSel: srcSel, dstSel: openSel(p.dst),
                               srcOff: srcOff, dstOff: dstOff,
                               cnt: cnt }) ]))
        },
    }

    action xattrSet = all {
        MINOR >= 2,
        genReady,
        files.size() > 0,
        {
            nondet o = oneOf(files)
            nondet n = oneOf(XATTR_NAMES)
            nondet v = oneOf(XATTR_SYMS)
            nondet how = oneOf(Set(XsCreate, XsReplace, XsEither))
            if (delegOther(o, anyReady))
                runC(withSess(anyReady, [ RPutfh(o), RGetattr ]))
            else
                runC(withSess(anyReady,
                    [ RPutfh(o), RSetxattr({ name: n, sym: v, how: how }) ]))
        },
    }

    action xattrGet = all {
        MINOR >= 2,
        genReady,
        files.size() > 0,
        {
            nondet o = oneOf(files)
            nondet n = oneOf(XATTR_NAMES)
            runC(withSess(anyReady, [ RPutfh(o), RGetxattr(n) ]))
        },
    }

    action xattrList = all {
        MINOR >= 2,
        genReady,
        files.size() > 0,
        {
            nondet o = oneOf(files)
            runC(withSess(anyReady, [ RPutfh(o), RListxattrs ]))
        },
    }

    action xattrRemove = all {
        MINOR >= 2,
        genReady,
        files.size() > 0,
        {
            nondet o = oneOf(files)
            nondet n = oneOf(XATTR_NAMES)
            if (delegOther(o, anyReady))
                runC(withSess(anyReady, [ RPutfh(o), RGetattr ]))
            else
                runC(withSess(anyReady, [ RPutfh(o), RRemovexattr(n) ]))
        },
    }

    // ------------------------------------------------------------------
    // Step distributions
    // ------------------------------------------------------------------

    // A confirmed 4.0 client that holds an open loses its lease.
    def leaseLostEligible: Set[ClientId] =
        sdb.clients.keys().filter(c =>
            sdb.clients.get(c).confirmed and
            not(sdb.lostClients.contains(c)) and
            sdb.opens.keys().exists(s => sdb.opens.get(s).client == c))

    action leaseLostOf(c: ClientId): bool = {
      val sdb2 = applyLeaseLost(sdb, c)
      // Files whose last pin was this client's state: reap orphans, as
      // CLOSE / DELEGRETURN do.
      val held = sdb.opens.keys().filter(s => sdb.opens.get(s).client == c)
                     .map(s => sdb.opens.get(s).file)
                 .union(sdb.delegs.keys().filter(s => sdb.delegs.get(s).client == c)
                     .map(s => sdb.delegs.get(s).file))
      all {
        // 4.0 only: 4.1+ (CREATE_SESSION, DESTROY_CLIENTID) does not model
        // a tombstone, so a direct call from a 4.1+ run is disabled.
        MINOR == 0,
        fs' = held.fold(fs, (acc, f) => maybeReap(acc, sdb2, f)),
        sdb' = sdb2,
        caps' = caps,
        tag' = tag,
        prev' = { valid: false, tag: tag, ops: [] },
        lastOp' = LLeaseLost({ client: c }),
        devHits' = Set(),
        advisedOpens' = advisedOpens,
      }
    }

    action leaseLost = all {
        MINOR == 0,
        leaseLostEligible.size() > 0,
        nondet c = oneOf(leaseLostEligible)
        leaseLostOf(c),
    }

    // Witness: an owner lost its lease, re-registered, and now holds a
    // confirmed open under its new clientid.  Explore under a 4.0 main
    // (e.g. nfs4_run.qnt --main=nfs4V40) with --step=stepLease
    // --invariant=noExpiredRecovery to stop at the first trace that reaches
    // it; under a 4.1+ main stepLease reduces to stepBody and it is never
    // reached.
    val expiredRecovered: bool =
        sdb.lostClients.exists(l =>
            sdb.clients.keys().exists(c =>
                not(sdb.lostClients.contains(c)) and
                sdb.clients.get(c).confirmed and
                sdb.clients.get(c).ownerSym == sdb.clients.get(l).ownerSym and
                // Same verifier: the client did not reboot (the bug's path).
                sdb.clients.get(c).verfSym == sdb.clients.get(l).verfSym and
                sdb.opens.keys().exists(s => sdb.opens.get(s).client == c and
                                             not(sdb.opens.get(s).needConfirm))))
    val noExpiredRecovery: bool = not(expiredRecovered)

    action stepBody = any {
        setupSetclientid,
        setupSetclientidConfirm,
        setupExchangeId,
        setupCreateSession,
        reclaimAgain,
        seqMisordered,
        replayPrev,
        destroySession,
        destroyClientid,
        nsLookup,
        nsLookupp,
        nsGetattr,
        nsAccess,
        nsReaddir,
        nsReadlink,
        nsCreate,
        nsRemove,
        nsRename,
        nsLink,
        nsSetattrMode,
        nsVerify,
        nsRenew,
        nsRestorefh,
        nsGetattrWide,
        nsSecinfo,
        nsVerifyWide,
        nsSetattrWide,
        nsBadName, nsBadName,
        nsCompoundTag, nsCompoundTag,
        nsUtf8Name, nsUtf8Name,
        nsBindConnToSession,
        nsSessionPosition,
        openNew,
        openFh,
        openConfirm,
        openDowngrade,
        closeOpen,
        openBadSeqid,
        openOddName,
        ioRead,
        ioWrite,
        ioCommit,
        ioSetattrSize,
        lockNew,
        lockExist,
        lockCheck,
        lockUnlock,
        lockFree,
        freeStateidOpen,
        lockReleaseOwner,
        lockIo,
        delegReturn,
        pnfsLayoutget,
        pnfsLayoutreturn,
        pnfsLayoutcommit,
        pnfsDeviceinfo,
        pnfsNotsupp,
        sparseAllocate,
        sparseDeallocate,
        sparseSeek,
        copyRange,
        xattrSet,
        xattrGet,
        xattrList,
        xattrRemove,
    }

    // Open/close/lock-heavy: exercises share matrices, upgrades,
    // downgades, seqid discipline and lock splitting.
    action stepStateBody = any {
        setupSetclientid, setupSetclientidConfirm,
        setupExchangeId, setupCreateSession,
        reclaimAgain,
        openNew, openNew, openNew, openFh, openConfirm, openConfirm,
        openDowngrade, openDowngrade, closeOpen, closeOpen, openBadSeqid,
        openOddName, openOddName,
        lockNew, lockNew, lockExist, lockCheck, lockUnlock, lockUnlock,
        lockFree, freeStateidOpen, lockReleaseOwner, delegReturn,
        lockIo, lockIo, ioRead, ioWrite,
        nsGetattr,
    }

    // The open/close/lock workload with TEST_STATEID mixed in, one draw in
    // three: stateids are created, upgraded, downgraded, closed and freed by
    // stepStateBody, and tested in between under the wildcard, the current,
    // the previous and the next seqid, by their owner and by other clients.
    // A flavour of its own so that a cell opts in with a batch and the
    // existing flavours' walks stay as they were.  4.1+ only: on 4.0 the
    // action is never enabled, so this reaches the steps stepState reaches
    // -- though not as the same seeded walk, since the draw is still among
    // three branches.  Walked under the invariants by
    // randomStateidWalkTest in nfs4Test.qnt.
    action stepStateidBody = any {
        stepStateBody, stepStateBody,
        testStateid,
    }

    // Namespace churn (the v3-style workload plus OPEN-created files).
    action stepNamespaceBody = any {
        setupSetclientid, setupSetclientidConfirm,
        setupExchangeId, setupCreateSession,
        nsCreate, nsCreate, nsRemove, nsRemove, nsRename, nsRename,
        nsLink, nsLink, openNew, closeOpen,
        nsLookup, nsLookupp, nsGetattr, nsReaddir,
        nsRestorefh, nsRenew, nsGetattrWide, nsSecinfo, nsVerifyWide,
        nsBadName, nsBadName,
        nsUtf8Name, nsUtf8Name,
        nsBindConnToSession,
    }

    // The namespace workload with invalid filehandles mixed in:
    // stepNamespaceBody creates and removes objects, which is what makes a
    // filehandle stale, and putfhStale and putfhBad present what it leaves
    // behind.  putfhStale is listed twice because it is the one with variety
    // -- which object went, and which operation follows -- though it cannot
    // be drawn at all until something has been removed and reaped, so a walk
    // still presents more bad handles than stale ones; a bad handle is the
    // same compound every time.  openConfirm is here because a file is
    // reaped only once its last open is closed, closeOpen needs a confirmed
    // open, and stepNamespaceBody draws closeOpen but never openConfirm:
    // without it no file opened in a 4.0 walk is ever closed.  Opens are
    // still rare in a 4.0 walk, so staleFilehandleRegression is what
    // presents a removed regular file there.  A flavour of its own, for the
    // reason stepStateidBody gives.
    action stepFilehandleBody = any {
        stepNamespaceBody, stepNamespaceBody, stepNamespaceBody,
        stepNamespaceBody, stepNamespaceBody,
        putfhStale, putfhStale, putfhBad, openConfirm,
    }

    // Delegation lifecycle: grants, cross-client conflicts (recall +
    // NFS4ERR_DELAY), returns and retried opens.  Both clients collide on
    // the small NAMES set, so A-holds/B-breaks sequences arise routinely;
    // delegReturn is weighted up so DELAYed victims get unblocked and the
    // retried OPEN's grant path is reached.
    // Delegation lifecycle: grants, cross-client open/remove breaks
    // (recall + NFS4ERR_DELAY), returns and retried opens, plus the
    // holder's own I/O through its delegation stateid (delegIo) -- READ,
    // WRITE, both kinds of SETATTR and the 4.2 sparse ops, which is what a
    // Linux client sends under a delegation.  Data-path coherency of
    // cached writes and recall flushes against the model's block map is a
    // deeper layer left to a follow-on; nsGetattr is the one read here, and
    // it only observes the change attribute the lifecycle already tracks.
    action stepDelegBody = any {
        setupSetclientid, setupSetclientidConfirm,
        setupExchangeId, setupCreateSession,
        delegOpenNew, delegOpenNew, delegOpenNew,
        delegBreakOpen, delegBreakOpen, delegBreakOpen,
        delegBreakRemove, delegBreakRemove,
        delegReturn, delegReturn, delegReturn, delegReturn,
        delegIo, delegIo, delegIo,
        delegCopy, delegCopy,
        closeOpen, closeOpen,
        nsGetattr, nsGetattr,
    }

    // pNFS-focused: the layout lifecycle (get / return / commit /
    // deviceinfo) against the opens and namespace churn that create and
    // invalidate layouts.  LAYOUTGET is weighted up because every other
    // layout op needs a layout to exist first, and the file set is small so
    // the two clients collide on the same files routinely -- which is where
    // layout recall and cross-client stateid handling live.
    action stepPnfs = any {
        setupExchangeId, setupCreateSession,
        reclaimComplete,
        nsCreate, nsRemove, nsGetattr,
        openNew, openNew, openFh, closeOpen,
        pnfsLayoutget, pnfsLayoutget, pnfsLayoutget, pnfsLayoutget,
        pnfsLayoutreturn, pnfsLayoutreturn,
        pnfsLayoutcommit, pnfsLayoutcommit,
        pnfsDeviceinfo, pnfsDeviceinfo,
        ioRead, ioWrite, ioCommit, ioSetattrSize,
    }

    // Data-path heavy: I/O, sparse ops, copies, layouts.
    // Deny-free OPEN for the RFC 7862 data flavor.  Share-conflict semantics
    // are stepState's subject; here a deny-mode open only drives the server
    // into a persistent NFS4ERR_DELAY on a later OPEN -- which reproduces
    // with none of the 7862 operations present, so it is pre-existing and not
    // this flavor's to chase.
    action openNoDeny = all {
        readyClients.size() > 0,
        liveInos.size() < MAX_OBJECTS,
        {
            nondet c = oneOf(readyClients)
            nondet ow = oneOf(OPEN_OWNERS)
            nondet d = oneOf(dirs)
            nondet n = oneOf(NAMES)
            nondet acc = oneOf(Set(1, 2, 3))
            nondet m = oneOf(MODES)
            runC(withSess(c,
                [ RPutfh(d),
                  ROpen({ client: c, owner: ow, oseq: oseqFor(c, ow),
                          claim: OCNull(n),
                          how: HUnchecked({ mode: m, truncate: false }),
                          access: acc, deny: 0 }),
                  RGetfh ]))
        },
    }

    // RFC 7862 data operations (READ_PLUS, IO_ADVISE, WRITE_SAME, CLONE).
    //
    // A dedicated flavor rather than an addition to stepData: these four
    // want a differently-shaped file than stepData's I/O mix produces.  The
    // draws deliberately build it -- files (nsCreate), opens on two files
    // for one client (cloneOpenPair), written blocks (ioWrite) and
    // holes/unwritten extents (sparseAllocate, sparseDeallocate) -- so that
    // READ_PLUS has both DATA and HOLE runs to classify and CLONE has a
    // source with something in it.  Folding that into stepData would dilute
    // both mixes.
    action stepData42 = any {
        setupExchangeId, setupCreateSession,
        reclaimComplete, reclaimComplete,
        nsCreate, nsCreate,
        openNoDeny, openNoDeny, cloneOpenPair, cloneOpenPair, closeOpen,
        ioWrite, ioWrite, ioRead,
        sparseReadPlus, sparseReadPlus, sparseReadPlus,
        ioAdvise, ioAdvise,
        writeSame, writeSame, writeSame,
        cloneRange, cloneRange, cloneRange,
        nsGetattr,
    }

    // I/O and the per-file operations built on it.
    //
    // openConfirm is load-bearing on 4.0, where an unconfirmed open is
    // unusable: without it every I/O in a 4.0 walk falls back to the
    // anonymous stateid and the open-stateid paths of READ, WRITE, COMMIT and
    // SETATTR-size go untouched.  (4.1+ needs no counterpart -- reclaimFirst
    // already takes the walk out of grace before this body runs.)
    action stepDataBody = any {
        setupSetclientid, setupSetclientidConfirm,
        setupExchangeId, setupCreateSession,
        openNew, openConfirm, closeOpen,
        ioRead, ioRead, ioWrite, ioWrite, ioCommit, ioSetattrSize,
        sparseAllocate, sparseDeallocate, sparseSeek, sparseSeek,
        copyRange, copyRange,
        pnfsLayoutget, pnfsLayoutget, pnfsLayoutreturn, pnfsLayoutcommit,
        xattrSet, xattrGet, xattrList, xattrRemove,
        nsGetattr,
    }

    // Object-type matrix.  Every other flavor reaches a mistyped target only
    // at the wide() rate; here that is the whole point, so each type-gated op
    // is weighted up and the create mix (which is what makes all seven types
    // exist at once) is weighted highest.  nsRemove stays at weight 1:
    // MAX_OBJECTS is 12 and the matrix needs the types alive together.
    action stepTypesBody = any {
        setupSetclientid, setupSetclientidConfirm,
        setupExchangeId, setupCreateSession,
        nsCreate, nsCreate, nsCreate, nsCreate, nsCreate,
        nsReadlink, nsReadlink, nsReadlink,
        nsVerifyWide, nsVerifyWide,
        nsBadName,
        ioRead, ioRead, ioWrite, ioWrite, ioCommit, ioCommit,
        ioSetattrSize, ioSetattrSize, nsSetattrMode,
        lockCheck, lockCheck, lockCheck,
        nsRemove, nsRename, nsLink, openNew, closeOpen,
        nsGetattr, nsGetattrWide, nsGetattrWide,
        nsAccess, nsReaddir, nsLookup, nsLookupp,
    }

    // The public flavor names -- CMake passes these to `--step=`, so they
    // must not change.  Each is its body behind the reclaim-first wrapper:
    // under 4.1+ a ready client that still owes its RECLAIM_COMPLETE sends
    // it (or probes the grace gate with an OPEN that must fail GRACE)
    // before the flavor's real workload starts, so that workload runs
    // against a server that has left grace.  Under 4.0 there is no grace
    // window, reclaimPending is always false, and each of these is exactly
    // its body.
    action step          = if (reclaimPending) reclaimFirst else stepBody
    // Opt-in flavor: the random walk plus lease loss.  Kept out of `step`
    // because a lease-loss event needs harness support (the server must be
    // made to drop the lease), which not every harness has.
    action stepLease     = if (reclaimPending) reclaimFirst
                           else any { leaseLost, stepBody }
    action stepState     = if (reclaimPending) reclaimFirst else stepStateBody
    action stepStateid   = if (reclaimPending) reclaimFirst else stepStateidBody
    action stepNamespace = if (reclaimPending) reclaimFirst else stepNamespaceBody
    action stepFilehandle = if (reclaimPending) reclaimFirst else stepFilehandleBody
    action stepDeleg     = if (reclaimPending) reclaimFirst else stepDelegBody
    action stepData      = if (reclaimPending) reclaimFirst else stepDataBody
    action stepTypes     = if (reclaimPending) reclaimFirst else stepTypesBody

    // ------------------------------------------------------------------
    // Invariants
    // ------------------------------------------------------------------

    // Protocol state only ever references live inodes (unlinked-but-open
    // files stay alive as orphans until their last pin drops).
    val statePinsLive = pinnedInos(sdb).forall(f => fsLive(fs, f))

    // An orphan (nlink 0) is always pinned by some state.
    val orphansPinned =
        fsNonDirs(fs).forall(f =>
            fs.inodes.get(f).nlink > 0 or pinnedInos(sdb).contains(f))

    // 4.1+ configurations never create 4.0 owner-seqid state and
    // vice-versa sessions never exist under 4.0.
    val minorSeparation =
        (MINOR >= 1 or sdb.sessions.keys().size() == 0) and
        (MINOR == 0 or sdb.oo40.keys().size() == 0)

    // Capability gating: no pNFS/xattr/4.2 state or results can exist when
    // the capability is off.
    val capsRespected =
        (caps.pnfs or sdb.layouts.keys().size() == 0)

    // Named aliases so `quint run --invariant=...` can bisect a violation
    // from the instance modules (imports are not re-exported).
    val invFs = fsInv(fs)
    val invSdb = sdbInv(sdb)

    val inv = invFs and invSdb and statePinsLive and
              orphansPinned and minorSeparation and capsRespected
    // Named regressions are exported as ordinary ITF traces by a configured
    // cell. They cover rare transitions without changing the random walk.
    run coverageBootRun =
        init
            .then(if (MINOR == 0)
                runC([RSetclientid({ownerSym: 1, verfSym: 1, tok: 1})])
                else runC([RExchangeId({ownerSym: 1, verfSym: 1})]))
            .then(if (MINOR == 0)
                runC([RSetclientidConfirm({client: 0, tok: 1})])
                else runC([RCreateSession({client: 0, csaSeq: 1, backChan: true})]))
            .then(if (MINOR == 0) runC([RPutfh(ROOT), RGetattr])
                else runC(withSess(0, [RReclaimComplete])))

    // RFC 7530 9.6.3.2: a 4.0 client whose lease was cancelled and whose
    // state was released re-registers with SETCLIENTID +
    // SETCLIENTID_CONFIRM "in order to establish a new clientid".  A client
    // that did not reboot presents the SAME verifier, so this is the
    // callback-update shape on the wire, yet the server must not hand back
    // the dead clientid: the new OPEN and OPEN_CONFIRM must succeed.
    run expiredClientRecoveryRegression =
        coverageBootRun
            .then(runC([RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("a"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh]))
            .then(runC([RPutfh(1), ROpenConfirm({sid: 0, oseq: 2})]))
            .then(leaseLostOf(0))
            .then(runC([RPutfh(1), RClose({sid: 0, argSeq: 0, oseq: 3})]))
            .then(runC([RSetclientid({ownerSym: 1, verfSym: 1, tok: 50})]))
            .then(runC([RSetclientidConfirm({client: 1, tok: 50})]))
            .then(runC([RPutfh(ROOT),
                ROpen({client: 1, owner: 1, oseq: 1, claim: OCNull("b"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh]))
            .then(runC([RPutfh(2), ROpenConfirm({sid: 1, oseq: 2})]))
            .expect(expiredRecovered)

    run typeCoverageRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                RCreate({ctype: FFifo, name: "fifo", mode: 420, target: ""}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(1), RRead({sel: SelAnon, off: 0, len: 1})])))
            .then(runC(withSess(0, [RPutfh(1), RWrite({sel: SelAnon, off: 0, len: 1, pat: 1, stable: 2})])))
            .then(runC(withSess(0, [RPutfh(1), RSetattr({sel: SelAnon, mode: -1, sizeBlocks: 1})])))

    run copyCoverageRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(1),
                RWrite({sel: SelAnon, off: 0, len: 2, pat: 2, stable: 2})])))
            .then(runC(withSess(0, [RPutfh(1), RNverifySize(2), RGetattr])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RCopy({srcSel: SelAnon, dstSel: SelAnon, srcOff: 0, dstOff: 1, cnt: 2})])))
            .then(runC(withSess(0, [RPutfh(2), RRead({sel: SelAnon, off: 0, len: 3})])))

    // CLONE naming a real OPEN stateid, but against the wrong filehandle.
    // cloneSidGate resolves the SelRef via checkSid (which succeeds -- the
    // stateid was genuinely allocated) and then compares the file the
    // stateid names against the operation's filehandle (fOf != fh), so
    // this is NFS4ERR_BAD_STATEID for a different reason than an unknown
    // sid: a stateid that is valid, just not for this file (RFC 8881
    // 8.2.4). Using a real stateid acquired through OPEN keeps this
    // scenario replayable end-to-end against the live server.
    //
    // SAVED_FH ("src") and CURRENT_FH ("dst") are kept distinct from each
    // other, and both distinct from the file the stateid actually names
    // ("third"), so this exercises a single isolated condition: a
    // genuinely valid stateid used with the wrong filehandle. Using a
    // common filehandle for both CLONE endpoints would additionally trip
    // Chimera's same-file overlap check (RFC 7862 15.13.3) ahead of
    // stateid validation, conflating two independently-valid errors
    // (NFS4ERR_INVAL vs. NFS4ERR_BAD_STATEID) whose relative precedence
    // the RFC does not define -- undermining this regression's purpose of
    // pinning down BAD_STATEID specifically.
    run cloneBadStateidRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 3, oseq: 0, claim: OCNull("third"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            // SAVED_FH is "src" (fh 1), CURRENT_FH is "dst" (fh 2) -- two
            // distinct files, so no overlap check can fire -- but the
            // source selector names the OPEN stateid for "third" (fh 3): a
            // valid stateid used with the wrong filehandle.
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: SelRef({sid: 2, kind: KOpen, argSeq: 0}),
                        dstSel: SelAnon,
                        srcOff: 0, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == E_BAD_STATEID
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })

    // TEST_STATEID, every answer the model predicts, in one fixed trace (4.1+
    // cells only).  The stepStateid walk reaches NFS4ERR_OLD_STATEID only
    // after an open or a lock stateid's seqid has advanced and never
    // presents a closed stateid at all, and a cell without a stepStateid
    // batch draws no TEST_STATEID from any walk, so the shapes are exported
    // deterministically.  Open stateid 0 is opened and upgraded (seqid 2),
    // then tested by its owner under each of tsSel's four picks together
    // with both special stateids; tested by a second client under the same
    // four picks; closed; and tested again.  Replayed by
    // harness/nfs/nfs4_replay.py, picks 0 and 1 are both the current seqid
    // (see tsSel), so each client presents the current seqid twice, the
    // previous one and the next one.
    run testStateidRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("ts"),
                       how: HUnchecked({mode: 420, truncate: false}),
                       access: 1, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("ts"),
                       how: HNoCreate, access: 2, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RTestStateid([
                tsSel(0, 0), tsSel(0, 1), tsSel(0, 2), tsSel(0, 3),
                SelAnon, SelBypass])])))
            .then(runC([RExchangeId({ownerSym: 2, verfSym: 1})]))
            .then(runC([RCreateSession({client: 1, csaSeq: 1, backChan: true})]))
            .then(runC(withSess(1, [RReclaimComplete])))
            .then(runC(withSess(1, [RTestStateid([
                tsSel(0, 0), tsSel(0, 1), tsSel(0, 2), tsSel(0, 3)])])))
            .then(runC(withSess(0, [RPutfh(1),
                RClose({sid: 0, argSeq: 0, oseq: 0})])))
            .then(runC(withSess(0, [RTestStateid([
                SelRef({sid: 0, kind: KOpen, argSeq: 0}),
                SelRef({sid: 0, kind: KOpen, argSeq: 2})])])))

    // Filehandles a server must refuse, in one fixed trace: a directory, a
    // symbolic link and a regular file are created and removed, and each
    // handle is presented again (NFS4ERR_STALE), the file's to GETATTR and
    // READDIR and the directory's to LOOKUPP as well; then bytes that never
    // were a filehandle (NFS4ERR_BADHANDLE), and last the root's own handle,
    // to see that the refusals left the server serving.  The file is opened,
    // confirmed at 4.0, its delegation returned where the cell serves one,
    // and closed before its name goes, so no state pins it: a file deleted
    // while a client still holds its handle is the common case, and servers
    // treat it apart from a directory.  A cell without a stepFilehandle
    // batch draws no invalid filehandle from any walk, so the shapes are
    // exported deterministically.  staleDirLinkFilehandleRegression below
    // is the same without the regular file.
    run staleFilehandleRegression =
        staleDirAndLink
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("sf"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .then({
                val ds = sdb.delegs.keys().filter(s => sdb.delegs.get(s).file == 3)
                val ret = if (ds.size() == 0) []
                          else [RDelegreturn({sid: ds.fold(-1, (_, s) => s),
                                              kind: KDeleg, argSeq: 0})]
                if (MINOR == 0)
                    runC([RPutfh(3), ROpenConfirm({sid: 0, oseq: 2})].concat(ret))
                else runC(withSess(0, [RPutfh(3), RGetattr].concat(ret)))
            })
            .then(runC(withSess(0, [RPutfh(3),
                RClose({sid: 0, argSeq: 0, oseq: 3})])))
            .then(runC(withSess(0, [RPutfh(ROOT), RRemove("sf")])))
            .expect(staleInos == Set(1, 2, 3))
            .then(runC(withSess(0, [RPutfh(3), RGetattr])))
            .then(runC(withSess(0, [RPutfh(3), RReaddir])))
            .then(staleFilehandleEnd)

    // staleFilehandleRegression without the regular file, for a server that
    // still serves a regular file's handle for a moment after its last CLOSE
    // and its REMOVE.  knfsd before Linux 6.9 is one: its threads are kernel
    // threads, so the final fput of the file it held for the OPEN is put off
    // to a workqueue (fs/file_table.c), and REMOVE does not wait for it on a
    // local file system.  Until it runs, the inode is still cached and the
    // handle still decodes, so whether the GETATTR after the REMOVE gets
    // NFS4ERR_STALE depends on timing.  A directory and a symbolic link are
    // never opened, so their handles are stale as soon as their names go.
    // Since 6.9 nfsd closes its files with nfsd_filp_close() (fs/nfsd/vfs.c),
    // which finishes the last close before returning, so the handle should
    // be stale as soon as the REMOVE is done.  The knfsd configs use this
    // scenario because CI runs a 6.8 kernel; on a newer one they can try
    // staleFilehandleRegression again.
    run staleDirLinkFilehandleRegression =
        staleDirAndLink
            .expect(staleInos == Set(1, 2))
            .then(staleFilehandleEnd)

    // The start of both stale-filehandle scenarios: a directory and a
    // symbolic link are created and removed, and each handle is presented
    // again (NFS4ERR_STALE).
    action staleDirAndLink =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                RCreate({ctype: FDir, name: "sd", mode: 493, target: ""}),
                RGetfh])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                RCreate({ctype: FLnk, name: "sl", mode: 511, target: "t"}),
                RGetfh])))
            .then(runC(withSess(0, [RPutfh(ROOT), RRemove("sd")])))
            .then(runC(withSess(0, [RPutfh(ROOT), RRemove("sl")])))
            .then(runC(withSess(0, [RPutfh(1), RGetattr])))
            .then(runC(withSess(0, [RPutfh(2), RGetfh])))

    // The end of both: LOOKUPP from the removed directory, bytes that never
    // were a filehandle (NFS4ERR_BADHANDLE), and last the root's own handle,
    // to see that the refusals left the server serving.
    action staleFilehandleEnd =
        runC(withSess(0, [RPutfh(1), RLookupp]))
            .then(runC(withSess(0, [RPutfhBad, RGetattr])))
            .then(runC(withSess(0, [RPutfh(ROOT), RGetattr])))

    // SECINFO of an over-long name.  The random walk reaches it only when
    // nsBadName draws both its SECINFO arm and NLONG (one draw in 133), which
    // the old corpus did twice and a corpus with lockIo in the mix did not
    // at all; a bucket that comes and goes with the seed is no gate, so the
    // shape is exported deterministically instead of re-rolling the walk.
    run secinfoNameTooLongRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT), RSecinfo("NLONG")])))

    // EXCLUSIVE4 OPEN of a name that is a directory.  RFC 7530 16.16.4 lists
    // NFS4ERR_EXIST and the target's own type error for a create that must
    // not clobber, without ordering them, and the servers split: this is the
    // one shape that exercises G4-open-type-before-exist (ganesha answers
    // the type error on the exclusive arm; the model's reading is EXIST).
    // The random walk reaches it only when openNew draws EXCLUSIVE4 against
    // a name that currently holds a directory, which a cell's corpus can
    // stop doing from one seed to the next -- and a cell that enables the
    // deviation without exercising it fails devliveness.
    run openExclusiveOverDirRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                RCreate({ctype: FDir, name: "dir", mode: 493, target: ""})])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("dir"),
                       how: HExclusive({verf: 1}), access: 1, deny: 0})])))

    // Exclusive creates and their same-verifier retries, in both exclusive
    // createmodes.  Each successful one keeps its verifier in time_access/
    // time_modify and must name them in attrset (SOpen.attrsetTimes), which
    // the replay checks.  The random walk reaches an EXCLUSIVE4 retry only
    // now and then and does not draw EXCLUSIVE4_1 at all, so a cell that
    // lists this run checks both createmodes, create and retry, whatever the
    // seed.  Owners 1 and 2 keep a 4.0 replay free of OPEN_CONFIRM: each
    // owner opens once.  EXCLUSIVE4_1 exists from 4.1 on, so a 4.0 replay
    // reads the root instead.
    run exclusiveCreateAttrsetRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("a"),
                       how: HExclusive({verf: 1}), access: 1, deny: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 1, claim: OCNull("a"),
                       how: HExclusive({verf: 1}), access: 1, deny: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .then(if (MINOR == 0) runC([RPutfh(ROOT), RGetattr])
                  else runC(withSess(0, [RPutfh(ROOT),
                      ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("b"),
                             how: HExclusive41({verf: 1, mode: 420}),
                             access: 1, deny: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .then(if (MINOR == 0) runC([RPutfh(ROOT), RGetattr])
                  else runC(withSess(0, [RPutfh(ROOT),
                      ROpen({client: 0, owner: 2, oseq: 1, claim: OCNull("b"),
                             how: HExclusive41({verf: 1, mode: 420}),
                             access: 1, deny: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })

    // A COMPOUND carrying the 256-byte NLONG tag.  Whether a server caps the
    // tag length is a recorded deviation (G4-compound-tag-length-limit, see
    // tagStatus); which walks send the tag is one rare draw of nsCompoundTag
    // per trace, so the cells that enable the deviation export the shape and
    // the liveness gate stops depending on the seed.
    run compoundTagTooLongRegression =
        coverageBootRun
            .then(runTagged("NLONG", withSess(0, [RPutrootfh])))

    // K4-open-replaces-unconfirmed-owner, exported by the knfsd 4.0 cell.
    // Owner 1 opens "a" and never confirms; an in-sequence OPEN of "b" by
    // the same owner either leaves the first open alone (the standard) or
    // releases it (the Linux server).  OPEN_CONFIRM of the first stateid
    // then tells the two apart without touching a removed file, so the
    // server's deferred close cannot race the answer: NFS4_OK to the
    // standard, NFS4ERR_BAD_STATEID to the Linux server.
    run unconfirmedOwnerReopenRegression = {
        val replaces = DEVS.contains("K4-open-replaces-unconfirmed-owner")
        coverageBootRun
            .then(runC([RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("a"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh]))
            .then(runC([RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 2, claim: OCNull("b"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh]))
            .expect(sdb.opens.keys().contains(0) == not(replaces))
            .then(runC([RPutfh(1), ROpenConfirm({sid: 0, oseq: 3})]))
            .expect(match lastOp {
                        | LCompound(l) =>
                            l.status == (if (replaces) E_BAD_STATEID else OK)
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
    }

    // K4-open-replaces-unconfirmed-owner must not take the OPEN's own
    // current filehandle with it.  Owner 1 opens "a" without confirming and
    // removes it, so only that open keeps the file; the same owner's next
    // OPEN is then sent with the orphan as its current filehandle.  The
    // Linux server releases the owner but the compound still holds the
    // handle PUTFH verified, so the OPEN fails on its type, NFS4ERR_NOTDIR,
    // just as it does where the owner survives.  The orphan is reaped once
    // the OPEN is done, and the walk never sees it again.
    run unconfirmedOwnerReopenOrphanCfhRegression =
        coverageBootRun
            .then(runC([RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("a"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh]))
            .then(runC([RPutfh(ROOT), RRemove("a")]))
            .then(runC([RPutfh(1),
                ROpen({client: 0, owner: 1, oseq: 2, claim: OCNull("b"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0})]))
            .expect(match lastOp {
                        | LCompound(l) => l.status == E_NOTDIR
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .expect(fsLive(fs, 1) ==
                    not(DEVS.contains("K4-open-replaces-unconfirmed-owner")))

    // K4-lock-new-owner-reuses-state, pinned without the random walk.  Lock
    // owner 6 holds a read lock on "a" through open 0 and owner 7 a write
    // lock beside it; owner 6 then sends new_lock_owner=TRUE again, both
    // seqids in sequence.  The standard refuses that with NFS4ERR_BAD_SEQID;
    // the Linux server hands back owner 6's lock stateid with the new range
    // merged in.  Its next such LOCK runs into owner 7's lock, and the
    // NFS4ERR_DENIED consumes the lock-owner seqid as well as the open-owner
    // one, so the LOCK through the lock stateid that follows carries seqid 4.
    // Where the standard refused the first, the BAD_SEQID consumed nothing,
    // so the two requests after it are out of sequence and refused for that.
    run lockNewOwnerReusesStateRegression = {
        val reuses = DEVS.contains("K4-lock-new-owner-reuses-state")
        coverageBootRun
            .then(runC([RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 1, claim: OCNull("a"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh]))
            .then(runC([RPutfh(1), ROpenConfirm({sid: 0, oseq: 2})]))
            .then(runC([RPutfh(1),
                RLock({wr: false, lo: 0, hi: 2, newOwner: true, openSid: 0,
                       lockSid: -1, lockOwner: 6, oseq: 3, lseq: 1})]))
            .then(runC([RPutfh(1),
                RLock({wr: true, lo: 4, hi: 6, newOwner: true, openSid: 0,
                       lockSid: -1, lockOwner: 7, oseq: 4, lseq: 1})]))
            .then(runC([RPutfh(1),
                RLock({wr: false, lo: 2, hi: 4, newOwner: true, openSid: 0,
                       lockSid: -1, lockOwner: 6, oseq: 5, lseq: 2})]))
            .expect(match lastOp {
                        | LCompound(l) =>
                            l.status == (if (reuses) OK else E_BAD_SEQID)
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .then(runC([RPutfh(1),
                RLock({wr: false, lo: 4, hi: 5, newOwner: true, openSid: 0,
                       lockSid: -1, lockOwner: 6, oseq: 6, lseq: 3})]))
            .expect(match lastOp {
                        | LCompound(l) =>
                            l.status == (if (reuses) E_DENIED else E_BAD_SEQID)
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .then(runC([RPutfh(1),
                RLock({wr: false, lo: 0, hi: 1, newOwner: false, openSid: -1,
                       lockSid: 1, lockOwner: 6, oseq: 0, lseq: 4})]))
            .expect(match lastOp {
                        | LCompound(l) =>
                            l.status == (if (reuses) OK else E_BAD_SEQID)
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
    }

    // Concrete stateids keep this regression focused on source bounds.
    // Resolve by file because open stateid numbering differs across configs:
    // dst has sid 1 without delegations and sid 2 when src grants one.
    def cloneBoundaryOpen(f: Ino): SidSel =
        openSel(newestSid(usableOpens.filter(s => sdb.opens.get(s).file == f)))

    // Concrete open stateids keep I/O with the delegation holder, avoiding
    // anonymous self-recalls. Unlike cloneSrcOffsetEofBoundaryTest, this run
    // checks destination content and lives in nfs4 for named replay export.
    run cloneEofBoundaryRegression =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(1),
                RWrite({sel: cloneBoundaryOpen(1), off: 0, len: 1,
                        pat: 1, stable: 0}),
                RWrite({sel: cloneBoundaryOpen(1), off: 1, len: 1,
                        pat: 2, stable: 0})])))
            .expect(fsGet(fs, 1).sizeBlocks == 2)
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}), RGetfh])))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: cloneBoundaryOpen(1), dstSel: cloneBoundaryOpen(2),
                        srcOff: 1, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .expect(fsGet(fs, 2).sizeBlocks == 1 and fsGet(fs, 2).blocks.get(0) == BData(2))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: cloneBoundaryOpen(1), dstSel: cloneBoundaryOpen(2),
                        srcOff: 2, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .expect(fsGet(fs, 2).sizeBlocks == 1 and fsGet(fs, 2).blocks.get(0) == BData(2))
            // At EOF, a positive explicit count must fail rather than no-op.
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: cloneBoundaryOpen(1), dstSel: cloneBoundaryOpen(2),
                        srcOff: 2, dstOff: 0, cnt: 1})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == E_INVAL
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .expect(fsGet(fs, 2).sizeBlocks == 1 and fsGet(fs, 2).blocks.get(0) == BData(2))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: cloneBoundaryOpen(1), dstSel: cloneBoundaryOpen(2),
                        srcOff: 3, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == E_INVAL
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            .expect(fsGet(fs, 2).sizeBlocks == 1 and fsGet(fs, 2).blocks.get(0) == BData(2))
            // Replay compares the cloned bytes with the live server response.
            .then(runC(withSess(0, [RPutfh(2),
                RRead({sel: cloneBoundaryOpen(2), off: 0, len: 2})])))

    // CLONE sourced from a granted READ delegation's stateid, pinned without
    // the random walk.  coverageBootRun's CREATE_SESSION already asserts the
    // backchannel, so client 0's first eligible OPEN grants its delegation
    // immediately (K1, nfs4_deleg_probe.c) rather than on a second open --
    // the only way to reach a delegation stateid deterministically in one
    // shot.  Owner 1 opens "src" for READ only, which delegGrant hands a
    // READ delegation (DRead, not DWrite: othersOpenWrite/otherWriteDeleg are
    // both false on a fresh file, so the access==1 branch is taken over the
    // access>=2 one).  Owner 2 opens "dst" with access 3, so dst draws a
    // WRITE delegation (sid 3).  sids are assigned by one global counter in
    // open/lock/deleg order, so this is exactly reproducible: 0 is src's
    // open stateid, 1 is the delegation just granted on src, 2 is dst's
    // open stateid.  The CLONE then names that delegation stateid (argSeq
    // 0, the "current seqid" convention -- RFC 8881 8.2.2 -- not related to
    // cl_count) as its source -- a stateid cloneSidGate accepts like any
    // other KDeleg selector -- and dst's own open stateid as its
    // destination.  Nothing here is a deviation: RFC 7862 has no carve-out
    // for a delegation stateid as a CLONE source, so OK is the only
    // conformant answer.
    run cloneDelegSourceZeroCount =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(1) and
                    sdb.delegs.get(1).file == 1 and
                    not(sdb.delegs.get(1).isWrite))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: delegSel(1), dstSel: openSel(2),
                        srcOff: 0, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            // cnt: 0 on a freshly-created, still-empty src derives to a
            // zero-length clone (RFC 7862 15.13.3): a true no-op, so both
            // files stay at size 0.
            .expect(fsGet(fs, 1).sizeBlocks == 0 and
                    fsGet(fs, 2).sizeBlocks == 0)

    // Same shape as cloneDelegSourceZeroCount, but cl_count != 0: the source
    // range is a bounded extent rather than "to EOF".  CLONE must not treat
    // a delegation source stateid specially based on cnt -- the stateid
    // validation and the range semantics are orthogonal -- so this is still
    // OK.
    //
    // The source needs content before the delegation is granted: writing
    // through SelAnon *after* client 0 already holds the READ delegation on
    // "src" is a server-side deviation (RFC 8881 8.2.5's last paragraph) --
    // the special-stateid WRITE is admitted under the implicit claim, which
    // never coalesces with the delegation-holding client, so it looks like a
    // conflicting writer and starts a self-recall that the synchronous
    // replayer can't service, revoking its own delegation before CLONE runs.
    // So instead: open "src" read+write first (earning src a WRITE
    // delegation instead, since access >= 2 and the file has no other
    // opens/delegations), write 2 blocks through *that* open's own stateid
    // (not anonymous -- it is unambiguously the delegation holder's own I/O),
    // close the open and return the WRITE delegation, then re-open "src"
    // read-only to obtain the READ delegation actually under test. sids: 0 is
    // the first (read+write) open, 1 its WRITE delegation (both retired
    // before CLONE), 2 the second (read-only) open, 3 its READ delegation,
    // 4 is dst's open stateid. The write and clone counts stay within
    // MAX_BLOCKS (6) like every other block-level draw in this model.
    run cloneDelegSourceNonzeroCount =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(1) and
                    sdb.delegs.get(1).file == 1 and
                    sdb.delegs.get(1).isWrite)
            .then(runC(withSess(0, [RPutfh(1),
                RWrite({sel: openSel(0), off: 0, len: 2, pat: 1, stable: 2})])))
            .then(runC(withSess(0, [RPutfh(1),
                RClose({sid: 0, argSeq: 0, oseq: oseqFor(0, 1)})])))
            .then(runC(withSess(0, [RPutfh(1),
                RDelegreturn({sid: 1, kind: KDeleg, argSeq: 0})])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("src"),
                       how: HNoCreate, access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(3) and
                    sdb.delegs.get(3).file == 1 and
                    not(sdb.delegs.get(3).isWrite))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 3, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: delegSel(3), dstSel: openSel(4),
                        srcOff: 0, dstOff: 0, cnt: 2})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            // Reflink content check: dst ("file" 2) picks up src's two
            // written blocks verbatim, src is untouched, and both sizes
            // match what fsCopyBlocks/fsWrite computed. This is the Quint
            // filesystem model's own bookkeeping, not server-side proof --
            // the READ below is what actually exercises the live server.
            .expect(fsGet(fs, 1).sizeBlocks == 2 and
                    fsGet(fs, 1).blocks.get(0) == BData(1) and
                    fsGet(fs, 1).blocks.get(1) == BData(1) and
                    fsGet(fs, 2).sizeBlocks == 2 and
                    fsGet(fs, 2).blocks.get(0) == BData(1) and
                    fsGet(fs, 2).blocks.get(1) == BData(1))
            // Real data verification: READ the destination back through the
            // live server (the MBT replayer issues this RPC and checks the
            // actual bytes), not just the model's internal fs assertion
            // above.
            .then(runC(withSess(0, [RPutfh(2),
                RRead({sel: SelAnon, off: 0, len: 2})])))
            .expect(match lastOp {
                        | LCompound(l) =>
                            l.status == OK and
                            (match l.results[2] {
                                 | SRead(x) => x.blocks == [1, 1]
                                 | _ => false
                             })
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })

    // Destination is a granted WRITE delegation's stateid, cl_count == 0.
    // Owner 1 opens "src" read-only (ordinary open stateid, used as source);
    // that OPEN also earns src a READ delegation (same as
    // cloneDelegSourceZeroCount, since access == 1 and the file has no other
    // opens/delegations).  Owner 2 then opens "dst" for read+write
    // (access: 3), which delegGrant hands a WRITE delegation (DWrite)
    // because access >= 2 and dst has no other opens/delegations either.
    // sids: 0 is src's open stateid, 1 is src's READ delegation, 2 is dst's
    // open stateid, 3 is the WRITE delegation just granted on dst.  CLONE
    // writes into dst, so a WRITE-valid delegation stateid as the
    // destination is exactly the case CLONE must accept.
    run cloneDelegDestWriteZeroCount =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(1) and
                    sdb.delegs.get(1).file == 1 and
                    not(sdb.delegs.get(1).isWrite))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(3) and
                    sdb.delegs.get(3).file == 2 and
                    sdb.delegs.get(3).isWrite)
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: openSel(0), dstSel: delegSel(3),
                        srcOff: 0, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            // cnt: 0 on a still-empty src is a no-op: both files stay at
            // size 0.
            .expect(fsGet(fs, 1).sizeBlocks == 0 and
                    fsGet(fs, 2).sizeBlocks == 0)

    // Same as cloneDelegDestWriteZeroCount, but cl_count != 0.  As in
    // cloneDelegSourceNonzeroCount, src needs enough content for a bounded
    // clone to stay in range, written through the anonymous stateid so the
    // read-only open on src is untouched.  The write and clone counts stay
    // within MAX_BLOCKS (6) like every other block-level draw in this model.
    run cloneDelegDestWriteNonzeroCount =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(1) and
                    sdb.delegs.get(1).file == 1 and
                    not(sdb.delegs.get(1).isWrite))
            .then(runC(withSess(0, [RPutfh(1),
                RWrite({sel: SelAnon, off: 0, len: 2, pat: 1, stable: 2})])))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(3) and
                    sdb.delegs.get(3).file == 2 and
                    sdb.delegs.get(3).isWrite)
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: openSel(0), dstSel: delegSel(3),
                        srcOff: 0, dstOff: 0, cnt: 2})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            // Reflink content check: dst picks up src's two written blocks
            // verbatim, src is untouched, sizes match. This is the Quint
            // filesystem model's own bookkeeping, not server-side proof --
            // the READ below is what actually exercises the live server.
            .expect(fsGet(fs, 1).sizeBlocks == 2 and
                    fsGet(fs, 1).blocks.get(0) == BData(1) and
                    fsGet(fs, 1).blocks.get(1) == BData(1) and
                    fsGet(fs, 2).sizeBlocks == 2 and
                    fsGet(fs, 2).blocks.get(0) == BData(1) and
                    fsGet(fs, 2).blocks.get(1) == BData(1))
            // Real data verification: READ the destination back through the
            // live server (the MBT replayer issues this RPC and checks the
            // actual bytes), not just the model's internal fs assertion
            // above.
            .then(runC(withSess(0, [RPutfh(2),
                RRead({sel: SelAnon, off: 0, len: 2})])))
            .expect(match lastOp {
                        | LCompound(l) =>
                            l.status == OK and
                            (match l.results[2] {
                                 | SRead(x) => x.blocks == [1, 1]
                                 | _ => false
                             })
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })

    // Both source and destination are delegation stateids: src's READ
    // delegation and dst's WRITE delegation, granted on first OPEN for each
    // (owner 1 access: 1 on "src", owner 2 access: 3 on "dst").  sids: 0 is
    // src's open stateid, 1 is src's READ delegation, 2 is dst's open
    // stateid, 3 is dst's WRITE delegation.
    run cloneBothDelegStateids =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(1) and
                    sdb.delegs.get(1).file == 1 and
                    not(sdb.delegs.get(1).isWrite))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 3, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(3) and
                    sdb.delegs.get(3).file == 2 and
                    sdb.delegs.get(3).isWrite)
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: delegSel(1), dstSel: delegSel(3),
                        srcOff: 0, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == OK
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })
            // cnt: 0 on a still-empty src is a no-op: both files stay at
            // size 0.
            .expect(fsGet(fs, 1).sizeBlocks == 0 and
                    fsGet(fs, 2).sizeBlocks == 0)

    // Destination named by a READ-only delegation stateid: CLONE writes
    // into its destination, so a READ delegation cannot satisfy that --
    // RFC 7862 15.13.3's access-mode check (echoing 18.22.3 and 18.32.3)
    // demands the destination's state grant WRITE access, and a READ
    // delegation does not.  Both opens are read-only (access: 1), so each
    // earns a READ delegation rather than a WRITE one.  sids: 0 is src's
    // open stateid, 1 is src's READ delegation, 2 is dst's open stateid, 3
    // is dst's READ delegation.  Expect NFS4ERR_OPENMODE.
    run cloneDelegDestReadOnlyRejected =
        coverageBootRun
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 1, oseq: 0, claim: OCNull("src"),
                       how: HGuarded({mode: 420}), access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(1) and
                    sdb.delegs.get(1).file == 1 and
                    not(sdb.delegs.get(1).isWrite))
            .then(runC(withSess(0, [RPutfh(ROOT),
                ROpen({client: 0, owner: 2, oseq: 0, claim: OCNull("dst"),
                       how: HGuarded({mode: 420}), access: 1, deny: 0}),
                RGetfh])))
            .expect(sdb.delegs.keys().contains(3) and
                    sdb.delegs.get(3).file == 2 and
                    not(sdb.delegs.get(3).isWrite))
            .then(runC(withSess(0, [RPutfh(1), RSavefh, RPutfh(2),
                RClone({srcSel: delegSel(1), dstSel: delegSel(3),
                        srcOff: 0, dstOff: 0, cnt: 0})])))
            .expect(match lastOp {
                        | LCompound(l) => l.status == E_OPENMODE
                        | LInit(x) => false
                        | LLeaseLost(x) => false
                    })

}
