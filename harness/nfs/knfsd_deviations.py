# SPDX-FileCopyrightText: 2026 The Quint Specs Authors
#
# SPDX-License-Identifier: MIT

"""What is LEFT of the Linux kernel NFS server (knfsd) divergence registry.

Most of what this file used to hold now lives in the MODEL, switched on per
cell by harness/nfs/configs/knfsd_*.json and declared with its citation in
quint/nfs3/corpus.schema.json and quint/nfs4/corpus.schema.json.  Moved, with
the id that replaced them -- note how many are S4-*, meaning the SAME id
NFS-Ganesha enables, which is what makes them evidence of an ambiguous clause
rather than of one server's bug:

  KN-3          -> T_LINK_REFUSAL tolerance      (shared with ganesha)
  KN-4, KN-12   -> T_RENEW_LAPSED tolerance      (shared with ganesha)
  KN-5          -> T_RENAME_SYMLINK_STATUS tolerance (knfsd gives BOTH
                   framings, so the acceptance is what the model can state)
  KN-6          -> S4-no-wrong-type              (shared with ganesha)
  KN-9          -> S4-owner-seqid-gap-unpoliced  (shared with ganesha)
  KN-15         -> S4-change-is-coarse-ctime     (shared with ganesha)
  KN-20, KN-21  -> S4-compound-tag-unvalidated   (shared with ganesha)
  KN3-2         -> K3-exclusive-mode-zero, and its NFSv4 twin
                   K4-exclusive-create-mode-zero
  KN-9, KN-7    -> in part, K4-open-replaces-unconfirmed-owner: the gap
                   KN-9 saw processed and the BAD_STATEID KN-7 saw on
                   OPEN_CONFIRM are, for an unconfirmed owner, the server
                   replacing that owner.  KN-7 stays until a run shows
                   whether any SETCLIENTID case of its own is left
  (none)        -> K4-lock-new-owner-reuses-state, which never had a
                   registry entry: it went straight into the model.  Its
                   other-open case cannot, and is KN-25
  KN3-3         -> the existing T_ERROR_PRECEDENCE tolerance (shared with
                   ganesha AND with chimera, which already had it)

KN-16 (a directory's nlink) was retired here during the migration and has
been restored: the model does count subdirectories, and that is exactly why
the count still differs -- knfsd holds a child created under a name the model
rejected (KN-1), so the parent carries one link the model has no object for.

See deviations.py for the contract and ganesha_deviations.py for the shape of
an entry.  Recorded against the kernel of the kvm-test-base guest the harness
boots (harness/nfs/run_nfs_mbt.sh).
"""

from deviations import (Deviation, Registry, SERVER, MODEL, BOTH,  # noqa: F401
                        NFS4_OK, NFS3_OK)
from deviations import *  # noqa: F401,F403  -- the status constants


# knfsd's ACCESS-masking and READLINK-on-a-directory findings drove the model
# to the standard (they matched ganesha and the RFCs); the model was corrected,
# so nothing is recorded here yet.  New knfsd-specific divergences go here.



# KN-1: component-name handling -- the same latitude recorded for ganesha in
# GD-6.  RFC 7530 12.7 / RFC 8881 12.6 make UTF-8 validation a server SHOULD
# and 12.8 lets the server pick the rejection code; knfsd does not enforce the
# model's strict validation, so a malformed-UTF-8 component the model rejects
# (INVAL/BADCHAR/BADNAME) resolves as an ordinary name (NOENT, or OK/EXIST) or
# is rejected under a different one of the three codes (observed:
# BADCHAR -> BADNAME).  Reconcilable for the same reason as GD-6.
KN_1_NAME_HANDLING = Deviation(
    id="KN-1-name-handling",
    verdict=SERVER,
    spec="RFC 7530 12.7 / RFC 8881 12.6 (UTF-8 validation is a SHOULD) and "
         "12.8 (INVAL/BADCHAR/BADNAME are the server's choice)",
    summary="a malformed-UTF-8 component the model rejects is resolved as an "
            "ordinary name, or rejected under a different name-error code",
    root_cause="knfsd does not enforce the model's strict UTF-8 component "
               "validation and picks its own name-error code",
    candidate_fix="none required (both are conformant); the model could relax "
                  "to accept a status set for these names",
    ops=("SLookup", "SOpen", "SCreate", "SRemove", "SRename", "SLink",
         "SSecinfo"),
    expected_status=(NFS4ERR_INVAL, NFS4ERR_BADCHAR, NFS4ERR_BADNAME),
    actual_status=(NFS4ERR_INVAL, NFS4ERR_BADCHAR, NFS4ERR_BADNAME,
                   NFS4ERR_NOENT, NFS4_OK, NFS4ERR_EXIST, NFS4ERR_NOTDIR),
)







# KN-7: an OPEN whose stateid still awaits OPEN_CONFIRM does not survive an
# intervening SETCLIENTID on knfsd -- the later OPEN_CONFIRM (and any I/O or
# CLOSE on that stateid) comes back NFS4ERR_OLD_STATEID / NFS4ERR_BAD_STATEID.
# The model keeps the unconfirmed open valid: RFC 7530 16.33.5 / 16.34 purge a
# rebooted client's state at SETCLIENTID_CONFIRM, not at SETCLIENTID, so it
# still expects the confirm to succeed.  This is reconcilable=False: the
# server and model states have genuinely parted (the stateid is gone on one
# side), so the trace is abandoned at the confirm rather than cascading
# NFS4ERR_*_STATEID through every following op.  Candidate for a dedicated
# v4.0 client-lifecycle model-fidelity pass.
KN_7_UNCONFIRMED_OPEN_LOST = Deviation(
    id="KN-7-unconfirmed-open-across-setclientid",
    verdict=SERVER,
    spec="RFC 7530 16.33.5 / 16.34 (a rebooted client's state is purged at "
         "SETCLIENTID_CONFIRM, not at SETCLIENTID)",
    summary="an OPEN_CONFIRM (and later I/O/CLOSE) on a stateid from an "
            "unconfirmed OPEN that an intervening SETCLIENTID preceded returns "
            "OLD_STATEID/BAD_STATEID where the model expects success",
    root_cause="knfsd drops an unconfirmed open's stateid when the client "
               "issues a new SETCLIENTID before confirming it",
    candidate_fix="a dedicated v4.0 client-lifecycle pass: decide whether the "
                  "model should drop an unconfirmed open across SETCLIENTID",
    ops=("SOpenConfirm",),
    expected_status=NFS4_OK,
    actual_status=(NFS4ERR_OLD_STATEID, NFS4ERR_BAD_STATEID),
    reconcilable=False,
)





# KN-10: share reservation / open-attempt enforcement.  A second OPEN that the
# model predicts SHARE_DENIED against a deny reservation, or predicts OK, knfsd
# instead allows (OK) or rejects (NFS4ERR_INVAL) per its own share bookkeeping.
# RFC 8881 9.7 makes share-reservation conflict detection the server's; an OPEN
# knfsd accepts that the model did not creates divergent state, so
# reconcilable=False.
KN_10_SHARE = Deviation(
    id="KN-10-share-reservation-enforcement",
    verdict=SERVER,
    spec="RFC 8881 9.7 (share-reservation conflict detection is the server's)",
    summary="a second OPEN's share outcome (SHARE_DENIED/OK/INVAL) differs from "
            "the model's prediction",
    root_cause="knfsd's share-reservation bookkeeping differs from the model's",
    candidate_fix="align the model's share-conflict rule with knfsd",
    ops=("SOpen",),
    expected_status=(NFS4ERR_SHARE_DENIED, NFS4_OK),
    actual_status=(NFS4_OK, NFS4ERR_INVAL, NFS4ERR_SHARE_DENIED),
    reconcilable=False,
)

# KN-11: open-mode vs lock/IO enforcement -- the knfsd side of GD-15.  A READ or
# WRITE through a stateid whose open the model thinks lacks the matching access
# is OPENMODE/LOCKED to the model but allowed by knfsd, or the reverse.  RFC 8881
# 9.1.2 leaves the exact match under-specified.  Status-only for READ and
# WRITE.  Not for LOCK: a lock the model granted and knfsd refused (or the
# reverse) parts the lock table, and every later op on it -- LOCKU,
# RELEASE_LOCKOWNER, FREE_STATEID, I/O through it -- compares against state
# only one side holds (knfsd40_stepState_80_0x7_2: the LOCK at step 32 refused,
# RELEASE_LOCKOWNER at step 34 LOCKS_HELD to the model and OK to knfsd).  The
# trace stops at the LOCK, as GD-15 does for ganesha.
KN_11_OPENMODE = Deviation(
    id="KN-11-openmode-lock-vs-io",
    verdict=BOTH,
    spec="RFC 8881 9.1.2 (NFS4ERR_OPENMODE; the open-access/lock-type match is "
         "under-specified)",
    summary="READ/WRITE vs the stateid's open access: model and knfsd enforce "
            "OPENMODE/LOCKED in opposite directions",
    root_cause="the model and knfsd calibrate the open-access-vs-IO check "
               "differently",
    candidate_fix="pin the model's opRead/opWrite openmode rule to knfsd's",
    ops=("SRead", "SWrite", "SLock"),
    expected_status=(NFS4_OK, NFS4ERR_OPENMODE, NFS4ERR_LOCKED),
    actual_status=(NFS4ERR_OPENMODE, NFS4_OK, NFS4ERR_BAD_STATEID,
                   NFS4ERR_OLD_STATEID),
    reconcilable=lambda f, ctx: f.op != "SLock",
)


# KN-13: LOOKUP of a malformed-UTF-8 component answers NFS4ERR_ACCESS -- the
# knfsd side of KN-1's name-handling latitude, landing on ACCESS rather than a
# name-error code or NOENT.  RFC 7530 12.7 / 12.8 leave malformed-name handling
# to the server.
KN_13_NAME_ACCESS = Deviation(
    id="KN-13-name-access",
    verdict=SERVER,
    spec="RFC 7530 12.7 / 12.8 (malformed-UTF-8 component handling is the "
         "server's)",
    summary="LOOKUP of a malformed component returns NFS4ERR_ACCESS where the "
            "model predicts NFS4ERR_BADCHAR",
    root_cause="knfsd maps the component to an access failure",
    candidate_fix="none required (both conformant)",
    ops=("SLookup", "SRename", "SRemove", "SSecinfo", "SCreate", "SOpen"),
    expected_status=NFS4ERR_BADCHAR,
    actual_status=NFS4ERR_ACCESS,
)

# KN-14: a byte-range LOCKT during the grace period answers NFS4ERR_GRACE where
# the model, which does not model the reclaim grace window for LOCKT, predicts
# the ordinary result (OK or the conflicting-lock ISDIR/DENIED).  RFC 7530
# 9.6.2 / RFC 8881 8.4.2 make LOCKT reject with GRACE until reclaim completes.
KN_14_LOCKT_GRACE = Deviation(
    id="KN-14-lockt-grace",
    verdict=SERVER,
    spec="RFC 7530 9.6.2 / RFC 8881 8.4.2 (operations reject with NFS4ERR_GRACE "
         "until the reclaim grace period ends)",
    summary="LOCKT during the grace window returns NFS4ERR_GRACE where the "
            "model predicts the ordinary result",
    root_cause="the model does not gate LOCKT behind the reclaim grace window",
    candidate_fix="model: gate LOCKT on grace as OPEN already is",
    ops=("SLockt",),
    expected_status=(NFS4_OK, NFS4ERR_ISDIR),
    actual_status=NFS4ERR_GRACE,
)



# KN-17: client-id and object lifecycle cascades.  A SETCLIENTID_CONFIRM whose
# id the model still holds but knfsd has retired answers STALE_CLIENTID; a LINK
# whose source the model created leniently (KN-1) but knfsd never did answers
# NOENT.  Both follow from an upstream recorded deviation parting the state.
# reconcilable=False.
KN_17_LIFECYCLE = Deviation(
    id="KN-17-clientid-object-lifecycle",
    verdict=SERVER,
    spec="RFC 7530 16.34 / 8.2 (client-id and filehandle validity track the "
         "server's lifecycle)",
    summary="SETCLIENTID_CONFIRM STALE_CLIENTID / LINK|RENAME|LOOKUP NOENT "
            "where the model expects OK, after upstream state parted",
    root_cause="an upstream recorded deviation left knfsd without a client id "
               "or object the model still holds",
    candidate_fix="none (downstream of the recorded upstream deviation)",
    ops=("SSetclientidConfirm", "SLink", "SRename", "SLookup"),
    expected_status=NFS4_OK,
    actual_status=(NFS4ERR_STALE_CLIENTID, NFS4ERR_NOENT),
    reconcilable=False,
)

# KN-18: READDIR returns a different set of names than the model expects, once
# a leniently-accepted malformed name (KN-1) is present in the directory on
# knfsd but not in the model (or vice versa).  Field-only.
KN_18_READDIR_NAMES = Deviation(
    id="KN-18-readdir-names",
    verdict=SERVER,
    spec="RFC 7530 12.7 (malformed-name acceptance, KN-1) feeds through to the "
         "directory listing",
    summary="READDIR lists a different name set than the model, from a "
            "leniently-accepted malformed name",
    root_cause="knfsd holds a malformed name the model rejected (KN-1)",
    candidate_fix="none (downstream of KN-1)",
    ops=("SReaddir",),
    field="names",
)


# KN-19: residual v4 CREATE/SETATTR edges.  A CREATE whose EXIST collision the
# model predicts is accepted by knfsd (OK); a size SETATTR on a symlink the
# model calls INVAL is NFS4ERR_SYMLINK to knfsd (the POSIX-aligned type error,
# as KN-6).  Both conformant; the create parts state, so reconcilable=False.
KN_19_CREATE_SETATTR = Deviation(
    id="KN-19-create-setattr-edges",
    verdict=SERVER,
    spec="RFC 8881 18.4 / 18.30 (CREATE disposition and SETATTR-on-non-regular "
         "status are the server's)",
    summary="CREATE EXIST->OK and SETATTR INVAL->SYMLINK edges differ from the "
            "model",
    root_cause="knfsd accepts the colliding create and types the symlink "
               "setattr as SYMLINK",
    candidate_fix="align the model's create/setattr edges with knfsd",
    ops=("SCreate", "SSetattr"),
    expected_status=(NFS4ERR_EXIST, NFS4ERR_INVAL),
    actual_status=(NFS4_OK, NFS4ERR_SYMLINK),
    reconcilable=False,
)




# KN-16: a directory's link count after knfsd leniently accepted a malformed
# name the model rejected (KN-1).  The name became a real subdirectory on the
# server and never existed in the model, so the parent's nlink is one higher
# on the wire -- ext4 counts the child's "..", and so does the model, for the
# children it has.  Field-only and downstream of KN-1, exactly as KN-18 is for
# READDIR's name set.  (Retired once during the config migration on the
# reading that the model had learnt to count subdirectories -- it had, which
# is precisely why the count now differs by the child knfsd holds and the
# model does not.)
KN_16_ATTR_AFTER_LENIENT_NAME = Deviation(
    id="KN-16-nlink-after-lenient-name",
    verdict=SERVER,
    spec="RFC 7530 12.7 (malformed-name acceptance, KN-1) feeds through to "
         "the parent's numlinks",
    summary="a directory's nlink is one per leniently-accepted subdirectory "
            "higher than the model's",
    root_cause="knfsd holds a subdirectory created under a name the model "
               "rejected (KN-1)",
    candidate_fix="none (downstream of KN-1)",
    ops=("SGetattr",),
    field=("nlink",),
)


# KN-23: the open-owner / stateid bookkeeping parts.  knfsd answers an OPEN
# with NFS4ERR_BAD_SEQID for an owner the model has never used (owner (3,2) at
# oseq 1, with the model's table holding only (4,1)), a CLOSE with
# NFS4ERR_BAD_STATEID for a stateid the model still holds, and a LOCK with
# NFS4ERR_OLD_STATEID where the model predicts BAD_SEQID -- all downstream of a
# client id the two sides retired at different moments (KN-17's cause, on the
# per-owner tables rather than the client one).  RFC 7530 9.1.3/9.1.7 make the
# owner's sequence and the stateid's generation the server's bookkeeping, and
# the model carries no lease clock, so once the two disagree about which
# incarnation of a client id is live they cannot be brought back into step
# within a trace.  reconcilable=False: the trace stops here.
KN_23_OWNER_STATEID_LIFECYCLE = Deviation(
    id="KN-23-owner-stateid-lifecycle",
    verdict=SERVER,
    spec="RFC 7530 9.1.3 / 9.1.7 (the open-owner sequence and stateid "
         "generation are the server's bookkeeping)",
    summary="OPEN/CLOSE/LOCK answer BAD_SEQID / BAD_STATEID / OLD_STATEID for "
            "owners and stateids the model believes are fresh",
    root_cause="knfsd and the model retired a client id at different moments, "
               "so the per-owner seqid and stateid generations parted",
    candidate_fix="none within a trace (the model has no lease clock); the "
                  "walk could stop reusing an owner across a SETCLIENTID",
    ops=("SOpen", "SClose", "SLock", "SLocku", "SOpenConfirm",
         "SOpenDowngrade"),
    actual_status=(NFS4ERR_BAD_SEQID, NFS4ERR_BAD_STATEID,
                   NFS4ERR_OLD_STATEID),
    reconcilable=False,
)


# KN-23b: the field twin of KN-23 (one Deviation matches either statuses or a
# field, never both).  At 4.0 knfsd answers an OPEN with OPEN4_RESULT_CONFIRM
# for an open-owner the model still holds as confirmed, once that owner has
# closed its last open: RFC 7530 9.1.10 lets the server release an idle
# owner's sequence state, and 9.1.9 then requires OPEN_CONFIRM for the owner
# it no longer knows.  Measured on knfsd40_stepState_80_0x7_3 (seed 0x7,
# specs#50): the owner's only open is closed at step 16, an OPEN of it fails
# at step 21, and the gapped OPEN at step 22 -- accepted, since knfsd starts
# the owner afresh -- comes back with the flag set.  When the server lets go
# is its own choice and the model has no clock (KN-23's reason), so the model
# keeps the owner.  NFS-Ganesha records the same observable as GD-17b.
# reconcilable=False: the OPEN_CONFIRM handshake has parted.
KN_23B_IDLE_OPEN_OWNER_RECONFIRM = Deviation(
    id="KN-23b-idle-open-owner-reconfirm",
    verdict=SERVER,
    spec="RFC 7530 9.1.10 (an idle state-owner's sequence state may be "
         "released) / 9.1.9 (an OPEN by an owner the server does not know "
         "requires OPEN_CONFIRM)",
    summary="a 4.0 OPEN sets OPEN4_RESULT_CONFIRM for an owner whose opens "
            "were all closed, where the model still holds it confirmed",
    root_cause="knfsd released the idle open-owner and treats it as new",
    candidate_fix="none within a trace (the model has no lease clock); the "
                  "model could drop a 4.0 owner's record with its last open",
    ops=("SOpen",),
    field="rflags_confirm",
    expected_value=False,
    actual_value=True,
    context=lambda f, ctx: ctx.get("minor") == 0,
    reconcilable=False,
)


# KN-25: a 4.0 LOCK with new_lock_owner=TRUE from a lock-owner that holds
# locks on the file through ANOTHER open.  RFC 7530 16.10.5 refuses it with
# NFS4ERR_BAD_SEQID, and so does the model.  knfsd checks only the lock seqid
# (lookup_or_create_lock_state), looks for that lock-owner's lock stateid
# under the open the request names alone (find_lock_stateid walks that open's
# st_locks), finds none, creates a second one there
# (find_or_create_lock_stateid) and grants the lock.  Through the SAME open it
# reuses the held stateid, which the model states as
# K4-lock-new-owner-reuses-state; through another it cannot, because the model
# keeps one lock state per client, lock-owner and file, so the second stateid
# has nowhere to live.  Measured on main's knfsd40_stepState_80_0x7_4 step 77
# (lock-owner 6 through open 5 while holding a lock through open 4), which the
# replay had abandoned earlier on another entry.  reconcilable=False: the
# server holds lock state the model refused.
def _new_owner_lock_at_40(f, ctx):
    return ctx.get("minor") == 0 and any(
        op["tag"] == "RLock" and op["value"]["newOwner"]
        for op in ctx["ops"])


KN_25_LOCK_NEW_OWNER_OTHER_OPEN = Deviation(
    id="KN-25-lock-new-owner-other-open",
    verdict=SERVER,
    spec="RFC 7530 16.10.5 (new_lock_owner TRUE from a lock-owner that "
         "already has lock state for the open file is NFS4ERR_BAD_SEQID)",
    summary="a 4.0 new_lock_owner=TRUE LOCK through a second open of a file "
            "the lock-owner holds locks on is granted where the model "
            "answers BAD_SEQID",
    root_cause="knfsd keeps a lock stateid per lock-owner and open stateid, "
               "and creates one for the new open "
               "(find_or_create_lock_stateid)",
    candidate_fix="model a lock stateid per lock-owner and open, then extend "
                  "K4-lock-new-owner-reuses-state to the other-open case",
    ops=("SLock",),
    expected_status=NFS4ERR_BAD_SEQID,
    actual_status=NFS4_OK,
    context=_new_owner_lock_at_40,
    reconcilable=False,
)


# KN-22: the ACCESS granted-mask differs from the model's type-masking, as
# GD-22 records for ganesha.  Field-only.
KN_22_ACCESS = Deviation(
    id="KN-22-access-mask",
    verdict=BOTH,
    spec="RFC 8881 18.1 (ACCESS grants within the server's supported set)",
    summary="ACCESS granted-mask differs from the model",
    root_cause="knfsd's ACCESS accounting differs from the model's type-masking",
    candidate_fix="triage if it recurs at volume",
    ops=("SAccess",),
    field="access",
)

# KN-24: an EXCLUSIVE4 OPEN of an existing file whose share reservation
# conflicts with the request.  RFC 8881 18.16.4 lists NFS4ERR_EXIST (the name
# exists and the verifier does not match) and NFS4ERR_SHARE_DENIED without
# ordering them; the model answers the share conflict first, the Linux server
# the existence check (knfsd40_stepState_80_0x7_5 step 15).  Both refuse and
# neither creates or opens anything: status-only.
KN_24_EXCL_EXIST_BEFORE_SHARE = Deviation(
    id="KN-24-open-exist-before-share-denied",
    verdict=BOTH,
    spec="RFC 8881 18.16.4 (NFS4ERR_EXIST and NFS4ERR_SHARE_DENIED are both "
         "listed for OPEN; their precedence is unstated)",
    summary="an EXCLUSIVE4 OPEN of an existing file with a conflicting deny is "
            "EXIST to knfsd where the model says SHARE_DENIED",
    root_cause="knfsd resolves the exclusive-create disposition before the "
               "share reservation; the model the reverse",
    candidate_fix="carry both answers in the model's stAccept when both "
                  "conditions hold",
    ops=("SOpen",),
    expected_status=(NFS4ERR_SHARE_DENIED,),
    actual_status=(NFS4ERR_EXIST,),
)

# KN-26: BIND_CONN_TO_SESSION that asks to change the channels of the
# connection it arrives on.  RFC 8881 18.34.3: on a connection already
# associated with the session the operation "has no effect, and the server
# MUST respond with NFS4_OK, unless the client is demanding changes to the set
# of channels the connection is associated with.  If so, the server MUST
# return NFS4ERR_INVAL."  The replayer sends every BIND_CONN on the very
# connection that made the session, so that is the case every one of them
# is in.  knfsd answers by the book (nfsd4_match_existing_connection): FORE
# on a connection that also carries the backchannel, BACK on any connection
# (the fore association cannot be dropped), BACK_OR_BOTH on one with no
# backchannel are all INVAL.  The model has no per-connection channel state,
# answers OK for each of the four legal directions -- as NFS-Ganesha and
# chimera do -- and leaves the connection untouched either way, so a refused
# bind costs the trace nothing.
KN_26_BINDCONN_CHANNEL_CHANGE = Deviation(
    id="KN-26-bindconn-channel-change",
    verdict=MODEL,
    spec="RFC 8881 18.34.3 (a BIND_CONN_TO_SESSION that demands a change to "
         "an already-bound connection's channels is NFS4ERR_INVAL)",
    summary="BIND_CONN_TO_SESSION for a legal direction is INVAL to knfsd "
            "where the model says OK",
    root_cause="nfsd4_match_existing_connection answers INVAL when the "
               "requested direction would change the connection's channels; "
               "the model tracks no per-connection channel state",
    candidate_fix="give the session a connection record (the channels the "
                  "creating connection carries, and what a successful "
                  "FORE_OR_BOTH adds), predict INVAL for a demanded change, "
                  "and let ganesha and chimera carry the OK as deviations",
    ops=("SBindConnToSession",),
    expected_status=(NFS4_OK,),
    actual_status=(NFS4ERR_INVAL,),
)


# KN-27: DESTROY_CLIENTID that follows SEQUENCE but is not the last operation.
# RFC 8881 18.50.3 lets a SEQUENCE precede it and puts the "only operation"
# rule on the unprefixed form alone; it says nothing against operations after
# it.  The model borrows DESTROY_SESSION's last-operation rule (18.37.3) and
# answers NFS4ERR_NOT_ONLY_OP.  knfsd has no position rule for it (the only
# NOT_ONLY_OP check is for a first op outside a session), so it runs the
# operation and, the client still owning the session the compound arrived on,
# answers NFS4ERR_CLIENTID_BUSY -- what 18.50.3 requires for that case.
KN_27_DESTROY_CLIENTID_POSITION = Deviation(
    id="KN-27-destroy-clientid-position",
    verdict=MODEL,
    spec="RFC 8881 18.50.3 (SEQUENCE may precede DESTROY_CLIENTID; the "
         "only-operation rule is for the unprefixed form)",
    summary="a non-final DESTROY_CLIENTID after SEQUENCE is CLIENTID_BUSY to "
            "knfsd where the model says NOT_ONLY_OP",
    root_cause="the model applies DESTROY_SESSION's last-operation rule to "
               "DESTROY_CLIENTID, which 18.50.3 does not state",
    candidate_fix="drop the position guard for the SEQUENCE-prefixed "
                  "DESTROY_CLIENTID in opDestroyClientid, after checking "
                  "ganesha and chimera",
    ops=("SDestroyClientid",),
    expected_status=(NFS4ERR_NOT_ONLY_OP,),
    actual_status=(NFS4ERR_CLIENTID_BUSY,),
    reconcilable=True,
)


NFS4 = Registry("knfsd/nfs4", [
    KN_24_EXCL_EXIST_BEFORE_SHARE,
    KN_26_BINDCONN_CHANNEL_CHANGE,
    KN_27_DESTROY_CLIENTID_POSITION,
    KN_1_NAME_HANDLING,
    KN_7_UNCONFIRMED_OPEN_LOST,
    KN_10_SHARE,
    KN_11_OPENMODE,
    KN_13_NAME_ACCESS,
    KN_14_LOCKT_GRACE,
    KN_17_LIFECYCLE,
    KN_16_ATTR_AFTER_LENIENT_NAME,
    KN_18_READDIR_NAMES,
    KN_23_OWNER_STATEID_LIFECYCLE,
    KN_23B_IDLE_OPEN_OWNER_RECONFIRM,
    KN_25_LOCK_NEW_OWNER_OTHER_OPEN,
    KN_19_CREATE_SETATTR,
    KN_22_ACCESS,
])


# KN3-1: CREATE disposition -- knfsd accepts a GUARDED/EXCLUSIVE create the
# model predicts EXIST or ISDIR for (returning OK), or reports EXIST where the
# model expects OK.  RFC 1813 3.3.8 leaves the disposition/precedence to the
# server.  reconcilable=False: a create one side made parts the state.
KN3_1_CREATE = Deviation(
    id="KN3-1-create-disposition",
    verdict=SERVER,
    spec="RFC 1813 3.3.8 (CREATE disposition/precedence is the server's)",
    summary="CREATE disposition lands on OK/EXIST differently from the model",
    root_cause="knfsd's CREATE existence/type checks differ from the model",
    candidate_fix="align the model's CREATE precedence with knfsd",
    ops=("OCreate",),
    expected_status=(NFS3ERR_EXIST, NFS3ERR_ISDIR, NFS3_OK),
    actual_status=(NFS3_OK, NFS3ERR_EXIST),
    reconcilable=False,
)



NFS3 = Registry("knfsd/nfs3", [
    KN3_1_CREATE,
])
