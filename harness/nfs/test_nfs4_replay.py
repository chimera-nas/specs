# SPDX-FileCopyrightText: 2026 The Quint Specs Authors
#
# SPDX-License-Identifier: MIT

"""Unit tests for the parts of the NFSv4 replayer that decide whether a
trace PASSES: the deviation registry's scoping and the outcome of a replay
that can no longer be compared.  No server; every case builds the replayer
state by hand.

    python3 -m unittest discover -s harness/nfs -p 'test_*.py'
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import nfs4_replay as r4  # noqa: E402
import ganesha_deviations as gd  # noqa: E402
import knfsd_deviations as kd  # noqa: E402
from deviations import (Finding, NFS4_OK, NFS4ERR_BAD_STATEID,  # noqa: E402
                        NFS4ERR_OPENMODE, NFS4ERR_EXPIRED,
                        NFS4ERR_STALE_STATEID, NFS4ERR_STALE_CLIENTID,
                        NFS4ERR_BADNAME, NFS4ERR_OLD_STATEID,
                        NFS4ERR_BAD_SEQID, NFS4ERR_BADHANDLE,
                        NFS4ERR_STALE)
from itf import Divergence, TraceFormatError  # noqa: E402


def sel_ref(sid, kind):
    """A SelRef as itf.load_states decodes it: a unit variant's payload is
    the empty tuple."""
    return {"tag": "SelRef",
            "value": {"sid": sid, "argSeq": 0,
                      "kind": {"tag": kind, "value": ()}}}


def setattr_ops(sel, size_blocks=1):
    return [{"tag": "RPutfh", "value": 1},
            {"tag": "RSetattr",
             "value": {"mode": -1, "sizeBlocks": size_blocks, "sel": sel}}]


def make_replayer(cls=r4.Replayer, **attrs):
    """A Replayer with no client behind it: only the bookkeeping the test
    needs, set explicitly."""
    r = cls.__new__(cls)
    r.fh = {}
    r.dry = False
    r.minor = 0
    r.caps = {}
    r.status_dev = 0
    r.tol_status = 0
    r.sid_seq = {}
    r.sid_mseq = {}
    r.sid_other = {}
    r.sid_wr = {}
    r.last_hit = None
    r.cur_step = 0
    r.cur_lab = None
    r.history = []
    r.sess_cache = {}
    r.replay_cache = {}
    r.verbose = False
    for k, v in attrs.items():
        setattr(r, k, v)
    return r


def registry_ctx(ops, replayer, minor=2):
    return {"minor": minor, "caps": {}, "ops": ops, "lab": {"ops": ops},
            "step": 9, "replayer": replayer}


class GD39Scope(unittest.TestCase):
    """GD-39 forgives NFS4ERR_BAD_STATEID for a SETATTR(size) sent through
    a lock stateid whose lock is a READ lock -- and nothing else.  A
    BAD_STATEID for the same SETATTR through an open, delegation or
    write-lock stateid is unexplained and must reach the mismatch path
    (chimera-nas/chimera#1728 is exactly that shape)."""

    def lookup(self, sel, sid_wr, expected=NFS4_OK):
        f = Finding("SSetattr", "status", expected, NFS4ERR_BAD_STATEID)
        ctx = registry_ctx(setattr_ops(sel), make_replayer(sid_wr=sid_wr))
        return gd.NFS4.lookup(f, ctx)

    def test_matches_setattr_size_through_a_read_lock_stateid(self):
        self.assertIs(self.lookup(sel_ref(5, "KLock"), {5: False}),
                      gd.GD_39_SETATTR_READ_LOCK)

    def test_reconcilable_only_where_the_model_also_refused(self):
        f = Finding("SSetattr", "status", NFS4ERR_OPENMODE,
                    NFS4ERR_BAD_STATEID)
        ctx = registry_ctx(setattr_ops(sel_ref(5, "KLock")),
                           make_replayer(sid_wr={5: False}))
        dev = gd.NFS4.lookup(f, ctx)
        self.assertIs(dev, gd.GD_39_SETATTR_READ_LOCK)
        self.assertTrue(dev.is_reconcilable(f, ctx))
        f_ok = Finding("SSetattr", "status", NFS4_OK, NFS4ERR_BAD_STATEID)
        self.assertFalse(dev.is_reconcilable(f_ok, ctx))

    def test_ignores_setattr_through_a_write_lock_stateid(self):
        self.assertIsNone(self.lookup(sel_ref(5, "KLock"), {5: True}))

    def test_ignores_setattr_through_an_open_stateid(self):
        self.assertIsNone(self.lookup(sel_ref(5, "KOpen"), {5: False}))

    def test_ignores_setattr_through_a_delegation_stateid(self):
        self.assertIsNone(self.lookup(sel_ref(5, "KDeleg"), {5: False}))

    def test_ignores_a_lock_stateid_whose_lock_type_was_never_learned(self):
        self.assertIsNone(self.lookup(sel_ref(5, "KLock"), {}))

    def test_ignores_setattr_through_the_anonymous_stateid(self):
        self.assertIsNone(self.lookup({"tag": "SelAnon", "value": ()},
                                      {5: False}))

    def test_ignores_a_setattr_that_does_not_change_the_size(self):
        f = Finding("SSetattr", "status", NFS4_OK, NFS4ERR_BAD_STATEID)
        ctx = registry_ctx(setattr_ops(sel_ref(5, "KLock"), size_blocks=-1),
                           make_replayer(sid_wr={5: False}))
        self.assertIsNone(gd.NFS4.lookup(f, ctx))


class LockTypeBookkeeping(unittest.TestCase):
    """A LOCK reply binds the model's lock stateid to a wire stateid; the
    replayer also remembers which lock TYPE the stateid last carried, which
    is what a registry entry scoped to read locks needs."""

    def lock(self, r, sid, wr, seq=1):
        exp = {"tag": "SLock", "value": {"st": NFS4_OK, "sid": sid,
                                         "seq": seq}}
        wire = {"status": NFS4_OK, "stateid": (seq, bytes([sid]) * 12)}
        req = {"tag": "RLock", "value": {"wr": wr, "lo": 0, "hi": 1,
                                         "newOwner": True, "lockSid": -1}}
        mism = []
        r.check_result(exp, wire, {"cur": None, "saved": None}, mism, req)
        self.assertEqual(mism, [])

    def test_a_read_lock_reply_records_the_stateid_as_a_read_lock(self):
        r = make_replayer()
        self.lock(r, 5, wr=False)
        self.assertEqual(r.sid_wr, {5: False})

    def test_a_later_write_lock_on_the_same_stateid_updates_the_type(self):
        r = make_replayer()
        self.lock(r, 5, wr=False)
        self.lock(r, 5, wr=True, seq=2)
        self.assertEqual(r.sid_wr, {5: True})


class MissingFilehandle(unittest.TestCase):
    """The model holds an object the server never handed out.  After a
    forgiven deviation that is a divergence the registry did not cover
    (the forgiveness was wrong for this shape), so the trace is a
    MISMATCH that names the entry -- never an abandoned-and-green trace.
    With no forgiven deviation behind it the trace itself is malformed."""

    def test_after_a_forgiven_deviation_it_is_a_mismatch_naming_it(self):
        dev = gd.GD_40_SETATTR_OPENMODE_FIRST
        forgiven = Finding("SSetattr", "status", NFS4ERR_BAD_STATEID,
                           NFS4ERR_OPENMODE)
        lab = {"ops": [{"tag": "RPutfh", "value": 42}], "status": 0,
               "results": []}
        r = make_replayer(last_hit=(dev, 3, forgiven), cur_step=7,
                          cur_lab=lab)
        try:
            r.real_fh(42)
        except Exception as e:  # noqa: BLE001 -- the type IS the assertion
            raised = e
        else:
            self.fail("real_fh returned for an ino with no filehandle")
        self.assertIsInstance(raised, Divergence)
        self.assertEqual(raised.step, 7)
        self.assertEqual(raised.op, ("LCompound", lab))
        self.assertEqual(len(raised.findings), 1)
        self.assertIn(dev.id, str(raised))
        self.assertIn("step 3", str(raised))

    def test_without_a_forgiven_deviation_it_is_a_trace_error(self):
        r = make_replayer(cur_step=7)
        with self.assertRaises(TraceFormatError):
            r.real_fh(42)

    def test_replay_tracks_the_compound_being_sent(self):
        seen = []

        class Recording(r4.Replayer):
            def run_compound(self, idx, lab):
                seen.append((self.cur_step, self.cur_lab))
                return {"status": NFS4_OK, "results": []}

        r = make_replayer(Recording)
        lab = {"ops": [], "status": 0, "results": []}
        r.replay([{"tag": "LInit", "value": {}},
                  {"tag": "LCompound", "value": lab}])
        self.assertEqual(seen, [(1, lab)])


class LeaseLapse(unittest.TestCase):
    """Under the T_RENEW_LAPSED tolerance the model declares that a server
    may answer NFS4ERR_EXPIRED (or STALE_STATEID, or STALE_CLIENTID to a
    RENEW) wherever the model, which carries no clock, predicted something
    else.  The model walks on along its own prediction, so from that reply
    on the two sides hold different state: the replayer stops comparing
    there, as a lapse, instead of running on into the parted state."""

    def result(self, r, tag, expected, actual, accept=None):
        v = {"st": expected}
        if accept is not None:
            v["stAccept"] = accept
        if tag == "SOpen":
            v.update(sid=-1, seq=0, needConfirm=False, deleg={"tag": "DNone"},
                     recalls=[], cinfo=None)
        mism = []
        r.check_result({"tag": tag, "value": v}, {"status": actual},
                       {"cur": None, "saved": None}, mism, None)
        return mism

    def test_expired_where_the_model_predicted_success_is_a_lapse(self):
        r = make_replayer(caps={"tolRenewLapsed": True}, cur_step=27)
        with self.assertRaises(r4.LeaseLapsed) as cm:
            self.result(r, "SLockt", NFS4_OK, NFS4ERR_EXPIRED,
                        accept=[NFS4ERR_EXPIRED, NFS4ERR_STALE_STATEID])
        self.assertEqual(cm.exception.step, 27)
        self.assertEqual(cm.exception.op, "SLockt")
        self.assertEqual(cm.exception.actual, NFS4ERR_EXPIRED)

    def test_an_accepted_lapse_status_still_stops_the_trace(self):
        # The model's own lapseAccept lists EXPIRED beside an OK OPEN that
        # creates a file: accepting it and running on is how a filehandle
        # the server never issued ends up in a later PUTFH.
        r = make_replayer(caps={"tolRenewLapsed": True}, cur_step=30)
        with self.assertRaises(r4.LeaseLapsed):
            self.result(r, "SOpen", NFS4_OK, NFS4ERR_EXPIRED,
                        accept=[NFS4ERR_EXPIRED, NFS4ERR_STALE_STATEID])

    def test_stale_clientid_to_a_renew_is_a_lapse(self):
        r = make_replayer(caps={"tolRenewLapsed": True}, cur_step=57)
        with self.assertRaises(r4.LeaseLapsed):
            self.result(r, "SRenew", NFS4_OK, NFS4ERR_STALE_CLIENTID,
                        accept=[NFS4_OK])

    def test_a_lapse_status_where_the_model_also_refused_parts_nothing(self):
        # Both sides refused the OPEN of a bad name; the server's reason is
        # the lease, the model's the name.  The model's lapseAccept lists
        # the alternative and the trace goes on (knfsd40_step_80_0x7_0
        # step 53, which precedes the RENEW that is the real lapse).
        r = make_replayer(caps={"tolRenewLapsed": True})
        mism = self.result(r, "SOpen", NFS4ERR_BADNAME, NFS4ERR_EXPIRED,
                           accept=[NFS4ERR_EXPIRED, NFS4ERR_STALE_STATEID])
        self.assertEqual(mism, [])
        self.assertEqual(r.tol_status, 1)

    def test_a_renew_the_model_refused_is_compared_by_its_accept_set(self):
        # ganesha answers EXPIRED to a RENEW of an unconfirmed client where
        # the model says STALE_CLIENTID and lists EXPIRED beside it (RFC
        # 7530 16.30.4 allows both): not a lapse, the two agree to refuse.
        r = make_replayer(caps={"tolRenewLapsed": True})
        mism = self.result(r, "SRenew", NFS4ERR_STALE_CLIENTID,
                           NFS4ERR_EXPIRED,
                           accept=[NFS4ERR_STALE_CLIENTID, NFS4ERR_EXPIRED,
                                   NFS4_OK])
        self.assertEqual(mism, [])

    def test_stale_clientid_elsewhere_is_not_a_lapse(self):
        # SETCLIENTID_CONFIRM answered STALE_CLIENTID belongs to the knfsd
        # registry (KN-17), not to the lapse rule.
        r = make_replayer(caps={"tolRenewLapsed": True})
        mism = self.result(r, "SSetclientidConfirm", NFS4_OK,
                           NFS4ERR_STALE_CLIENTID)
        self.assertEqual([(f.op, f.kind, f.expected, f.actual) for f in mism],
                         [("SSetclientidConfirm", "status", NFS4_OK,
                           NFS4ERR_STALE_CLIENTID)])

    def test_without_the_tolerance_expired_is_an_ordinary_finding(self):
        r = make_replayer(caps={"tolRenewLapsed": False})
        mism = self.result(r, "SOpen", NFS4_OK, NFS4ERR_EXPIRED)
        self.assertEqual([(f.op, f.expected, f.actual) for f in mism],
                         [("SOpen", NFS4_OK, NFS4ERR_EXPIRED)])

    def test_a_predicted_expired_is_compared_as_usual(self):
        r = make_replayer(caps={"tolRenewLapsed": True})
        mism = self.result(r, "SRenew", NFS4ERR_EXPIRED, NFS4ERR_EXPIRED,
                           accept=[NFS4ERR_EXPIRED])
        self.assertEqual(mism, [])


class LockStateidSeqid(unittest.TestCase):
    """A LOCK names an open stateid (new owner) or a lock stateid (existing
    owner).  Both go out with the seqid the server last handed us, as every
    other stateid the replayer sends does: a literal 0 is not the wildcard
    on a real stateid, and a strict 4.0 server answers OLD_STATEID once
    OPEN_CONFIRM has advanced the open stateid."""

    def encode(self, r, value):
        captured = {}

        def fake_enc_lock(*args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return b""
        real = r4.c4.enc_lock
        r4.c4.enc_lock = fake_enc_lock
        try:
            r.encode_op({"tag": "RLock", "value": value})
        finally:
            r4.c4.enc_lock = real
        return captured["kwargs"]

    def test_a_new_owner_lock_names_the_open_stateid_at_its_current_seqid(self):
        r = make_replayer(sid_seq={1: 2}, sid_other={1: b"o" * 12},
                          sid_client={1: 0x77}, clientid={})
        kw = self.encode(r, {"wr": True, "lo": 0, "hi": 2, "newOwner": True,
                             "openSid": 1, "lockSid": -1, "lockOwner": 6,
                             "oseq": 3, "lseq": 0})
        self.assertEqual(kw["open_sid"], (2, b"o" * 12))
        self.assertEqual(kw["open_seqid"], 3)

    def test_an_existing_owner_lock_names_the_lock_stateid_at_its_seqid(self):
        r = make_replayer(sid_seq={2: 4}, sid_other={2: b"l" * 12})
        kw = self.encode(r, {"wr": False, "lo": 0, "hi": 2,
                             "newOwner": False, "openSid": -1, "lockSid": 2,
                             "lockOwner": 6, "oseq": 0, "lseq": 5})
        self.assertEqual(kw["lock_sid"], (4, b"l" * 12))

    def test_an_unlearned_stateid_still_goes_out_with_seqid_0(self):
        r = make_replayer(sid_seq={}, sid_other={})
        kw = self.encode(r, {"wr": False, "lo": 0, "hi": 2,
                             "newOwner": False, "openSid": -1, "lockSid": 9,
                             "lockOwner": 6, "oseq": 0, "lseq": 1})
        self.assertEqual(kw["lock_sid"][0], 0)


class StaleStateidSeqidOnTheWire(unittest.TestCase):
    """A sequenced op's stateid goes out at the server's seqid for that Sid,
    because the two sides' numbering can drift (GD-38b: ganesha's open
    seqid runs one ahead of the model's).  What the model asks about is the
    DISTANCE from the current seqid: 0 or the exact seqid means "current",
    and a stale argSeq must stay stale on the wire.  Sending the server's
    current seqid instead turned every stale-seqid CLOSE into an ordinary
    CLOSE, which the server rightly honored -- and that read as the server
    honoring a stale CLOSE."""

    OTHER = b"o" * 12

    def close_seqid(self, r, arg_seq):
        captured = {}

        def fake_enc_close(oseq, sid):
            captured["sid"] = sid
            return b""
        real = r4.c4.enc_close
        r4.c4.enc_close = fake_enc_close
        try:
            r.encode_op({"tag": "RClose",
                         "value": {"sid": 0, "argSeq": arg_seq, "oseq": 4}})
        finally:
            r4.c4.enc_close = real
        self.assertEqual(captured["sid"][1], self.OTHER)
        return captured["sid"][0]

    def replayer(self, wire, model):
        return make_replayer(sid_seq={0: wire}, sid_mseq={0: model},
                             sid_other={0: self.OTHER})

    def test_a_stale_seqid_goes_out_stale(self):
        self.assertEqual(self.close_seqid(self.replayer(2, 2), 1), 1)

    def test_the_exact_seqid_goes_out_as_the_servers_current(self):
        self.assertEqual(self.close_seqid(self.replayer(2, 2), 2), 2)

    def test_zero_goes_out_as_the_servers_current(self):
        self.assertEqual(self.close_seqid(self.replayer(2, 2), 0), 2)

    def test_the_distance_survives_a_server_running_ahead(self):
        r = self.replayer(3, 2)
        self.assertEqual(self.close_seqid(r, 2), 3)
        self.assertEqual(self.close_seqid(r, 1), 2)

    def test_a_stale_seqid_never_becomes_the_wildcard(self):
        # The server is behind the model: there is no older seqid to send,
        # and 0 would mean "current".  The oldest real one is the answer.
        self.assertEqual(self.close_seqid(self.replayer(1, 2), 1), 1)

    def test_without_the_models_seqid_it_falls_back_to_the_servers(self):
        r = make_replayer(sid_seq={0: 2}, sid_other={0: self.OTHER})
        self.assertEqual(self.close_seqid(r, 1), 2)

    def test_learning_a_stateid_records_both_seqids(self):
        r = make_replayer()
        mism = []
        r.learn_sid(0, (3, self.OTHER), mism, expect_seq=2, what="SOpen")
        self.assertEqual((r.sid_seq[0], r.sid_mseq[0]), (3, 2))
        self.assertEqual(len(mism), 1)      # the seqid finding, as before

    def test_a_seqid_bump_records_both_seqids(self):
        r = self.replayer(2, 2)
        r.relearn_seq({"tag": "ROpenDowngrade", "value": {"sid": 0}},
                      {"stateid": (3, self.OTHER)}, 3)
        self.assertEqual((r.sid_seq[0], r.sid_mseq[0]), (3, 3))

    def test_a_stale_selref_goes_out_stale(self):
        r = self.replayer(2, 2)
        sel = {"tag": "SelRef",
               "value": {"sid": 0, "argSeq": 1,
                         "kind": {"tag": "KOpen", "value": ()}}}
        self.assertEqual(r.resolve_sel(sel), (1, self.OTHER))


class TestStateid(unittest.TestCase):
    """TEST_STATEID carries a list of stateids and answers one status per
    stateid inside a reply whose own status is NFS4_OK (RFC 8881 18.48).
    The request must send each selector as any other op would -- the special
    stateids as themselves, a SelRef at the model's distance from the current
    seqid -- and the comparison must be on the per-stateid array, because the
    operation status alone says nothing."""

    OTHER = b"t" * 12

    def replayer(self):
        return make_replayer(sid_seq={0: 2}, sid_mseq={0: 2},
                             sid_other={0: self.OTHER})

    @staticmethod
    def ref(arg_seq):
        return {"tag": "SelRef",
                "value": {"sid": 0, "argSeq": arg_seq,
                          "kind": {"tag": "KOpen", "value": ()}}}

    def test_each_selector_goes_out_as_its_own_stateid(self):
        wire = self.replayer().encode_op(
            {"tag": "RTestStateid",
             "value": [{"tag": "SelAnon", "value": ()},
                       {"tag": "SelBypass", "value": ()},
                       self.ref(0), self.ref(2), self.ref(1), self.ref(3)]})
        u = r4.c4.Unpacker(wire)
        self.assertEqual(u.uint32(), r4.c4.OP_TEST_STATEID)
        self.assertEqual(u.uint32(), 6)
        sids = [(u.uint32(), u.opaque_fixed(12)) for _ in range(6)]
        u.done()
        self.assertEqual(sids, [r4.c4.ANON_STATEID, r4.c4.BYPASS_STATEID,
                                (2, self.OTHER), (2, self.OTHER),
                                (1, self.OTHER), (3, self.OTHER)])

    def test_an_empty_list_is_an_empty_array(self):
        wire = self.replayer().encode_op({"tag": "RTestStateid", "value": []})
        self.assertEqual(wire, struct.pack(">II", r4.c4.OP_TEST_STATEID, 0))

    def test_the_reply_decodes_one_code_per_stateid_in_order(self):
        codes = [NFS4_OK, NFS4ERR_OLD_STATEID, NFS4ERR_BAD_STATEID]
        u = r4.c4.Unpacker(struct.pack(">IIII", len(codes), *codes))
        self.assertEqual(r4.c4.DECODERS[r4.c4.OP_TEST_STATEID](u, NFS4_OK),
                         {"codes": codes})
        u.done()

    def test_a_refused_reply_has_no_body(self):
        u = r4.c4.Unpacker(b"")
        self.assertEqual(
            r4.c4.DECODERS[r4.c4.OP_TEST_STATEID](u, NFS4ERR_BAD_STATEID), {})

    def check(self, want, got):
        mism = []
        self.replayer().check_result(
            {"tag": "STestStateid", "value": {"st": NFS4_OK, "codes": want}},
            {"status": NFS4_OK, "codes": got}, {}, mism, None)
        return mism

    def test_matching_codes_are_no_finding(self):
        codes = [NFS4_OK, NFS4ERR_OLD_STATEID, NFS4ERR_BAD_STATEID]
        self.assertEqual(self.check(codes, list(codes)), [])

    def test_a_differing_code_is_a_finding(self):
        # A server that does not compare the seqid answers OK for the stale
        # one; the operation status still matches, so only the array shows it.
        mism = self.check([NFS4_OK, NFS4ERR_OLD_STATEID], [NFS4_OK, NFS4_OK])
        self.assertEqual(len(mism), 1)
        self.assertEqual((mism[0].op, mism[0].kind), ("STestStateid", "codes"))

    def test_a_short_array_is_a_finding(self):
        self.assertEqual(len(self.check([NFS4_OK, NFS4_OK], [NFS4_OK])), 1)

    def test_a_long_array_is_a_finding(self):
        # One code more than stateids asked about: a comparison that only
        # walks the expected entries would accept it.
        self.assertEqual(len(self.check([NFS4_OK], [NFS4_OK, NFS4_OK])), 1)

    def test_the_same_codes_in_another_order_are_a_finding(self):
        # The codes answer the stateids position by position, so the right
        # codes against the wrong stateids are wrong.
        self.assertEqual(len(self.check([NFS4_OK, NFS4ERR_OLD_STATEID],
                                        [NFS4ERR_OLD_STATEID, NFS4_OK])), 1)


class StaleAndBadFilehandle(unittest.TestCase):
    """A PUTFH of a handle whose object is gone is NFS4ERR_STALE, and one of
    bytes no server issued is NFS4ERR_BADHANDLE (RFC 8881 15.1.2.7 and
    15.1.2.1).  The stale handle must be the one the server issued while the
    object lived; the bad one must be refused for what it is and not for its
    length.  Where a stale handle is refused -- at PUTFH or at its first use
    -- is the server's choice, and the model says so with PUTFH's own
    stAccept, not with a capability."""

    FH = b"\x01" + b"h" * 27

    @staticmethod
    def putfh_arg(wire):
        u = r4.c4.Unpacker(wire)
        op = u.uint32()
        fh = u.opaque_var()
        u.done()
        return op, fh

    def test_a_stale_putfh_sends_the_handle_the_server_issued(self):
        r = make_replayer(fh={7: self.FH})
        self.assertEqual(
            self.putfh_arg(r.encode_op({"tag": "RPutfh", "value": 7})),
            (r4.c4.OP_PUTFH, self.FH))

    def test_a_bad_putfh_sends_the_bad_handle(self):
        r = make_replayer(fh={7: self.FH})
        self.assertEqual(
            self.putfh_arg(r.encode_op({"tag": "RPutfhBad", "value": ()})),
            (r4.c4.OP_PUTFH, r4.BAD_FH))

    def test_the_bad_handle_can_only_be_refused_as_a_bad_handle(self):
        # Empty is NOFILEHANDLE to knfsd, over NFS4_FHSIZE is a decode error,
        # and a leading 1 is a version-1 knfsd handle, which is STALE when it
        # names no export.  It is not the dry-run placeholder either.
        self.assertTrue(0 < len(r4.BAD_FH) <= 128)
        self.assertNotEqual(r4.BAD_FH[0], 1)
        self.assertNotEqual(r4.BAD_FH, make_replayer(dry=True).real_fh(99))

    def check(self, want, accept, got, op="RPutfh", r=None):
        mism = []
        (r or make_replayer()).check_result(
            {"tag": "SPutfh", "value": {"st": want, "stAccept": accept}},
            {"status": got}, {"cur": None, "saved": None}, mism,
            {"tag": op, "value": 7})
        return mism

    def test_a_refusal_at_putfh_is_accepted_and_ends_the_comparison(self):
        # The model predicts PUTFH OK and the refusal at the next operation;
        # a server that refuses at PUTFH answers one result fewer, and the
        # accepted status is what waives the compound's length and status.
        r = make_replayer()
        self.assertEqual(
            self.check(NFS4_OK, [NFS4_OK, NFS4ERR_STALE], NFS4ERR_STALE,
                       r=r), [])
        self.assertEqual(r.tol_status, 1)

    def test_a_server_that_defers_the_refusal_matches_the_model(self):
        r = make_replayer()
        self.assertEqual(
            self.check(NFS4_OK, [NFS4_OK, NFS4ERR_STALE], NFS4_OK, r=r), [])
        self.assertEqual(r.tol_status, 0)

    def test_matching_bad_handle_refusals_are_no_finding(self):
        self.assertEqual(
            self.check(NFS4ERR_BADHANDLE, [NFS4ERR_BADHANDLE],
                       NFS4ERR_BADHANDLE, "RPutfhBad"), [])

    def test_stale_for_a_handle_the_model_holds_live_is_a_finding(self):
        mism = self.check(NFS4_OK, [NFS4_OK], NFS4ERR_STALE)
        self.assertEqual(len(mism), 1)
        self.assertEqual((mism[0].op, mism[0].kind), ("SPutfh", "status"))

    def test_an_accepted_bad_handle_is_a_finding(self):
        mism = self.check(NFS4ERR_BADHANDLE, [NFS4ERR_BADHANDLE], NFS4_OK,
                          "RPutfhBad")
        self.assertEqual(len(mism), 1)
        self.assertEqual((mism[0].expected, mism[0].actual),
                         (NFS4ERR_BADHANDLE, NFS4_OK))

    def test_the_two_refusals_are_not_interchangeable(self):
        self.assertEqual(
            len(self.check(NFS4_OK, [NFS4_OK, NFS4ERR_STALE],
                           NFS4ERR_BADHANDLE)), 1)
        self.assertEqual(
            len(self.check(NFS4_OK, [NFS4_OK, NFS4ERR_BADHANDLE],
                           NFS4ERR_STALE, "RPutfhBad")), 1)


class StubClient:
    """Answers every COMPOUND with one canned reply."""

    def __init__(self, status, results):
        self.reply = {"status": status, "raw": b"", "stable": b"",
                      "results": [{"status": st} for st in results]}
        self.recalls = []

    def compound(self, minor, encoded, tag=None):
        return self.reply

    def drain_backchannel(self, timeout):
        pass


class AcceptedRefusalThroughCompound(unittest.TestCase):
    """The early refusal at PUTFH, run through run_compound: an accepted
    error stops the comparison of the compound's length and status, so it
    must itself be the last result and the compound's status (RFC 8881
    16.2.3).  The model's compound is PUTFH of a stale handle (OK, with
    NFS4ERR_STALE accepted) and a GETATTR that answers NFS4ERR_STALE."""

    LAB = {"tag": 1,
           "ops": [{"tag": "RPutfh", "value": 7}, {"tag": "RGetattr"}],
           "results": [
               {"tag": "SPutfh",
                "value": {"st": NFS4_OK,
                          "stAccept": [NFS4_OK, NFS4ERR_STALE]}},
               {"tag": "SGetattr", "value": {"st": NFS4ERR_STALE}}],
           "status": NFS4ERR_STALE}

    def run_reply(self, status, results):
        r = make_replayer(fh={7: StaleAndBadFilehandle.FH},
                          c=StubClient(status, results), compounds=0,
                          replay_cache={}, registry=None, keep_going=True,
                          unmatched=[], cur_open_client=None)
        r.run_compound(3, self.LAB)
        return [f for _, _, fs in r.unmatched for f in fs]

    def test_a_server_that_refuses_at_first_use_passes(self):
        self.assertEqual(
            self.run_reply(NFS4ERR_STALE, [NFS4_OK, NFS4ERR_STALE]), [])

    def test_a_server_that_refuses_at_putfh_passes(self):
        self.assertEqual(self.run_reply(NFS4ERR_STALE, [NFS4ERR_STALE]), [])

    def test_an_accepted_refusal_under_an_ok_compound_status_fails(self):
        mism = self.run_reply(NFS4_OK, [NFS4ERR_STALE])
        self.assertEqual([(f.op, f.kind, f.expected, f.actual) for f in mism],
                         [("compound", "status", NFS4ERR_STALE, NFS4_OK)])

    def test_results_after_an_accepted_refusal_fail(self):
        mism = self.run_reply(NFS4ERR_STALE, [NFS4ERR_STALE, NFS4ERR_STALE])
        self.assertEqual([(f.op, f.kind, f.expected, f.actual) for f in mism],
                         [("compound", "results", 1, 2)])


class KN11Scope(unittest.TestCase):
    """KN-11 forgives READ and WRITE status-only; a LOCK one side granted and
    the other refused parts the lock table, so that arm stops the trace."""

    def test_a_refused_lock_is_not_reconcilable(self):
        f = Finding("SLock", "status", NFS4_OK, NFS4ERR_OLD_STATEID)
        ctx = registry_ctx([], make_replayer(), minor=0)
        dev = kd.NFS4.lookup(f, ctx)
        self.assertIs(dev, kd.KN_11_OPENMODE)
        self.assertFalse(dev.is_reconcilable(f, ctx))

    def test_a_read_openmode_disagreement_still_is(self):
        f = Finding("SRead", "status", NFS4ERR_OPENMODE, NFS4_OK)
        ctx = registry_ctx([], make_replayer(), minor=0)
        dev = kd.NFS4.lookup(f, ctx)
        self.assertIs(dev, kd.KN_11_OPENMODE)
        self.assertTrue(dev.is_reconcilable(f, ctx))


class KN23bScope(unittest.TestCase):
    """KN-23b forgives a 4.0 OPEN that knfsd answers with OPEN4_RESULT_CONFIRM
    where the model's owner is still confirmed -- knfsd released the idle
    open-owner (RFC 7530 9.1.10) and treats it as new (9.1.9) -- and stops
    the trace there, since the OPEN_CONFIRM handshake has parted."""

    def finding(self, expected, actual):
        return Finding("SOpen", "rflags_confirm", expected, actual)

    def test_a_40_open_demanding_confirmation_stops_the_trace(self):
        f = self.finding(False, True)
        ctx = registry_ctx([], make_replayer(), minor=0)
        dev = kd.NFS4.lookup(f, ctx)
        self.assertIs(dev, kd.KN_23B_IDLE_OPEN_OWNER_RECONFIRM)
        self.assertFalse(dev.is_reconcilable(f, ctx))

    def test_not_above_40(self):
        f = self.finding(False, True)
        self.assertIsNone(kd.NFS4.lookup(
            f, registry_ctx([], make_replayer(), minor=1)))

    def test_not_a_server_that_skips_a_confirmation_the_model_wants(self):
        f = self.finding(True, False)
        self.assertIsNone(kd.NFS4.lookup(
            f, registry_ctx([], make_replayer(), minor=0)))


class KN25Scope(unittest.TestCase):
    """KN-25 forgives a 4.0 new_lock_owner=TRUE LOCK that knfsd grants where
    the model answers BAD_SEQID -- the lock-owner holds locks on the file
    through another open, and knfsd gives it a second lock stateid there --
    and stops the trace, since the server now holds lock state the model
    refused.  The request is main's knfsd40_stepState_80_0x7_4 step 77."""

    def lock_ops(self, new_owner):
        return [{"tag": "RPutfh", "value": 2},
                {"tag": "RLock",
                 "value": {"wr": False, "lo": 1, "hi": 3,
                           "newOwner": new_owner,
                           "openSid": 5 if new_owner else -1,
                           "lockSid": -1 if new_owner else 7,
                           "lockOwner": 6, "oseq": 32, "lseq": 4}}]

    def lookup(self, new_owner, minor=0):
        f = Finding("SLock", "status", NFS4ERR_BAD_SEQID, NFS4_OK)
        ctx = registry_ctx(self.lock_ops(new_owner), make_replayer(),
                           minor=minor)
        return f, ctx, kd.NFS4.lookup(f, ctx)

    def test_a_40_new_owner_lock_granted_stops_the_trace(self):
        f, ctx, dev = self.lookup(True)
        self.assertIs(dev, kd.KN_25_LOCK_NEW_OWNER_OTHER_OPEN)
        self.assertFalse(dev.is_reconcilable(f, ctx))

    def test_not_a_lock_through_a_lock_stateid(self):
        self.assertIsNone(self.lookup(False)[2])

    def test_not_above_40(self):
        self.assertIsNone(self.lookup(True, minor=1)[2])


class ExitCode(unittest.TestCase):
    """A lapsed trace is not a failure and not a pass: like a capability
    SKIP it leaves the batch's verdict to the other traces, and a batch of
    nothing but skips and lapses is a SKIP (77)."""

    def test_a_single_lapsed_trace_is_a_skip(self):
        self.assertEqual(r4.exit_code({"lapsed": 1}, 1), 77)

    def test_a_lapse_beside_passing_traces_is_a_pass(self):
        self.assertEqual(r4.exit_code({"ok": 7, "lapsed": 1}, 8), 0)

    def test_skips_and_lapses_together_are_a_skip(self):
        self.assertEqual(r4.exit_code({"skip": 1, "lapsed": 1}, 2), 77)

    def test_a_mismatch_fails_whatever_else_happened(self):
        self.assertEqual(r4.exit_code({"ok": 6, "lapsed": 1, "mismatch": 1},
                                      8), 1)

    def test_an_error_fails(self):
        self.assertEqual(r4.exit_code({"error": 1, "skip": 1}, 2), 1)



class Exclusive41Encoding(unittest.TestCase):
    """EXCLUSIVE4_1 (RFC 8881 18.16.3) carries the verifier and then a
    cva_attrs fattr4; the model's HExclusive41 sets only the mode there."""

    def test_encodes_createmode_3_with_a_mode_fattr(self):
        verf = b"\0" * 7 + b"\1"
        out = r4.c4.enc_open(1, 1, 0, 7, b"oo",
                             ("EXCLUSIVE41", verf, 0o644), ("NULL", "x"))
        self.assertIn(struct.pack(">II", 1, 3) + verf +
                      struct.pack(">IIIII", 2, 0, 1 << (33 - 32), 4, 0o644),
                      out)
        self.assertNotIn(struct.pack(">II", 1, 2) + verf, out)



class AttrsetTimes(unittest.TestCase):
    """An exclusive create keeps its verifier in time_access/time_modify, so
    OPEN's attrset must name both (RFC 7530 16.16.5, RFC 8881 18.16.4).  A
    client acts on the attribute or its _set form alike."""

    def test_both_times_in_either_form(self):
        self.assertIs(r4.attrset_times([47, 53]), True)
        self.assertIs(r4.attrset_times([48, 54]), True)
        self.assertIs(r4.attrset_times([47, 54]), True)

    def test_neither_time(self):
        self.assertIs(r4.attrset_times([33]), False)
        self.assertIs(r4.attrset_times([]), False)

    def test_one_time_only_is_neither_answer(self):
        self.assertIs(r4.attrset_times([33, 47]), None)

    def test_an_exclusive_open_naming_no_time_is_a_finding(self):
        class Bare(r4.Replayer):
            def learn_sid(self, *a, **k):
                pass

            def check_cinfo(self, *a, **k):
                pass

            def check_deleg(self, *a, **k):
                pass

        r = make_replayer(Bare, sid_client={}, cur_open_client=0,
                          sid_owner={})
        exp = {"tag": "SOpen",
               "value": {"st": NFS4_OK, "sid": 0, "seq": 1,
                         "needConfirm": False, "cinfo": {},
                         "deleg": {"tag": "DNone", "value": ()},
                         "attrsetTimes": True}}
        wire = {"status": NFS4_OK, "stateid": None, "rflags": 0,
                "cinfo": {}, "attrset": [33]}
        mism = []
        r.check_result(exp, wire, {"cur": 1}, mism, None)
        self.assertEqual([(f.op, f.kind) for f in mism],
                         [("SOpen", "attrset_times")])
        mism = []
        r.check_result(exp, dict(wire, attrset=[33, 47, 53]), {"cur": 1},
                       mism, None)
        self.assertEqual(mism, [])



class PnfsMdsNoLayouts(unittest.TestCase):
    """Under T_PNFS_MDS_NO_LAYOUTS a server may claim the pNFS MDS role in
    EXCHANGE_ID (RFC 8881 13.1) while the file system under test offers no
    layouts.  The flag alone must then not skip the trace; without the
    tolerance, or with the flag missing where the model expects it, it
    still does."""

    def exchange_id(self, r, model_pnfs, wire_pnfs):
        v = {"st": NFS4_OK, "client": 1, "csSeq": 1, "confirmedR": False,
             "pnfsMds": model_pnfs}
        flags = r4.c4.EXCHGID4_FLAG_USE_PNFS_MDS if wire_pnfs else 0
        wire = {"status": NFS4_OK, "clientid": 0x1234, "sequenceid": 1,
                "flags": flags}
        mism = []
        r.check_result({"tag": "SExchangeId", "value": v}, wire,
                       {"cur": None, "saved": None}, mism, None)
        return mism

    def replayer(self, tol):
        return make_replayer(caps={"tolPnfsMdsNoLayouts": tol},
                             clientid={}, cs_base={})

    def test_tolerated_mds_flag_is_accepted(self):
        self.assertEqual(self.exchange_id(self.replayer(True), False, True),
                         [])

    def test_mds_flag_without_the_tolerance_skips(self):
        with self.assertRaises(r4.CapsSkip):
            self.exchange_id(self.replayer(False), False, True)

    def test_missing_mds_flag_still_skips(self):
        # The tolerance widens "unsupported" only; a trace that assumes
        # pNFS still needs the flag.
        with self.assertRaises(r4.CapsSkip):
            self.exchange_id(self.replayer(True), True, False)


class KN26Scope(unittest.TestCase):
    """KN-26 forgives the INVAL knfsd gives a BIND_CONN_TO_SESSION that would
    change the channels of the connection it arrives on (RFC 8881 18.34.3),
    and nothing else about the operation."""

    def finding(self, expected, actual, op="SBindConnToSession"):
        return Finding(op, "status", expected, actual)

    def lookup(self, f):
        return kd.NFS4.lookup(f, registry_ctx([], make_replayer(), minor=1))

    def test_inval_for_a_status_the_model_called_ok(self):
        f = self.finding(NFS4_OK, 22)
        dev = self.lookup(f)
        self.assertIs(dev, kd.KN_26_BINDCONN_CHANNEL_CHANGE)
        self.assertTrue(dev.is_reconcilable(f, registry_ctx(
            [], make_replayer(), minor=1)))

    def test_not_any_other_status(self):
        self.assertIsNone(self.lookup(self.finding(NFS4_OK, 10052)))

    def test_not_a_server_that_accepts_what_the_model_refuses(self):
        self.assertIsNone(self.lookup(self.finding(22, NFS4_OK)))

    def test_not_another_operation(self):
        self.assertIsNone(self.lookup(self.finding(NFS4_OK, 22, "SSecinfo")))


class TooBigToCache(unittest.TestCase):
    """A session granted a smaller reply cache than the harness asked for
    gets sa_cachethis FALSE on the compounds that can fill it (RFC 8881
    2.10.6.4): Linux nfsd grants 2 KiB and would answer a READLINK with
    NFS4ERR_REP_TOO_BIG_TO_CACHE and shorten a READ otherwise."""

    SEQ = {"tag": "RSequence", "value": {"sess": 0, "slot": 0, "seq": 1,
                                         "cacheThis": True}}
    PUTFH = {"tag": "RPutfh", "value": 0}

    def replayer(self, granted):
        return make_replayer(sess_cache={0: granted},
                             sess={0: b"S" * 16})

    def test_a_small_grant_uncaches_a_read(self):
        r = self.replayer(2196)
        for big in ("RRead", "RReadlink", "RReaddir", "RGetxattr"):
            self.assertTrue(r.too_big_to_cache(
                [self.SEQ, self.PUTFH, {"tag": big, "value": ()}]), big)

    def test_the_grant_that_was_asked_for_changes_nothing(self):
        r = self.replayer(r4.c4.SESSION_MAXRESP_CACHED)
        self.assertFalse(r.too_big_to_cache(
            [self.SEQ, self.PUTFH, {"tag": "RRead", "value": ()}]))

    def test_a_compound_with_no_large_reply_keeps_the_trace_flag(self):
        r = self.replayer(2196)
        self.assertFalse(r.too_big_to_cache(
            [self.SEQ, self.PUTFH, {"tag": "RGetattr", "value": ()}]))

    def test_an_unknown_grant_or_no_sequence_keeps_the_trace_flag(self):
        read = {"tag": "RRead", "value": ()}
        self.assertFalse(self.replayer(None).too_big_to_cache(
            [self.SEQ, self.PUTFH, read]))
        self.assertFalse(self.replayer(2196).too_big_to_cache(
            [self.PUTFH, read]))

    def test_the_flag_that_goes_out(self):
        r = self.replayer(2196)
        for uncached, want in ((False, True), (True, False)):
            r.uncached = uncached
            wire = r.encode_op(self.SEQ)
            # sa_cachethis is the last word of the SEQUENCE arguments.
            self.assertEqual(wire[-4:], struct.pack(">I", want))


class SequenceReplayStatusFlags(unittest.TestCase):
    """A replayed request must come back with the cached reply, but the
    SEQUENCE result's sr_status_flags describe the callback path and lease
    now, and Linux nfsd recomputes them on a replay (nfsd4_enc_sequence_replay),
    so they are not part of the comparison."""

    @staticmethod
    def reply(flags, tag=b"", rest=b"tail"):
        pad = (-len(tag)) % 4
        raw = (struct.pack(">I", 0) + struct.pack(">I", len(tag)) + tag
               + b"\0" * pad + struct.pack(">I", 2)
               + struct.pack(">II", r4.c4.OP_SEQUENCE, 0) + b"S" * 16
               + struct.pack(">IIIII", 4, 0, 31, 31, flags) + rest)
        return raw, tag, [{"op": r4.c4.OP_SEQUENCE, "status": 0}]

    def test_flags_are_masked(self):
        a = r4.c4._mask_seq_status_flags(*self.reply(0))
        b = r4.c4._mask_seq_status_flags(*self.reply(1))
        self.assertEqual(a, b)

    def test_nothing_else_is_masked(self):
        a = r4.c4._mask_seq_status_flags(*self.reply(0, rest=b"tail"))
        b = r4.c4._mask_seq_status_flags(*self.reply(0, rest=b"tall"))
        self.assertNotEqual(a, b)

    def test_a_tag_shifts_the_flags_word_with_its_padding(self):
        a = r4.c4._mask_seq_status_flags(*self.reply(0, tag=b"abcde"))
        b = r4.c4._mask_seq_status_flags(*self.reply(1, tag=b"abcde"))
        self.assertEqual(a, b)

    def test_a_reply_without_a_sequence_is_untouched(self):
        raw = b"\x00" * 24
        self.assertEqual(r4.c4._mask_seq_status_flags(raw, b"", []), raw)
        self.assertEqual(r4.c4._mask_seq_status_flags(
            raw, b"", [{"op": r4.c4.OP_SEQUENCE, "status": 10063}]), raw)


class ExchangeIdConfirmedR(unittest.TestCase):
    """EXCHGID4_FLAG_CONFIRMED_R is 0x80000000 (RFC 8881 18.35).  The replayer
    once read 0x40000000, the client's UPD_CONFIRMED_REC_A, so every server
    that answered a repeat EXCHANGE_ID correctly was reported as having left
    the flag clear."""

    def exchange_id(self, model_confirmed, wire_flags):
        v = {"st": NFS4_OK, "client": 1, "csSeq": 1,
             "confirmedR": model_confirmed, "pnfsMds": False}
        wire = {"status": NFS4_OK, "clientid": 0x1234, "sequenceid": 1,
                "flags": wire_flags}
        mism = []
        r = make_replayer(caps={}, clientid={}, cs_base={})
        r.check_result({"tag": "SExchangeId", "value": v}, wire,
                       {"cur": None, "saved": None}, mism, None)
        return mism

    def test_the_top_bit_is_confirmed_r(self):
        self.assertEqual(r4.EXCHGID4_FLAG_CONFIRMED_R, 0x80000000)
        self.assertEqual(self.exchange_id(True, 0x80000000), [])
        self.assertEqual(self.exchange_id(False, 0), [])

    def test_the_update_flag_is_not_confirmed_r(self):
        self.assertEqual(len(self.exchange_id(True, 0x40000000)), 1)
        self.assertEqual(self.exchange_id(False, 0x40000000), [])


if __name__ == "__main__":
    unittest.main()
