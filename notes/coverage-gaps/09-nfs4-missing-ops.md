<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# 9. NFSv4 operations not in the model

**Model:** nfs4 · **Size:** varies · **Status:** todo

## What it is

The nfs4 model has 60 reply kinds (the `S...` variants of `OpRes` in
`quint/nfs/nfs4_ops.qnt`). One of them, `SGetattrWide`, is a second shape of
GETATTR, so that is 59 operations. Comparing against the operation lists in
RFC 7530, RFC 8881 and RFC 7862 leaves the 14 below. There were 15 until
TEST_STATEID was added ([gap 1](01-nfs4-test-stateid.md), done); its row is
kept below for the record.

"Status" comes from the tables in RFC 8881 §17 (for 4.0 and 4.1 operations,
as NFSv4.1 rates them) and RFC 7862 §13 (for 4.2 operations): REQ
(required), REC (recommended), OPT (optional), MNI (must not implement).
Section numbers and statuses are verified against the RFC text.

| Operation | RFC | Status | Worth adding? | Notes |
|-----------|-----|--------|---------------|-------|
| TEST_STATEID | 8881 §18.48 | REQ | done | [Gap 1](01-nfs4-test-stateid.md), merged in #66. |
| SECINFO_NO_NAME | 8881 §18.45 | REC | **yes** | SECINFO's partner for the current handle or its parent. See below. Small. |
| OFFLOAD_STATUS, OFFLOAD_CANCEL | 7862 §15.9, §15.8 | OPT | **yes, later** | Asynchronous COPY. The model's COPY is synchronous only, so an async mode comes first. See below. Medium. |
| GET_DIR_DELEGATION | 8881 §18.39 | OPT | maybe | Directory delegations. A server may always refuse with `NFS4ERR_DIRDELEG_UNAVAIL`, and granting needs CB_NOTIFY on the callback channel. The refusal alone is a cheap arm. |
| WANT_DELEGATION | 8881 §18.49 | OPT | maybe | Asks for a delegation without an OPEN. Interacts with recall, which the model has only as "a recall happened". |
| COPY_NOTIFY | 7862 §15.3 | OPT | no | Inter-server copy. Needs a second server. |
| LAYOUTERROR, LAYOUTSTATS | 7862 §15.6, §15.7 | OPT | maybe | pNFS reporting. Mostly "accept and ignore", so few interesting outcomes. |
| PUTPUBFH | 7530 §16.21 | REQ | small | Like PUTROOTFH, for the public filehandle. Few outcomes. |
| OPENATTR | 7530 §16.17 | OPT | low | Named attributes; rarely supported. `NOTSUPP` is a fine answer. |
| DELEGPURGE | 7530 §16.5 | OPT | low | Part of delegation recovery after a **client** restart, not a server restart. RFC 7530 §10.2.1: a server that supports `CLAIM_DELEGATE_PREV` "MUST NOT remove the delegations until either the client does a DELEGPURGE or one lease period has elapsed". The hook is the model's existing client-reboot path (`purgeClient` in `nfs4_state.qnt`), so it does not depend on [gap 10](10-nfs4-reclaim.md). A server without `CLAIM_DELEGATE_PREV` may answer `NOTSUPP`. |
| BACKCHANNEL_CTL | 8881 §18.33 | REQ | low | Needs a modelled back channel. |
| GETDEVICELIST | 8881 §18.41 | OPT in 4.1, **MNI in 4.2** | **no** | RFC 7862 §13 marks it "MNI", and §14.2.4 says "Clients and servers MUST NOT implement the GETDEVICELIST operation." The only useful arm is "a 4.2 server answers `NOTSUPP`". |
| SET_SSV | 8881 §18.47 | REQ | no | SSV security; out of scope with authentication. |

**The callback channel is missing as a whole.** No server-to-client
operation (RFC 8881 §20: CB_RECALL, CB_LAYOUTRECALL, CB_NOTIFY,
CB_RECALL_ANY, CB_GETATTR; RFC 7862: CB_OFFLOAD) is modelled as a message.
The model records that a recall is owed (the `recalls` field on `SOpen` and
others, and `doRecallDeleg`), and the harness is expected to observe a
CB_RECALL, but the callback is not a step in the trace. `quint/README.md`
lists "the callback channel beyond the fact of a recall" as left out. It is
a large piece of work of its own, and it's what WANT_DELEGATION,
GET_DIR_DELEGATION, OFFLOAD and BACKCHANNEL_CTL eventually need.

## SECINFO_NO_NAME in more depth

**What the RFC says** (§18.45.3, verified):

- Two styles: `SECINFO_STYLE4_CURRENT_FH` asks about the current filehandle;
  `SECINFO_STYLE4_PARENT` asks about its parent.
- "If SECINFO_STYLE4_PARENT is specified and there is no parent directory,
  SECINFO_NO_NAME MUST return NFS4ERR_NOENT."
- With the PARENT style it must apply the same access rules as LOOKUPP.

**What the model has.** `opSecinfo` in `nfs4_ops.qnt`, with `RSecinfo` and
`SSecinfo`. Read its comment first; two things carry over:

- "The model predicts the status only -- the flavor list is export policy,
  not filesystem state." Same for SECINFO_NO_NAME.
- SECINFO **consumes** the current filehandle at 4.1+ (`a.with("cfh", -1)`),
  so the next op answers `NOFILEHANDLE`. RFC 8881 §2.6.3.1.1.8 (verified)
  says the same of both: "SECINFO and SECINFO_NO_NAME consume the current
  filehandle (note that this is a change from NFSv4.0)".

**Design.**

```
| RSecinfoNoName(SecinfoStyle)         // SsCurrentFh | SsParent
| SSecinfoNoName({ st: int, stAccept: Set[int] })
```

| Condition | Answer |
|-----------|--------|
| `MINOR == 0` | `OP_ILLEGAL` |
| no current filehandle (`fhGate`) | `NOFILEHANDLE` |
| stale current filehandle (`fhGate`) | `STALE` |
| `SsParent` at the root of the namespace | `NOENT` |
| otherwise | `OK`, and the current filehandle is cleared |

"The root of the namespace" depends on `P_ROOT_EXPORT`, exactly as it does
for LOOKUPP. Reuse whatever `opLookupp` does.

**Generator.** Beside the SECINFO action in `nfs4.qnt`. Follow it with a
GETATTR in the same compound so the consumed-filehandle effect is observed.

**Harness.** `OP_SECINFO_NO_NAME = 52`; the argument is one enum; the reply
decodes like SECINFO's.

## The OFFLOAD pair in more depth

**What the model has.** `opCopy` in `nfs4_ops.qnt`. Its comment calls it
"Intra-server synchronous COPY (RFC 7862 15.2)", and the `copy` capability's
comment in the same file says the same.

**Why it is not small.** OFFLOAD_STATUS and OFFLOAD_CANCEL take the stateid
an asynchronous COPY returned. The model never returns one. So the order is:

1. An async mode for COPY: the reply carries a copy stateid instead of a
   final count, and the copy is "in flight" in `StateDB`.
2. A completion event (abstract, like lease loss) that finishes it.
3. OFFLOAD_STATUS on an in-flight, finished or unknown copy stateid.
4. OFFLOAD_CANCEL on the same three.

A real server decides for itself whether a COPY is synchronous. So whether
the async path is reachable at all on knfsd or ganesha is a policy question
to measure first. If neither ever answers asynchronously for the sizes the
model uses, the only replayable arm is "OFFLOAD_STATUS with an unknown
stateid answers `BAD_STATEID`".

## Harness note

`harness/nfs/nfs4_client.py` defines opcodes for the operations the model
generates, with two exceptions that the model does not generate:

- `OP_DELEGPURGE = 7`, a constant only, with no encoder or decoder;
- `OP_ILLEGAL = 10044`, with `enc_illegal()` and a decoder entry.

Each other operation above needs its opcode, an encoder and a decoder added
there, and an arm in `nfs4_replay.py`.

## Open questions

- An async COPY returns a callback (CB_OFFLOAD) when it finishes. Can
  OFFLOAD_STATUS polling stand in for it until the callback channel exists?
- For the low-value rows, is "the server answers `NOTSUPP` or `OP_ILLEGAL`
  correctly" worth a model arm? It's cheap and catches servers that crash on
  unknown ops. One generic "unsupported operation" request kind could cover
  all of them. The wire half of that already exists: `enc_illegal()` in
  `nfs4_client.py` (see the harness note).

## Done when

- SECINFO_NO_NAME is in.
- The OFFLOAD pair is in, or has been ruled out with a measured reason
  written here.

## References

- [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881) §18 (operations), §20
  (callback operations), §17 table of operation status.
- [RFC 7862](https://www.rfc-editor.org/rfc/rfc7862) §13 (operation status),
  §14.2 (GETDEVICELIST), §15.
- [RFC 7530](https://www.rfc-editor.org/rfc/rfc7530) §10.2.1 (delegation
  recovery), §16.