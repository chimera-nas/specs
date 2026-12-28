<!--
SPDX-FileCopyrightText: 2026 The Quint Specs Authors
SPDX-License-Identifier: MIT
-->
# Quint coverage gaps

Places where the Quint models have no coverage, or very little, that are
worth adding. Each row links to a doc that says what the gap is, what the
model has today, and what adding it involves.

## Scope

**In scope for now:** nfs4, smb2 and posix.

**Not looked at yet, by choice:** nfs3, s3, nfsaux and nfsdrc. Nothing here
says those suites are complete; they simply haven't been surveyed.

**Not listed, because the model can't express them at all:** SMB2
authentication and cryptography, file contents, and real timestamps.

### Is the gap deliberate? Unknown for half the list

[`quint/README.md`](../../quint/README.md) has a "Left out" line for each
model. Five of the ten gaps below appear on those lines, and a sixth in part:

| Gap | "Left out" wording in `quint/README.md` |
|-----|------------------------------------------|
| 2 | posix: "extended attributes and ACLs" |
| 4 | smb2: "rename onto an existing name" |
| 7 | smb2: "QUERY_DIRECTORY" |
| 8 | smb2: "IOCTLs" |
| 9 (in part) | nfs4: "the callback channel beyond the fact of a recall". WANT_DELEGATION, GET_DIR_DELEGATION, the OFFLOAD operations and BACKCHANNEL_CTL all need more of the callback channel than the model has. The other rows of gap 9 are on no list. |
| 10 | nfs4: "state reclaim after a server restart"; posix: "anything that needs a crash" |

"Left out" records that the thing is absent. It does not say whether the
authors want it added, would rather not have it, or haven't got to it. **Ask
the maintainers before starting any of these.**

Gap 4 also has a code comment that gives a reason for the omission (see that
doc). Gap 3 had one too: the `usableLayouts` comment in `quint/nfs/nfs4.qnt`
said the generator must not present a stale filehandle (R-CORE-102), until
#68 found a way to model it. Gaps 1, 3, 5 and 6 are on no list.

## Tracker

Status: `todo`, `scoping`, `in progress`, `in review` (with a PR link),
`done`.

| # | Gap | Model | Size | Status |
|---|-----|-------|------|--------|
| 1 | [NFSv4.1 TEST_STATEID](01-nfs4-test-stateid.md) | nfs4 | small model, medium end to end | done ([#66](https://github.com/chimera-nas/specs/pull/66), chimera [#1946](https://github.com/chimera-nas/chimera/pull/1946)); knfsd waits on [#69](https://github.com/chimera-nas/specs/pull/69) |
| 2 | [Extended attributes](02-posix-xattrs.md) | posix | medium | todo |
| 3 | [Stale and bad filehandles, and other thin error paths](03-nfs4-error-paths.md) | nfs4 | small each | in progress: filehandles done ([#68](https://github.com/chimera-nas/specs/pull/68), chimera [#1968](https://github.com/chimera-nas/chimera/pull/1968)); the other error paths todo |
| 4 | [Rename that replaces an existing name](04-smb2-rename-replace.md) | smb2 | medium | todo |
| 5 | [renameat2 flags and flock(2)](05-posix-renameat2-flock.md) | posix | medium | todo |
| 6 | [QUERY_INFO and SET_INFO classes](06-smb2-info-classes.md) | smb2 | medium | todo |
| 7 | [QUERY_DIRECTORY](07-smb2-query-directory.md) | smb2 | large | todo |
| 8 | [IOCTL / FSCTLs](08-smb2-ioctl.md) | smb2 | large | todo |
| 9 | [NFSv4 operations not in the model](09-nfs4-missing-ops.md) | nfs4 | varies | todo |
| 10 | [Server restart and state reclaim](10-nfs4-reclaim.md) | nfs4 | large | todo |

Rows are ordered roughly by how easy a first contribution is, not by value.
Sizes are estimates from reading the code, not from doing the work.

### What the finished work found

Adding coverage is also a way to find bugs: each new trace is replayed
against real servers. So far:

| Found in | Where | What | Done with it |
|----------|-------|------|--------------|
| gap 1 | chimera | TEST_STATEID compared neither the seqid nor the owner, so an old or a future seqid, and another client's stateid, answered `OK` | fixed in chimera #1946 |
| gap 1 | NFS-Ganesha V6.5 | TEST_STATEID answers `OK` for another client's live stateid | deviation `G4-test-stateid-any-client` |
| gap 3 | chimera | an EXCLUSIVE4 OPEN of a dangling symbolic link answered `NOENT`, not `EXIST`, on the linux and io_uring backends | fixed in chimera #1968 |
| gap 3 | knfsd (Linux before 6.9) | a regular file's handle is still served for a moment after its CLOSE and REMOVE | knfsd's configs run a scenario without the regular file |
| gap 1, knfsd follow-up | this repo's harness | `nfs4_replay.py` read `EXCHGID4_FLAG_CONFIRMED_R` from the wrong bit, which had produced a false ganesha deviation | fixed in #69 (open) |

Each gap doc says more under "What replaying it found".

### Seen but not yet written up

Found while reviewing the ten docs. Each needs its own doc before work
starts.

| Gap | Model | Evidence |
|-----|-------|----------|
| READDIR over more than one request (cookie continuation) | nfs4 | The comment on `opReaddir` in `quint/nfs/nfs4_ops.qnt` says "cookie continuation is deferred". `E_BAD_COOKIE` is defined and unused. Same shape as [gap 7](07-smb2-query-directory.md), and probably smaller. |
| Permission errors (`ACCESS`, `PERM`) | nfs4 | The model has one principal, so `quint/nfs/nfs4_coverage_baseline.txt` has no `:ACCESS` or `:PERM` bucket for any operation. `quint/README.md` lists "more than one principal" as left out. |
| OFD locks (`F_OFD_SETLK` and friends) | posix | `LockCmd` in `quint/posix/posix_ops.qnt` is `CSetlk`, `CSetlkw`, `CGetlk` only. See [gap 5](05-posix-renameat2-flock.md). |
| Persistent handles | smb2 | Listed as left out in `quint/README.md`. Needs a server restart, like [gap 10](10-nfs4-reclaim.md). |
| GET_DIR_DELEGATION | nfs4 | Now a row in [gap 9](09-nfs4-missing-ops.md). |

## What "adding coverage" involves

Most gaps touch the same five places. A change that stops at the model is not
finished, because no trace will reach a server until the harness can send it.

1. **Model.** A request kind, a reply kind and a pure `op...` evaluator in the
   suite's `*_ops.qnt`, wired into the dispatcher.
2. **Generator.** An action in the suite's top-level `.qnt` that builds the
   request from live state, in a step flavour of its own so simulation
   reaches it. Adding an action to an existing flavour's list re-rolls every
   walk of that flavour in every cell, and buckets those walks used to reach
   can vanish (see [gap 1](01-nfs4-test-stateid.md)). A fixed `run` scenario
   alongside covers shapes a walk reaches rarely or not at all.
3. **Self-tests.** `run` tests in `*Test.qnt` for each outcome, success and
   every error the model can return.
4. **Coverage.** Where the suite has a `coverage.py` and a baseline file, add
   the new buckets to the baseline. See the note below: the gate itself does
   not run in this repo.
5. **Harness.** Teach the replayer to encode the request and decode the reply
   (for example `harness/nfs/nfs4_client.py` and `nfs4_replay.py`).

If a server answers differently from the standard, the model keeps predicting
what the standard says and the difference is recorded as a **deviation**. A
deviation has three parts, and it is not complete without all of them:

1. the id, declared with its citation under `DEVS.known` in the suite's
   schema (for nfs4 that is `quint/nfs4/corpus.schema.json`, not a file under
   `quint/nfs/`);
2. a branch in the evaluator guarded on that id (`hasDev` in `nfs4_ops.qnt`,
   `dev` in `posix_ops.qnt`), which predicts what the server does and records
   the hit in `devHits`;
3. the id enabled in the config of the cell whose server deviates.
   `tools/devliveness.py` then checks that the cell's corpus still takes the
   branch, so a cell that enables a deviation it never reaches fails.

So a deviation is a model change, but a named and guarded one: with the id
off, the model is the standard.

Read [`CONTRIBUTING.md`](../../CONTRIBUTING.md) before opening a PR. It asks
for an SPDX header on every new file; `reuse lint` gates every PR.

### What can and can't be checked without a server

| Step | Runs with no server? |
|------|----------------------|
| `quint test`, `quint run` | yes |
| Trace generation and `coverage.py` | yes, through [`tools/measure-nfs4.sh`](../../tools/measure-nfs4.sh) for nfs4 |
| `harness/nfs/test_nfs4_replay.py` (replayer unit tests) | yes |
| Replay against knfsd, ganesha or Samba | no. The conformance suites need Linux (network namespaces, a KVM guest for knfsd). See the options in `CMakeLists.txt`. |
| The nfs4 coverage gate | reproduced by `tools/measure-nfs4.sh pinned` (see below). The real test, `coverage_nfs4`, is registered in the chimera repo, not here. |

So "replays against a server" in a doc's done-when list needs a Linux
machine or the maintainers' CI.

### The chimera repo

The main NAS server code lives in the chimera repo, which embeds this repo
as the submodule `ext/specs`. It is the "consumer" the comments in
`CMakeLists.txt` refer to. It owns the corpus configs
(`src/server/nfs/tests/quint/configs/nfs4_*.json` for nfs4), the C replayers,
and the coverage gates. A model change is only finished when chimera's
replayer can send the new request too.

Gaps 1 and 3 landed in the same order: the specs PR first; then one chimera
PR with the C replayer's new arms, the config changes, any server fix the
new traces call for, and the `ext/specs` bump to the merged specs commit.
They cannot be split. Once the specs baseline has the new buckets,
chimera's `coverage_nfs4` fails on any bump that arrives without the configs
that produce them, and its replayer fails on any request kind it cannot
encode.

## A caveat on the coverage baselines

A file such as `quint/nfs/nfs4_coverage_baseline.txt` is a minimum the corpus
must keep hitting. It does not list everything the corpus hits. FREE_STATEID
shows the difference: the baseline lists only `LOCKS_HELD`, yet the `lockFree`
generator (`quint/nfs/nfs4.qnt`) produces `OK` as well.

[`tools/measure-nfs4.sh`](../../tools/measure-nfs4.sh) measures real coverage.
It has three modes:

- `run`: every instance in `quint/nfs/nfs4_run.qnt` under every step flavour
  `nfs4.qnt` defines. Needs only this repo.
- `chimera`: chimera's real configs against this checkout's models. Use it
  while working on a gap.
- `pinned`: chimera's real configs against the specs commit chimera pins.
  This reproduces the corpus the gate reads. It refuses to run unless
  chimera's `ext/specs` is clean and at the pinned commit.

Every mode prints what each tree is at (`git describe --always --dirty`), so
a result quoted in a doc can name what was measured.

The measurements so far (before any gap work, and with gaps 1 and 3
merged) are written up in [gap 3](03-nfs4-error-paths.md#step-1-results).

## Conventions in these docs

- **Code is cited by symbol, not line number.** The nfs4 files change in
  about a third of upstream commits, so line numbers go stale within days.
  Find a symbol with `grep -n 'opFreeStateid' quint/nfs/*.qnt`.
- **"Verified"** next to an RFC citation means the section number and the
  quoted behaviour were checked against the RFC text. Each smb2 doc says
  which of its MS-SMB2 and MS-FSA citations were checked against the current
  revisions (in review of these docs); the rest match what the model's own
  comments cite, and those section numbers can be older.
- **RFC texts** are at rfc-editor.org:
  [7530](https://www.rfc-editor.org/rfc/rfc7530) (NFSv4.0),
  [8881](https://www.rfc-editor.org/rfc/rfc8881) (NFSv4.1),
  [7862](https://www.rfc-editor.org/rfc/rfc7862) (NFSv4.2) and
  [8276](https://www.rfc-editor.org/rfc/rfc8276) (xattrs).

## Running things locally

[`quint/README.md`](../../quint/README.md#running-a-model-by-hand) has the
install (the version is pinned in `.quint-version`) and how to run a model by
hand. The file names differ per suite; for nfs4 the models are in `quint/nfs/`
and `quint/nfs4/` holds only the schema:

```
quint test --max-samples 200 --main nfs4Test42 quint/nfs/nfs4Test.qnt
quint run  --main nfs4Memfs41 --max-samples 50 --max-steps 20 \
           --invariant inv quint/nfs/nfs4_run.qnt
```

Most files hold several modules, so `--main` is required. List them with
`grep -n '^module' <file>`.

`--max-samples 200` is what the build uses for the nfs4 self-tests
(`maxSamples` in `quint/nfs4/corpus.schema.json`); with it `nfs4Test42` takes
about 30 seconds and `nfs4Test40` about 20. Without it `quint test` runs
10000 samples of every randomized test and takes many minutes.