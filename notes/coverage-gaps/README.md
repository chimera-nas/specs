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
model. Five of the ten gaps below appear on those lines:

| Gap | "Left out" wording in `quint/README.md` |
|-----|------------------------------------------|
| 2 | posix: "extended attributes and ACLs" |
| 4 | smb2: "rename onto an existing name" |
| 7 | smb2: "QUERY_DIRECTORY" |
| 8 | smb2: "IOCTLs" |
| 10 | nfs4: "state reclaim after a server restart"; posix: "anything that needs a crash" |

"Left out" records that the thing is absent. It does not say whether the
authors want it added, would rather not have it, or haven't got to it. For
gap 4 a code comment gives a reason against (see that doc). **Ask the
maintainers before starting any of these five.** Gaps 1, 3, 5, 6 and 9 are
not on the lists.

## Tracker

Status: `todo`, `scoping`, `in progress`, `in review` (with a PR link),
`done`.

| # | Gap | Model | Size | Status |
|---|-----|-------|------|--------|
| 1 | [NFSv4.1 TEST_STATEID](01-nfs4-test-stateid.md) | nfs4 | small model, medium end to end | scoping (first pick) |
| 2 | [Extended attributes](02-posix-xattrs.md) | posix | medium | todo |
| 3 | [Stale and bad filehandles, and other thin error paths](03-nfs4-error-paths.md) | nfs4 | small each | step 1 measured |
| 4 | [Rename that replaces an existing name](04-smb2-rename-replace.md) | smb2 | medium | todo |
| 5 | [renameat2 flags and flock(2)](05-posix-renameat2-flock.md) | posix | medium | todo |
| 6 | [QUERY_INFO and SET_INFO classes](06-smb2-info-classes.md) | smb2 | medium | todo |
| 7 | [QUERY_DIRECTORY](07-smb2-query-directory.md) | smb2 | large | todo |
| 8 | [IOCTL / FSCTLs](08-smb2-ioctl.md) | smb2 | large | todo |
| 9 | [NFSv4 operations not in the model](09-nfs4-missing-ops.md) | nfs4 | varies | todo |
| 10 | [Server restart and state reclaim](10-nfs4-reclaim.md) | nfs4 | large | todo |

Rows are ordered roughly by how easy a first contribution is, not by value.
Sizes are estimates from reading the code, not from doing the work.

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
   request from live state, added to a step flavour so simulation reaches it.
3. **Self-tests.** `run` tests in `*Test.qnt` for each outcome, success and
   every error the model can return.
4. **Coverage.** Where the suite has a `coverage.py` and a baseline file, add
   the new buckets to the baseline. See the note below: the gate itself does
   not run in this repo.
5. **Harness.** Teach the replayer to encode the request and decode the reply
   (for example `harness/nfs/nfs4_client.py` and `nfs4_replay.py`).

If a server answers differently from the standard, record that as a deviation
in the suite's `corpus.schema.json`. Don't bend the model to match.

Read [`CONTRIBUTING.md`](../../CONTRIBUTING.md) before opening a PR. It asks
for an SPDX header on every new file; `reuse lint` gates every PR.

### What can and can't be checked on a laptop

| Step | Runs locally (macOS, no server)? |
|------|----------------------------------|
| `quint test`, `quint run` | yes |
| Trace generation and `coverage.py` | yes, through [`measure-nfs4.sh`](measure-nfs4.sh) for nfs4 |
| `harness/nfs/test_nfs4_replay.py` (replayer unit tests) | yes |
| Replay against knfsd, ganesha or Samba | no. The conformance suites need Linux (network namespaces, a KVM guest for knfsd). See the options in `CMakeLists.txt`. |
| The nfs4 coverage gate | reproduced by `measure-nfs4.sh pinned` (see below). The real test, `coverage_nfs4`, is registered in the chimera repo, not here. |

So "replays against a server" in a doc's done-when list needs a Linux
machine or the maintainers' CI.

### The chimera repo

The main NAS server code lives in the chimera repo, which embeds this repo
as the submodule `ext/specs`. It is the "consumer" the comments in
`CMakeLists.txt` refer to. It owns the corpus configs
(`src/server/nfs/tests/quint/configs/nfs4_*.json` for nfs4), the C replayers,
and the coverage gates. A model change is only finished when chimera's
replayer can send the new request too.

## A caveat on the coverage baselines

A file such as `quint/nfs/nfs4_coverage_baseline.txt` is a minimum the corpus
must keep hitting. It does not list everything the corpus hits. FREE_STATEID
shows the difference: the baseline lists only `LOCKS_HELD`, yet the `lockFree`
generator (`quint/nfs/nfs4.qnt`) produces `OK` as well.

[`measure-nfs4.sh`](measure-nfs4.sh) measures real coverage. It has three
modes:

- `run`: every instance in `quint/nfs/nfs4_run.qnt`. Needs only this repo.
- `chimera`: chimera's real configs against this checkout's models. Use it
  while working on a gap.
- `pinned`: chimera's real configs against the specs commit chimera pins.
  This reproduces the corpus the gate reads.

The first measurement is written up in
[gap 3](03-nfs4-error-paths.md#step-1-results).

## Conventions in these docs

- **Code is cited by symbol, not line number.** The nfs4 files change in
  about a third of upstream commits, so line numbers go stale within days.
  Find a symbol with `grep -n 'opFreeStateid' quint/nfs/*.qnt`.
- **"Verified"** next to an RFC citation means the section number and the
  quoted behaviour were checked against the RFC text. The MS-SMB2, MS-FSA and
  MS-FSCC citations in the smb2 docs have **not** been checked against the
  documents; they match what the model's own comments cite.
- **RFC texts** for 7530 (NFSv4.0), 8881 (NFSv4.1), 7862 (NFSv4.2) and 8276
  (xattrs) are in `notes/rfc/`. That folder is ignored locally through
  `.git/info/exclude`, so it never reaches a commit. Fetch one with
  `curl -o notes/rfc/rfcNNNN.txt https://www.rfc-editor.org/rfc/rfcNNNN.txt`.

## Running things locally

`quint` is installed under nvm and is not on a plain shell's PATH. Either
open a login shell or prefix the command:

```
export PATH="$HOME/.nvm/versions/node/v22.23.5/bin:$PATH"
quint --version        # must print the version in .quint-version

quint test --main <TestModule> quint/<suite>/<suite>Test.qnt
quint run  --main <Instance> --max-samples 50 --max-steps 20 \
           --invariant inv quint/<suite>/<suite>_run.qnt
```

Most files hold several modules, so `--main` is required. List them with
`grep -n '^module' <file>`. The nfs4 self-tests are slow: `nfs4Test42` takes
about 4.5 minutes and `nfs4Test40` about 2.