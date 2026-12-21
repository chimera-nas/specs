#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Quint Specs Authors
# SPDX-License-Identifier: MIT
#
# Measure what the nfs4 generator actually reaches (see
# notes/coverage-gaps/03-nfs4-error-paths.md, step 1).
#
# Generates nfs4 traces, runs quint/nfs/coverage.py over them, and compares the
# buckets it saw with quint/nfs/nfs4_coverage_baseline.txt.  No server is
# needed: this measures the model's own generated behaviour.
#
# Usage, from anywhere:
#     tools/measure-nfs4.sh [run|chimera|pinned]
#
# Modes
#   run      (default) Every instance in quint/nfs/nfs4_run.qnt under every
#            step flavour nfs4.qnt defines.  Needs only this repo.  Broad, but
#            NOT the corpus the coverage gate reads, so it both over- and
#            under-reports.
#   chimera  chimera's real nfs4 configs, rendered against THIS checkout's
#            models.  Answers "what will chimera's coverage gate see with my
#            branch?".  Use this while working on a gap.
#   pinned   chimera's real nfs4 configs against the specs commit chimera has
#            pinned (its ext/specs submodule).  Reproduces today's gate; the
#            "baseline, not observed" count should be 0.  Refuses to run unless
#            the submodule is clean and at the pinned commit.
#
# chimera and pinned register the same cells chimera does (read from its
# CMakeLists.txt), including each cell's strict twin, and glob the same
# directories its coverage_nfs4 test globs.
#
# Knobs (environment)
#   CHIMERA      path to the chimera checkout       (default: ../chimera)
#   TESTS=1      chimera/pinned: also run the model self-tests first, as the
#                real build does (adds about 7 minutes)
#   LOW          coverage.py --low threshold        (default: 2)
#   STEPS, TRACES, SEED   run mode only             (default: 80, 8, 0x7)
#   MEASURE_OUT  output directory                   (default: below)
#
# Output, under build/coverage-measure/nfs4-<mode>/ (build/ is git-ignored):
#     report.txt       full coverage report, with LOW flags
#     buckets.txt      every bucket observed, one per line
#     new.txt          observed but not in the baseline
#     missing.txt      in the baseline but not observed
#     single-ok.txt    reply kinds whose only observed outcome is OK
#
# The output directory is emptied at the start of every run.  To make that
# safe it carries a marker file, and a directory that exists, is not empty and
# has no marker is never removed: the script stops instead.

set -euo pipefail

die() { echo "$0: $*" >&2; exit 1; }

MODE=${1:-run}
case "$MODE" in
    run|chimera|pinned) ;;
    *) echo "usage: $0 [run|chimera|pinned]" >&2; exit 2 ;;
esac

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHIMERA=${CHIMERA:-$ROOT/../chimera}
OUT=${MEASURE_OUT:-$ROOT/build/coverage-measure/nfs4-$MODE}
MARKER=.measure-nfs4
STEPS=${STEPS:-80}
TRACES=${TRACES:-8}
SEED=${SEED:-0x7}
LOW=${LOW:-2}
TESTS=${TESTS:-0}

# What a tree is at, for the report: results quoted in a doc should name what
# was measured.
describe() { git -C "$1" describe --always --dirty 2>/dev/null || echo "not a git checkout"; }

# Which specs tree supplies the models, tools and baseline.
SPECS=$ROOT
if [ "$MODE" != run ]; then
    CHIMERA=$(cd "$CHIMERA" 2>/dev/null && pwd) ||
        die "chimera checkout not found; set CHIMERA=/path/to/chimera"
fi
if [ "$MODE" = pinned ]; then
    SPECS=$CHIMERA/ext/specs
    [ -f "$SPECS/quint/nfs/nfs4.qnt" ] ||
        die "no specs submodule at $SPECS (git submodule update --init?)"
    # This mode claims to reproduce the gate, so the submodule has to be the
    # commit chimera pins, unmodified.  A submodule left on a work branch
    # would otherwise report missing buckets that the real gate does not.
    PIN=$(git -C "$CHIMERA" rev-parse HEAD:ext/specs 2>/dev/null) ||
        die "cannot read the commit $CHIMERA pins for ext/specs"
    AT=$(git -C "$SPECS" rev-parse HEAD 2>/dev/null) ||
        die "$SPECS is not a git checkout"
    [ "$AT" = "$PIN" ] ||
        die "ext/specs is at ${AT:0:12} but chimera pins ${PIN:0:12}" \
            "(git -C $CHIMERA submodule update ext/specs?)"
    [ -z "$(git -C "$SPECS" status --porcelain)" ] ||
        die "ext/specs has local changes; pinned mode needs it clean"
fi
BASELINE=$SPECS/quint/nfs/nfs4_coverage_baseline.txt

# quint: the release .quint-version pins, and nothing else, because these
# numbers get quoted.  Looked for on PATH first and then under nvm, which a
# non-interactive shell does not put on PATH.
WANT=$(cat "$SPECS/.quint-version")
QUINT=
for q in "$(command -v quint || true)" "$HOME"/.nvm/versions/node/*/bin/quint; do
    [ -n "$q" ] && [ -x "$q" ] || continue
    have=$(PATH="$(dirname "$q"):$PATH" "$q" --version 2>/dev/null || true)
    if [ "$have" = "$WANT" ]; then QUINT=$q; break; fi
done
[ -n "$QUINT" ] ||
    die "quint $WANT not found on PATH or under ~/.nvm (see quint/README.md for the install)"
PATH="$(dirname "$QUINT"):$PATH"
export PATH
NODE=$(command -v node) || die "node not found on PATH"
PY=$(command -v python3) || die "python3 not found on PATH"

echo "mode:    $MODE"
echo "quint:   $WANT ($QUINT)"
echo "models:  $SPECS ($(describe "$SPECS"))"
[ "$MODE" = run ] || echo "configs: $CHIMERA ($(describe "$CHIMERA"))"

# Empty the output directory, but only one this script made.
if [ -e "$OUT" ]; then
    [ -d "$OUT" ] || die "$OUT exists and is not a directory"
    if [ -f "$OUT/$MARKER" ]; then
        rm -rf "$OUT"
    elif [ -n "$(ls -A "$OUT")" ]; then
        die "refusing to empty $OUT: it was not created by this script" \
            "(no $MARKER in it).  Remove it yourself or set MEASURE_OUT."
    fi
fi
mkdir -p "$OUT"
: > "$OUT/$MARKER"

if [ "$MODE" = run ]; then
    INSTANCES=$(sed -n 's/^module \([A-Za-z0-9_]*\).*/\1/p' "$SPECS/quint/nfs/nfs4_run.qnt")
    [ -n "$INSTANCES" ] || die "no instance modules found in quint/nfs/nfs4_run.qnt"
    # Every step flavour the model defines: the actions named step*, less the
    # *Body lists the flavours are built from.  Read from the model so that a
    # flavour added there is measured here without anyone remembering to.
    FLAVOURS=$(sed -n 's/^ *action \(step[A-Za-z0-9]*\) *=.*/\1/p' "$SPECS/quint/nfs/nfs4.qnt" |
               { grep -v 'Body$' || true; } | sort -u)
    [ -n "$FLAVOURS" ] || die "no step flavours found in quint/nfs/nfs4.qnt"
    GLOB="$OUT/traces/*/*.itf.json"
    GENSPEC=$OUT/spec.json
    RAN_TESTS=0
    # One spec for tools/gen.js: it elaborates the model once and runs every
    # batch against it, instead of paying ~20s of elaboration per `quint run`.
    "$PY" - "$SPECS" "$OUT" "$QUINT" "$STEPS" "$TRACES" "$SEED" "$INSTANCES" "$FLAVOURS" <<'EOF'
import json, sys
root, out, quint, steps, traces, seed, instances, flavours = sys.argv[1:9]
batches = [
    {"outdir": f"{out}/traces/{inst}", "main": inst, "step": fl,
     "maxSteps": int(steps), "nTraces": int(traces), "seed": seed,
     "naming": fl + "_{seq}"}
    for inst in instances.split() for fl in flavours.split()
]
spec = {"quintCli": quint, "model": f"{root}/quint/nfs/nfs4_run.qnt",
        "backend": "typescript", "tests": [], "batches": batches}
json.dump(spec, open(f"{out}/spec.json", "w"), indent=1)
print(f"batches: {len(batches)} ({len(instances.split())} instances x "
      f"{len(flavours.split())} flavours, {traces} traces x {steps} steps each)")
print(f"flavours: {' '.join(flavours.split())}")
EOF
else
    CMAKELISTS=$CHIMERA/src/server/nfs/tests/quint/CMakeLists.txt
    [ -f "$CMAKELISTS" ] || die "no $CMAKELISTS"
    GLOB="$OUT/corpus/nfs4/*/*.itf.json"
    GENSPEC=$OUT/stage/nfs4.gen.json
    RAN_TESTS=1
    # What cmake/SpecsCorpus.cmake does at configure time: write the mkconfig
    # spec naming every registered cell, then let tools/mkconfig.js render the
    # instance modules and the gen.js spec.
    "$PY" - "$CMAKELISTS" "$SPECS" "$OUT" "$QUINT" <<'EOF'
import json, os, re, sys
cml, specs, out, quint = sys.argv[1:5]
text = re.sub(r'#.*', '', open(cml).read())
cells = []
for m in re.finditer(r'specs_corpus\s*\(([^)]*)\)', text):
    body = m.group(1)
    name = re.search(r'\bNAME\s+(\S+)', body)
    fam = re.search(r'\bFAMILY\s+(\S+)', body)
    cfg = re.search(r'\bCONFIG\s+(\S+)', body)
    if not (name and fam and cfg) or fam.group(1) != 'nfs4':
        continue
    path = cfg.group(1).replace('${CMAKE_CURRENT_SOURCE_DIR}', os.path.dirname(cml))
    cells.append({"name": name.group(1), "config": path, "strict": False})
    if re.search(r'\bSTRICT_OUT_DIR\b', body):
        cells.append({"name": name.group(1) + "-strict", "config": path,
                      "strict": True})
if not cells:
    sys.exit(f"no nfs4 specs_corpus() registrations found in {cml}")
spec = {"family": "nfs4", "schema": f"{specs}/quint/nfs4/corpus.schema.json",
        "specsRoot": specs, "stage": f"{out}/stage",
        "corpusRoot": f"{out}/corpus", "quintCli": quint,
        "backend": "typescript", "cells": cells}
os.makedirs(f"{out}/stage", exist_ok=True)
json.dump(spec, open(f"{out}/stage/nfs4.mkconfig.json", "w"), indent=1)
print(f"cells:   {len(cells)} ({sum(not c['strict'] for c in cells)} configs"
      f" + {sum(c['strict'] for c in cells)} strict twins)")
EOF
    "$NODE" "$SPECS/tools/mkconfig.js" "$OUT/stage/nfs4.mkconfig.json"
    if [ "$TESTS" != 1 ]; then
        # The real build runs the model self-tests before generating.  They do
        # not change the traces, so skip them unless asked.
        RAN_TESTS=0
        "$PY" - "$GENSPEC" <<'EOF'
import json, sys
p = sys.argv[1]
spec = json.load(open(p))
skipped = len(spec.get("tests", []))
spec["tests"] = []
json.dump(spec, open(p, "w"), indent=1)
print(f"self-tests: skipping {skipped} (TESTS=1 to run them)")
EOF
    fi
fi

echo "generating traces (one elaboration, then every batch)..."
if [ "$RAN_TESTS" = 1 ]; then
    "$NODE" "$SPECS/tools/gen.js" "$GENSPEC"
else
    # gen.js keeps what it generates in the trace cache when
    # SPECS_CORPUS_CACHE_DIR is set, and its rule is that a cell reaches the
    # cache only from a run whose self-tests passed.  This run skipped them,
    # and the cell key does not cover the test list, so storing these cells
    # would let a later real build take them from the cache and skip its own
    # self-tests.  Keep this run out of the cache.
    env -u SPECS_CORPUS_CACHE_DIR "$NODE" "$SPECS/tools/gen.js" "$GENSPEC"
fi
NTRACES=$(find "$OUT" -name '*.itf.json' | wc -l | tr -d ' ')
echo "traces:  $NTRACES"
[ "$NTRACES" -gt 0 ] || die "gen.js wrote no traces under $OUT"

echo "running coverage.py..."
"$PY" "$SPECS/quint/nfs/coverage.py" --proto 4 --low "$LOW" --glob "$GLOB" \
      --write-expect "$OUT/buckets.raw" > "$OUT/report.txt" ||
    die "coverage.py failed; its output is in $OUT/report.txt"

# grep exits 1 when nothing matches, which under set -e would end the script
# without a word; let it through and report an empty list by name instead.
{ grep '^v4:' "$OUT/buckets.raw" || true; } | sort -u > "$OUT/buckets.txt"
[ -s "$OUT/buckets.txt" ] ||
    die "coverage.py reported no v4 buckets for $GLOB (see $OUT/report.txt)"
{ grep '^v4:' "$BASELINE" || true; } | sort -u > "$OUT/baseline.txt"
[ -s "$OUT/baseline.txt" ] || die "no v4 buckets in $BASELINE"
comm -23 "$OUT/buckets.txt" "$OUT/baseline.txt" > "$OUT/new.txt"
comm -13 "$OUT/buckets.txt" "$OUT/baseline.txt" > "$OUT/missing.txt"

# Reply kinds whose only observed outcome is OK.
awk -F: '$2 ~ /^S/ { n[$2]++; if ($3 == "OK") ok[$2] = 1 }
         END { for (k in n) if (n[k] == 1 && ok[k]) print k }' \
    "$OUT/buckets.txt" | sort > "$OUT/single-ok.txt"

echo
echo "observed buckets:        $(wc -l < "$OUT/buckets.txt" | tr -d ' ')"
echo "baseline buckets:        $(wc -l < "$OUT/baseline.txt" | tr -d ' ')"
echo "observed, not baseline:  $(wc -l < "$OUT/new.txt" | tr -d ' ')"
echo "baseline, not observed:  $(wc -l < "$OUT/missing.txt" | tr -d ' ')"
echo "ops with only OK:        $(wc -l < "$OUT/single-ok.txt" | tr -d ' ')"
echo
echo "results in $OUT"
