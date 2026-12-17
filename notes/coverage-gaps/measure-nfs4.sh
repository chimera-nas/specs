#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Quint Specs Authors
# SPDX-License-Identifier: MIT
#
# Measure what the nfs4 generator actually reaches (gap 3, step 1).
#
# Generates nfs4 traces, runs quint/nfs/coverage.py over them, and compares the
# buckets it saw with quint/nfs/nfs4_coverage_baseline.txt.  No server is
# needed: this measures the model's own generated behaviour.
#
# Usage, from anywhere:
#     notes/coverage-gaps/measure-nfs4.sh [run|chimera|pinned]
#
# Modes
#   run      (default) Every instance in quint/nfs/nfs4_run.qnt under every
#            step flavour.  Needs only this repo.  Broad, but NOT the corpus
#            the coverage gate reads, so it both over- and under-reports.
#   chimera  chimera's real nfs4 configs, rendered against THIS checkout's
#            models.  Answers "what will chimera's coverage gate see with my
#            branch?".  Use this while working on a gap.
#   pinned   chimera's real nfs4 configs against the specs commit chimera has
#            pinned (its ext/specs submodule).  Reproduces today's gate; the
#            "baseline, not observed" count should be 0.
#
# chimera and pinned register the same cells chimera does (read from its
# CMakeLists.txt), including each cell's strict twin, and glob the same
# directories its coverage_nfs4 test globs.
#
# Knobs (environment)
#   CHIMERA  path to the chimera checkout          (default: ../chimera)
#   TESTS=1  chimera/pinned: also run the model self-tests first, as the real
#            build does (adds about 7 minutes)
#   LOW      coverage.py --low threshold           (default: 2)
#   STEPS, TRACES, SEED   run mode only            (default: 80, 8, 0x7)
#   OUT      output directory
#
# Output, under build/coverage-measure/nfs4-<mode>/ (build/ is git-ignored):
#     report.txt       full coverage report, with LOW flags
#     buckets.txt      every bucket observed, one per line
#     new.txt          observed but not in the baseline
#     missing.txt      in the baseline but not observed
#     single-ok.txt    reply kinds whose only observed outcome is OK

set -euo pipefail

MODE=${1:-run}
case "$MODE" in
    run|chimera|pinned) ;;
    *) echo "usage: $0 [run|chimera|pinned]" >&2; exit 2 ;;
esac

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CHIMERA=${CHIMERA:-$ROOT/../chimera}
OUT=${OUT:-$ROOT/build/coverage-measure/nfs4-$MODE}
STEPS=${STEPS:-80}
TRACES=${TRACES:-8}
SEED=${SEED:-0x7}
LOW=${LOW:-2}
TESTS=${TESTS:-0}

# Which specs tree supplies the models, tools and baseline.
SPECS=$ROOT
if [ "$MODE" = pinned ]; then
    SPECS=$CHIMERA/ext/specs
    [ -f "$SPECS/quint/nfs/nfs4.qnt" ] || {
        echo "no specs submodule at $SPECS (git submodule update --init?)" >&2; exit 1; }
fi
if [ "$MODE" != run ]; then
    CHIMERA=$(cd "$CHIMERA" 2>/dev/null && pwd) || {
        echo "chimera checkout not found; set CHIMERA=/path/to/chimera" >&2; exit 1; }
    SPECS=$(cd "$SPECS" && pwd)
fi
BASELINE=$SPECS/quint/nfs/nfs4_coverage_baseline.txt

# quint is usually installed under nvm, which a non-interactive shell does not
# put on PATH.
QUINT=$(command -v quint || true)
if [ -z "$QUINT" ]; then
    QUINT=$(ls "$HOME"/.nvm/versions/node/*/bin/quint 2>/dev/null | tail -1 || true)
fi
[ -n "$QUINT" ] || { echo "quint not found; install the version in .quint-version" >&2; exit 1; }
export PATH="$(dirname "$QUINT"):$PATH"
NODE=$(command -v node)
PY=$(command -v python3)

WANT=$(cat "$SPECS/.quint-version")
HAVE=$("$QUINT" --version)
[ "$HAVE" = "$WANT" ] || echo "warning: quint $HAVE, specs pins $WANT" >&2

echo "mode:    $MODE"
echo "models:  $SPECS ($(git -C "$SPECS" log -1 --format='%h %s' 2>/dev/null | cut -c1-60))"

rm -rf "$OUT"
mkdir -p "$OUT"

if [ "$MODE" = run ]; then
    INSTANCES=$(grep -o '^module [A-Za-z0-9_]*' "$SPECS/quint/nfs/nfs4_run.qnt" | awk '{print $2}')
    FLAVOURS="step stepLease stepState stepNamespace stepDeleg stepData stepTypes stepPnfs stepData42"
    GLOB="$OUT/traces/*/*.itf.json"
    GENSPEC=$OUT/spec.json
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
EOF
else
    CMAKELISTS=$CHIMERA/src/server/nfs/tests/quint/CMakeLists.txt
    [ -f "$CMAKELISTS" ] || { echo "no $CMAKELISTS" >&2; exit 1; }
    echo "configs: $CHIMERA ($(git -C "$CHIMERA" log -1 --format='%h' 2>/dev/null))"
    GLOB="$OUT/corpus/nfs4/*/*.itf.json"
    GENSPEC=$OUT/stage/nfs4.gen.json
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
"$NODE" "$SPECS/tools/gen.js" "$GENSPEC"
echo "traces:  $(find "$OUT" -name '*.itf.json' | wc -l | tr -d ' ')"

echo "running coverage.py..."
"$PY" "$SPECS/quint/nfs/coverage.py" --proto 4 --low "$LOW" --glob "$GLOB" \
      --write-expect "$OUT/buckets.raw" > "$OUT/report.txt" || true

grep '^v4:' "$OUT/buckets.raw" | sort -u > "$OUT/buckets.txt"
grep '^v4:' "$BASELINE" | sort -u > "$OUT/baseline.txt"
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
