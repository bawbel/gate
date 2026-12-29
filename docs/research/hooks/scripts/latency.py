#!/usr/bin/env python3
"""Time hook processes directly, with the input a client sends. Research fixture.

Usage: latency.py --input FILE --runs 20 NAME=CMD [NAME=CMD ...]
Each CMD is run through no shell. The variants are run in turn, round-robin, so that
a change in machine load falls on every variant. Prints one JSON object.
"""

import argparse
import json
import shlex
import statistics
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument("--input", required=True)
parser.add_argument("--runs", type=int, default=20)
parser.add_argument("variants", nargs="+")
args = parser.parse_args()
data = open(args.input, "rb").read()
variants = [(v.split("=", 1)[0], shlex.split(v.split("=", 1)[1])) for v in args.variants]
times = {name: [] for name, _ in variants}
for _ in range(args.runs):
    for name, cmd in variants:
        start = time.perf_counter_ns()
        proc = subprocess.run(cmd, input=data, capture_output=True, check=False)
        times[name].append((time.perf_counter_ns() - start) / 1e6)
        if proc.returncode != 0:
            raise SystemExit(f"{name} exited {proc.returncode}: {proc.stderr[-200:]!r}")
out = {}
for name, values in times.items():
    out[name] = {
        "runs": len(values),
        "median_ms": round(statistics.median(values), 1),
        "max_ms": round(max(values), 1),
        "min_ms": round(min(values), 1),
        "first_ms": round(values[0], 1),
    }
print(json.dumps(out, indent=2))
