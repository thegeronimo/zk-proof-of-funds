#!/usr/bin/env python3
"""Whole-flow desktop benchmark for the Mode A prover.

Measures, for a synthetic set of N entries:

  snapshot available -> path built -> witness generated -> proof generated

by running the real `zkpof-prove` binary under /usr/bin/time, and the
relying party's proof check by timing `bb verify`. Wallet signing is a human
step and is not timed (a development key signs instantly).

  cold = empty snapshot cache, set downloaded over local HTTP
  warm = snapshot served from the prover's cache

Peak memory is the largest resident set of any single process in the flow
(the prover itself, nargo, or bb), as reported by the OS for the process tree.

Usage: bench_flow.py --entries 1300000 [--runs 10] [--out results.json]
Build first: cargo build --release -p zk-pof-modea-prover -p zk-pof-modea-toolchain
"""
import argparse
import functools
import http.server
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CIRCUIT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CIRCUIT))
BIN = os.path.join(REPO, "target/release")
BB = os.environ.get("ZKPOF_BB", os.path.expanduser("~/.bb/bb"))
MAC = platform.system() == "Darwin"


def pct(values, q):
    """Nearest-rank percentile."""
    s = sorted(values)
    return s[max(0, min(len(s) - 1, math.ceil(q * len(s)) - 1))]


def summary(values):
    return {"median": round(statistics.median(values), 1), "p90": round(pct(values, 0.9), 1),
            "min": round(min(values), 1), "max": round(max(values), 1)}


def timed(cmd):
    """Run under /usr/bin/time; return (wall_ms, peak_rss_bytes, stderr)."""
    flag = "-l" if MAC else "-v"
    t0 = time.perf_counter()
    r = subprocess.run(["/usr/bin/time", flag] + cmd, capture_output=True, text=True)
    wall = (time.perf_counter() - t0) * 1000
    if r.returncode != 0:
        sys.exit("command failed: " + " ".join(cmd) + "\n" + r.stderr[-3000:])
    if MAC:
        rss = int(re.search(r"(\d+)\s+maximum resident set size", r.stderr).group(1))
    else:
        rss = int(re.search(r"Maximum resident set size \(kbytes\): (\d+)", r.stderr).group(1)) * 1024
    return wall, rss, r.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--entries", type=int, required=True)
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--out")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="zkpof-bench-")
    try:
        fx = os.path.join(work, "fixture")
        subprocess.run([os.path.join(BIN, "zkpof-modea-vectors"), "fixture",
                        "--entries", str(args.entries), "--out-dir", fx], check=True)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=fx)
        handler.log_message = lambda *a, **k: None
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_port}/snapshot.bin"
        cache = os.path.join(work, "cache")
        out = os.path.join(work, "proof.json")
        cmd = [os.path.join(BIN, "zkpof-prove"), "--request", os.path.join(fx, "request.json"),
               "--snapshot", url, "--dev-key-file", os.path.join(fx, "dev-key.hex"),
               "--accept-unverified-root", "--yes", "--timings", "--cache-dir", cache, "--out", out]

        def one(cold):
            if cold:
                shutil.rmtree(cache, ignore_errors=True)
            wall, rss, err = timed(cmd)
            stages = json.loads(re.search(r"timings_ms (\{.*\})", err).group(1))
            assert stages["snapshot_cached"] == (not cold), stages
            stages["total_wall"] = wall
            stages["peak_rss_mb"] = rss / 1e6
            return stages

        one(True)  # discard: first run pays one-off costs (CRS download, page cache)
        results = {}
        for label, cold in (("cold", True), ("warm", False)):
            runs = [one(cold) for _ in range(args.runs)]
            results[label] = {k: summary([r[k] for r in runs])
                              for k in ("snapshot", "path", "witness", "prove", "total_wall", "peak_rss_mb")}

        # Relying-party side: verify the last proof.
        bundle = json.load(open(out))
        vdir = os.path.join(work, "verify")
        os.makedirs(vdir)
        open(os.path.join(vdir, "proof"), "wb").write(bytes.fromhex(bundle["proof"][2:]))
        open(os.path.join(vdir, "public_inputs"), "wb").write(bytes.fromhex(bundle["publicInputs"][2:]))
        vcmd = [BB, "verify", "-s", "ultra_honk", "-k", os.path.join(CIRCUIT, "vk/vk"),
                "-p", os.path.join(vdir, "proof"), "-i", os.path.join(vdir, "public_inputs")]
        verify = [timed(vcmd)[0] for _ in range(args.runs)]

        gates = json.loads(subprocess.run(
            [BB, "gates", "-b", os.path.join(CIRCUIT, "target/zkpof_membership.json")],
            capture_output=True, text=True).stdout)["functions"][0]["circuit_size"]
        cpu = platform.processor()
        if MAC:
            cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                                 capture_output=True, text=True).stdout.strip()
        report = {
            "machine": {"cpu": cpu, "os": platform.platform(), "cores": os.cpu_count()},
            "entries": args.entries,
            "snapshot_bytes": os.path.getsize(os.path.join(fx, "snapshot.bin")),
            "runs": args.runs,
            "gates": gates,
            "proof_bytes": len(bundle["proof"][2:]) // 2,
            "flow_ms": results,
            "verify_ms": summary(verify),
        }
        text = json.dumps(report, indent=2)
        print(text)
        if args.out:
            open(args.out, "w").write(text + "\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
