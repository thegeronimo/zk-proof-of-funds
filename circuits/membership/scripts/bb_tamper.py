#!/usr/bin/env python3
"""Do Barretenberg's own constraints reject bad signatures and keys?

The reference vectors run `nargo execute`, which exercises Noir's witness
solver (a Rust ECDSA library). A malicious prover does not use the solver:
it writes whatever witness it likes. So for the ECDSA black box the security
boundary is the constraint system Barretenberg builds, and that needs its
own test.

This script solves an honest witness, rewrites private inputs directly in
the witness file, then asks the pinned `bb` to prove and verify against the
committed verification key. Every tampered witness must end without a valid
proof (either `bb prove` refuses or `bb verify` rejects).

Negative control: the same witness file, decoded and re-encoded without
changes, must prove and verify. Without that, "no valid proof" could just
mean the rewriting is broken.

Scope: only the inputs change; intermediate witnesses are left as solved.
That is exactly right for the ECDSA black box (it has no intermediate ACIR
witnesses) and for public inputs. It is not a search for a cleverer
malicious witness for the hand-written parts; those are covered by the
vectors, the negative controls and review of the constraints.

Usage: bb_tamper.py [path/to/zkpof-modea-vectors]
"""
import gzip
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CIRCUIT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CIRCUIT))
TOOL = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "target/release/zkpof-modea-vectors")
NARGO = os.environ.get("ZKPOF_NARGO", os.path.expanduser("~/.nargo/bin/nargo"))
BB = os.environ.get("ZKPOF_BB", os.path.expanduser("~/.bb/bb"))
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Witness indices follow the order of main()'s parameters.
PK_X, PK_Y, SIG_R, SIG_S = 0, 32, 64, 96
STREAK, LEAF_INDEX, DEPTH, SIBLINGS = 128, 129, 130, 131
DIGEST, ROOT, MIN_STREAK = 323, 325, 327

HEADER = bytes([1] + [0] * 11)


def read_witness(path):
    d = gzip.open(path).read()
    assert d[:12] == HEADER, "unexpected witness file header"
    count = struct.unpack("<Q", d[12:20])[0]
    out, o = [], 20
    for _ in range(count):
        idx = struct.unpack("<I", d[o:o + 4])[0]
        assert struct.unpack("<Q", d[o + 4:o + 12])[0] == 32
        out.append([idx, int.from_bytes(d[o + 12:o + 44], "big")])
        o += 44
    assert o == len(d)
    return out


def write_witness(path, ws):
    d = HEADER + struct.pack("<Q", len(ws))
    for idx, v in ws:
        d += struct.pack("<I", idx) + struct.pack("<Q", 32) + v.to_bytes(32, "big")
    with gzip.open(path, "wb") as f:
        f.write(d)


def get_bytes(ws, start):
    return int.from_bytes(bytes(ws[start + i][1] for i in range(32)), "big")


def set_bytes(ws, start, value):
    for i, b in enumerate(value.to_bytes(32, "big")):
        ws[start + i][1] = b


def flip(ws, index, bit=0):
    ws[index][1] ^= 1 << bit


def has_valid_proof(work, ws, tag):
    w = os.path.join(work, f"{tag}.gz")
    out = os.path.join(work, f"out-{tag}")
    write_witness(w, ws)
    p = subprocess.run([BB, "prove", "-s", "ultra_honk", "-b",
                        os.path.join(work, "c/target/zkpof_membership.json"),
                        "-w", w, "-k", os.path.join(CIRCUIT, "vk/vk"), "-o", out],
                       capture_output=True)
    if p.returncode != 0 or not os.path.exists(os.path.join(out, "proof")):
        return False, "bb prove refused"
    v = subprocess.run([BB, "verify", "-s", "ultra_honk", "-k", os.path.join(CIRCUIT, "vk/vk"),
                        "-p", os.path.join(out, "proof"), "-i", os.path.join(out, "public_inputs")],
                       capture_output=True)
    return v.returncode == 0, "bb verify accepted" if v.returncode == 0 else "bb verify rejected"


def main():
    version = subprocess.run([BB, "--version"], capture_output=True, text=True).stdout.strip()
    pinned = dict(l.strip().split("=") for l in open(os.path.join(CIRCUIT, "toolchain.env")))["bb"]
    if version != pinned:
        print(f"{BB} is '{version}', not Barretenberg {pinned}")
        return 1
    work = tempfile.mkdtemp(prefix="zkpof-bbtamper-")
    try:
        c = os.path.join(work, "c")
        os.makedirs(c)
        shutil.copy(os.path.join(CIRCUIT, "Nargo.toml"), c)
        shutil.copytree(os.path.join(CIRCUIT, "src"), os.path.join(c, "src"))
        toml = subprocess.run([TOOL, "emit", "--name", "edge/size9/leaf4"],
                              capture_output=True, text=True, check=True).stdout
        open(os.path.join(c, "Prover.toml"), "w").write(toml)
        subprocess.run([NARGO, "execute"], cwd=c, capture_output=True, check=True)
        honest = read_witness(os.path.join(c, "target/zkpof_membership.gz"))
        assert [i for i, _ in honest[:328]] == list(range(328)), "input witnesses are not 0..327"
        depth = honest[DEPTH][1]
        assert depth == 4, "expected the size-9 vector (depth 4)"

        def tampered(fn):
            ws = [list(x) for x in honest]
            fn(ws)
            return ws

        s = get_bytes(honest, SIG_S)
        cases = [
            ("signature s replaced by n - s (high-s twin)", lambda w: set_bytes(w, SIG_S, N - s)),
            ("signature r = 0", lambda w: set_bytes(w, SIG_R, 0)),
            ("signature s = 0", lambda w: set_bytes(w, SIG_S, 0)),
            ("signature r bit flipped", lambda w: flip(w, SIG_R + 31)),
            ("signature s bit flipped", lambda w: flip(w, SIG_S + 31)),
            ("public key y bit flipped (off curve)", lambda w: flip(w, PK_Y + 31)),
            ("public key x bit flipped", lambda w: flip(w, PK_X + 31)),
            ("request digest (public) changed", lambda w: flip(w, DIGEST + 1)),
            ("set root (public) changed", lambda w: flip(w, ROOT)),
            ("min_streak (public) raised above streak", lambda w: w[MIN_STREAK].__setitem__(1, w[STREAK][1] + 1)),
            ("streak inflated", lambda w: w[STREAK].__setitem__(1, w[STREAK][1] + 1)),
            ("leaf_index bit set above depth", lambda w: flip(w, LEAF_INDEX, depth + 2)),
            ("depth raised to 25", lambda w: w[DEPTH].__setitem__(1, 25)),
            ("sibling word changed inside depth", lambda w: flip(w, SIBLINGS)),
            ("pk byte out of range (256)", lambda w: w[PK_X].__setitem__(1, 256)),
        ]

        ok, why = has_valid_proof(work, tampered(lambda w: None), "control")
        if not ok:
            print(f"CONTROL FAILED: an unmodified, re-encoded witness did not verify ({why})")
            return 1
        print("control: unmodified re-encoded witness proves and verifies")

        failed = 0
        for i, (name, fn) in enumerate(cases):
            ok, why = has_valid_proof(work, tampered(fn), f"t{i}")
            if ok:
                failed += 1
                print(f"ACCEPTED {name}  <-- Barretenberg produced a valid proof")
            else:
                print(f"rejected {name} ({why})")
        print(f"{len(cases) - failed}/{len(cases)} tampered witnesses rejected by Barretenberg")
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
