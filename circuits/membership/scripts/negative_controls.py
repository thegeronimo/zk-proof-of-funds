#!/usr/bin/env python3
"""Negative controls for the Mode A circuit's reference vectors.

A test that cannot fail proves nothing. Each control below removes or weakens
one constraint in a *copy* of the circuit and requires the vector run to
report a disagreement with the Rust reference. The real circuit is never
modified.

Usage: negative_controls.py [path/to/zkpof-modea-vectors]
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CIRCUIT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CIRCUIT))
TOOL = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "target/release/zkpof-modea-vectors")

# (name, file, text to replace, replacement, a vector-name fragment that must be reported)
CONTROLS = [
    ("signature check removed", "main.nr",
     "std::ecdsa_secp256k1::verify_signature(pk_x, pk_y, signature, digest),",
     "std::ecdsa_secp256k1::verify_signature(pk_x, pk_y, signature, digest) | true,",
     "sig_from_other_key"),
    ("streak gate removed", "main.nr",
     'assert(streak >= min_streak, "streak below minimum");', "",
     "min_streak_above"),
    ("streak left out of the leaf", "hashes.nr",
     "bytes[41 + i] = streak_be[i];", "bytes[41 + i] = 0;",
     "streak_"),
    ("address not bound to the key (constant address)", "main.nr",
     "let address = address_from_pubkey(pk_x, pk_y);",
     "let address = address_from_pubkey(pk_x, pk_x);",
     "random/"),
    ("index bits above depth unconstrained", "main.nr",
     'assert(!right_side, "leaf_index out of range for depth");', "",
     "index_bit_set_above_depth"),
    ("depth bound removed", "main.nr",
     'assert(depth as u32 <= MAX_DEPTH, "depth exceeds MAX_DEPTH");', "",
     "depth_over_max"),
    ("index bits ignored (current always on the left)", "main.nr",
     "if right_side {\n            left = sibling;\n            right = current;\n        }", "",
     "edge/"),
    ("inactive levels still hashed into the root", "main.nr",
     "if active {\n            current = parent;\n        }", "current = parent;",
     "sibling_flip_beyond_depth"),
    ("low root limb unchecked", "main.nr",
     'assert(root[1] == solvent_set_root[1], "root mismatch");', "",
     "root_changed_lo"),
    ("high root limb unchecked", "main.nr",
     'assert(root[0] == solvent_set_root[0], "root mismatch");', "",
     "root_changed_hi"),
    ("merkle path skipped entirely", "main.nr",
     "let root = words_to_limbs(current);",
     "let root = solvent_set_root;",
     "sibling_flip_in_depth"),
]


def run(circuit_dir):
    return subprocess.run(
        [TOOL, "run", "--circuit", circuit_dir,
         "--vectors", os.path.join(CIRCUIT, "vectors/vectors.json")],
        capture_output=True, text=True)


def main():
    base = run(CIRCUIT)
    if base.returncode != 0:
        print("baseline vector run failed; fix that first\n" + base.stderr[-2000:])
        return 1
    print("baseline: " + base.stdout.strip())
    failed = 0
    for name, fname, old, new, must_report in CONTROLS:
        tmp = tempfile.mkdtemp(prefix="zkpof-negctl-")
        try:
            shutil.copy(os.path.join(CIRCUIT, "Nargo.toml"), tmp)
            shutil.copytree(os.path.join(CIRCUIT, "src"), os.path.join(tmp, "src"))
            path = os.path.join(tmp, "src", fname)
            src = open(path).read()
            if src.count(old) != 1:
                print(f"STALE  {name}: pattern found {src.count(old)} times in {fname}")
                failed += 1
                continue
            open(path, "w").write(src.replace(old, new))
            r = run(tmp)
            caught = [l for l in r.stderr.splitlines() if l.startswith("DISAGREE")]
            if r.returncode != 0 and any(must_report in l for l in caught):
                print(f"caught {name}: {len(caught)} vectors disagree")
            else:
                print(f"MISSED {name}: exit {r.returncode}, {len(caught)} disagreements\n{r.stderr[-600:]}")
                failed += 1
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(CONTROLS) - failed}/{len(CONTROLS)} controls caught")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
