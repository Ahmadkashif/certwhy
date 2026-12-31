"""Set half of the cases aside before reading any. Only names are used, through a hash."""
import collections
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
cases = json.loads((ROOT / "data/limbo.json").read_text())["testcases"]
split = {"design": [], "held_out": []}
for case in cases:
    if case["id"].startswith("bettertls::"):
        continue  # one repetitive family of 9,572, scored separately
    first = int(hashlib.sha256(case["id"].encode()).hexdigest(), 16) % 2
    split["held_out" if first else "design"].append(case["id"])
(ROOT / "scripts/split.json").write_text(json.dumps(split, indent=1) + "\n")
print({k: len(v) for k, v in split.items()})
