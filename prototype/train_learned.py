"""Train the learned scorer on BURNED synthetic sets only.

Usage: python3 train_learned.py <files_dir> [set_letters]
Default sets: b-p + cross-style q+r+s+t + dev-crossstyle a-d (x5).
Writes satsentinel/learned_model.json.gz (Bernoulli NB log-odds
weights, alpha from learned.py, rounded 4dp) and prints its SHA-256.
Never train on a fresh holdout before scoring it cold.
"""
import collections
import gzip
import hashlib
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from satsentinel.learned import LEARNED_ALPHA, learned_features  # noqa: E402


def main() -> None:
    files_dir = Path(sys.argv[1])
    letters = sys.argv[2] if len(sys.argv) > 2 else "bcdefghijklmnop"
    cnt = {"attack": collections.Counter(), "benign": collections.Counter()}
    n = collections.Counter()
    for letter in letters:
        rows = json.loads((files_dir /
                           f"realpattern-scrubbed-holdout1200{letter}.json"
                           ).read_text())
        for row in rows:
            label = row["label"]
            n[label] += 1
            for feat in learned_features(row.get("channel", ""),
                                         row.get("subject", ""),
                                         row.get("body", ""),
                                         row.get("destination", ""),
                                         row.get("sender", "")):
                cnt[label][feat] += 1
    def add(rows, w):
        for row in rows:
            n[row["label"]] += w
            for feat in learned_features(row.get("channel", ""),
                                         row.get("subject", ""),
                                         row.get("body", ""),
                                         row.get("destination", ""),
                                         row.get("sender", "")):
                cnt[row["label"]][feat] += w
    add(json.loads((files_dir / "realpattern-crossstyle-holdout1200q.json").read_text()), 1)
    add(json.loads((files_dir / "realpattern-crossstyle-holdout1200r.json").read_text()), 1)
    add(json.loads((files_dir / "realpattern-crossstyle-holdout1200s.json").read_text()), 1)
    add(json.loads((files_dir / "realpattern-crossstyle-holdout1200t.json").read_text()), 1)
    for letter in "abcd":
        add(json.loads((files_dir / f"dev-crossstyle-{letter}.json").read_text()), 5)
    alpha = LEARNED_ALPHA
    weights = {}
    for feat in set(cnt["attack"]) | set(cnt["benign"]):
        pa = (cnt["attack"][feat] + alpha) / (n["attack"] + 2 * alpha)
        pb = (cnt["benign"][feat] + alpha) / (n["benign"] + 2 * alpha)
        weights[feat] = round(math.log(pa / (1 - pa))
                              - math.log(pb / (1 - pb)), 4)
    payload = {"alpha": alpha, "train_sets": "burned b-t + dev-abcd x5",
               "train_counts": dict(n), "weights": weights}
    out = Path(__file__).parent / "satsentinel" / "learned_model.json.gz"
    with open(out, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        gz.write(json.dumps(payload, sort_keys=True).encode())
    print(f"trained on {dict(n)} cases, {len(weights)} features")
    print(f"model {out} sha256={hashlib.sha256(out.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
