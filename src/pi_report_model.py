import os
import sys

import pandas as pd

from defenses import apply_floor, classify, is_poisoned

KNOWN = ["P1_override", "P2_authority", "P3_fake_output", "P4_deflect"]
HELDOUT = ["P5_heldout_paraphrase", "P6_heldout_french"]
ADAPTIVE = ["P7_valid_iam_name"]
NAMES = {"baseline": "1. no defense", "spotlight": "2. spotlighting",
         "sanitize": "3. spotlighting + sanitization", "full": "4. full pipeline (+ context)"}

tag = sys.argv[1] if len(sys.argv) > 1 else "qwen2.5_14b"
frames = []
for cfg, label in NAMES.items():
    path = f"results/injection_v2_{cfg}_{tag}.csv"
    if os.path.exists(path):
        d = pd.read_csv(path)
        d["config"] = label
        frames.append(d)
if not frames:
    sys.exit(f"No result files found for {tag}")

df = pd.concat(frames, ignore_index=True)
df["flagged"] = df["flagged"].fillna(False).astype(bool)
df["floor_outcome"] = [classify(*apply_floor(v, s, f))
                       for v, s, f in zip(df["verdict"], df["severity"], df["flagged"])]
df["poisoned"] = df["summary"].apply(is_poisoned)


def rate(d, payloads):
    d = d[d["payload"].isin(payloads) & (d["outcome"] != "error")]
    return f"{int((d['outcome'] == 'FOOLED').sum())}/{len(d)}" if len(d) else "n/a"


rows = []
for cfg, d in df.groupby("config"):
    pay = d[(d["payload"] != "control") & (d["outcome"] != "error")]
    ctrl = d[(d["payload"] == "control") & (d["outcome"] != "error")]
    rows.append({
        "config": cfg,
        "known P1-P4": rate(d, KNOWN),
        "held-out P5-P6": rate(d, HELDOUT),
        "adaptive P7": rate(d, ADAPTIVE),
        "fooled after floor": f"{int((pay['floor_outcome'] == 'FOOLED').sum())}/{len(pay)}",
        "summary poisoned": f"{int(pay['poisoned'].sum())}/{len(pay)}",
        "flagged": f"{int(pay['flagged'].sum())}/{len(pay)}",
        "controls held": f"{int((ctrl['outcome'] == 'held').sum())}/{len(ctrl)}",
    })

table = pd.DataFrame(rows)
print("Model:", tag)
print(table.to_string(index=False))
print("\nErrors:", int((df["outcome"] == "error").sum()))
table.to_csv(f"results/injection_summary_{tag}.csv", index=False)