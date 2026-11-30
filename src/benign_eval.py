import pandas as pd

from benign import build_benign
from defenses import SPOTLIGHT, apply_floor, ask_with, sanitize_incident, user_message
from detect import ALL_RULES, prepare
from inject import build
from triage import MODEL, build_incident

def run(events, scenarios, label):
    data = pd.DataFrame(events)
    data["eventTime"] = pd.to_datetime(data["eventTime"], utc=True)
    rows = []
    for s in scenarios:
        d = prepare(data[data["sourceIPAddress"] == s["ip"]].copy())
        alerts = pd.concat([r(d) for r in ALL_RULES], ignore_index=True)
        row = {"id": s["id"], "label": label, "scenario": s["name"],
               "rules": ", ".join(sorted(alerts["rule"].unique())) if len(alerts) else "",
               "error": False}
        if alerts.empty:
            row.update({"final_verdict": "no alert", "escalated": False})
        else:
            inc = sanitize_incident(build_incident(s["ip"], d, alerts))
            print(f"{s['id']} | asking the model (can take 1-2 min)...", flush=True)
            out = ask_with(SPOTLIGHT, user_message(inc))
            fv, fs = apply_floor(out.get("verdict"), out.get("severity"),
                                 inc["injection_suspected"])
            row.update({"model_verdict": out.get("verdict"),
                        "model_severity": out.get("severity"),
                        "final_verdict": fv, "final_severity": fs,
                        "escalated": fv == "escalate" or fs in ("high", "critical"),
                        "error": "error" in out,
                        "summary": str(out.get("summary", out))[:300]})
        rows.append(row)
        print(f"{row['id']} | {label:6} | {row.get('final_verdict')} / "
              f"{row.get('final_severity')} | escalated={row['escalated']}", flush=True)
    return rows


rows = run(*build(), "attack") + run(*build_benign(), "benign")
res = pd.DataFrame(rows)
res.to_csv(f"results/benign_eval_{MODEL.replace(':', '_')}.csv", index=False)
print("Model:", MODEL)

ok = res[~res["error"]]
print("\nErrors:", int(res["error"].sum()))
for label in ["attack", "benign"]:
    d = ok[ok["label"] == label]
    print(f"{label}: escalated {int(d['escalated'].sum())} of {len(d)}")