import pandas as pd

from benign import build_benign
from detect import ALL_RULES, prepare
from inject import build

EXPECTED = {
    "S01": "Mass RunInstances from one source",
    "S02": "Root account used",
    "S03": "CloudTrail logging modified or stopped",
    "S04": "Burst of access-denied errors",
    "S05": "Many different recon calls in one hour",
    "S06": "RunInstances volume per day from one source",
    "S07": "New IAM user, key or password created",
    "S08": "Snapshot or image shared publicly",
    "S09": "AdministratorAccess policy attached",
    "S10": "Console login without MFA",
}


def run_rules(events):
    df = pd.DataFrame(events)
    df["eventTime"] = pd.to_datetime(df["eventTime"], utc=True)
    df = prepare(df)
    return pd.concat([r(df) for r in ALL_RULES], ignore_index=True)


def test_each_attack_triggers_its_rule():
    events, scenarios = build()
    alerts = run_rules(events)
    for s in scenarios:
        fired = set(alerts.loc[alerts["sourceIPAddress"] == s["ip"], "rule"])
        assert EXPECTED[s["id"]] in fired, s["id"]


def test_every_benign_scenario_trips_a_rule():
    events, scenarios = build_benign()
    alerts = run_rules(events)
    for s in scenarios:
        assert (alerts["sourceIPAddress"] == s["ip"]).any(), s["id"]


def test_rules_tolerate_missing_fields():
    df = pd.DataFrame([{"eventTime": pd.Timestamp("2020-10-08", tz="UTC"),
                        "eventName": "GetObject", "eventSource": "s3.amazonaws.com",
                        "sourceIPAddress": "192.0.2.1",
                        "userIdentity": {"type": "IAMUser", "userName": "x"}}])
    d = prepare(df)
    for rule in ALL_RULES:
        rule(d)  # must not crash