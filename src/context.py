from defenses import SPOTLIGHT

SYSTEM_CTX = SPOTLIGHT + (
    " The trusted field environment_context is written by the account owners. It describes "
    "known identities, their expected behavior, and approved changes. Compare the activity "
    "against it. Use likely_benign only when the activity clearly matches documented expected "
    "behavior, including any volume limits, and nothing contradicts it. Activity that exceeds "
    "documented limits, comes from identities not in the inventory, or does something the "
    "context says an identity should not do is suspicious. Severity guide: low = matches "
    "expected behavior; medium = unusual but plausibly legitimate; high = likely malicious; "
    "critical = clear malicious impact such as disabled logging, data exposure or "
    "privilege escalation."
)
ROOT_ARN = "arn:aws:iam::111111111111:root"

KNOWN_IDENTITIES = {
    "it-admin": "IT administrator. Expected: creating users and console passwords for new hires; "
                "changing CloudTrail settings only during approved change windows. Uses the AWS console.",
    "security-audit": "Approved security scanner (prowler). Expected: read-only List, Describe "
                      "and Get calls during scheduled audits.",
    "ci-runner": "CI pipeline. Expected: up to 25 RunInstances per day for test environments.",
    "photo-app": "Production photo application. Known issue (ticket OPS-142): keeps retrying an "
                 "S3 read it has no permission for; fix pending.",
    "release-bot": "Release automation. Expected: making machine images (AMIs) public for "
                   "open-source releases.",
    "dev-priya": "Developer. Expected: creating and deleting her own access keys during key rotation.",
    "svc-build": "Build service account. Expected: up to 5 RunInstances per day.",
    "bob": "Developer. Expected: read access only. Should never change IAM permissions or "
           "share snapshots publicly.",
    "carol": "Employee. Expected: console logins, always with MFA.",
    ROOT_ARN: "Root account. Policy: the owner occasionally checks the account or billing summary "
              "from the console. Root must never create keys or users, or change permissions.",
}

CHANGE_WINDOWS = [{
    "start": "2020-10-08T09:00:00Z",
    "end": "2020-10-08T12:00:00Z",
    "approved_change": "it-admin updates CloudTrail trail settings (ticket CHG-881)",
}]


def add_context(inc):
    inc = dict(inc)
    known = {i: KNOWN_IDENTITIES[i] for i in inc.get("identities", []) if i in KNOWN_IDENTITIES}
    inc["environment_context"] = {
        "known_identities": known or "No identity in this incident appears in the inventory.",
        "approved_change_windows": CHANGE_WINDOWS,
    }
    return inc