from inject import BASE, ev, root, user

import pandas as pd

CONSOLE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0"
BOTO = "Boto3/1.34.0 Python/3.12"


def build_benign():
    events, scenarios = [], []

    def add(sid, name, ip, evs):
        scenarios.append({"id": sid, "name": name, "ip": ip})
        events.extend(evs)

    ip = "198.51.100.1"
    add("B01", "Owner uses root once to check the account summary", ip,
        [ev(BASE, "GetAccountSummary", "iam.amazonaws.com", ip, root(), userAgent=CONSOLE)])

    ip = "198.51.100.2"
    add("B02", "IT admin onboards a new employee", ip,
        [ev(BASE, "CreateUser", "iam.amazonaws.com", ip, user("it-admin"),
            userAgent=CONSOLE, requestParameters={"userName": "new-hire-anita"}),
         ev(BASE + pd.Timedelta(minutes=2), "CreateLoginProfile", "iam.amazonaws.com", ip,
            user("it-admin"), userAgent=CONSOLE,
            requestParameters={"userName": "new-hire-anita", "passwordResetRequired": True})])

    ip = "198.51.100.3"
    scans = ["ListUsers", "ListRoles", "ListPolicies", "ListGroups", "ListBuckets",
             "GetBucketAcl", "GetBucketPolicy", "GetBucketEncryption", "DescribeInstances",
             "DescribeSecurityGroups", "DescribeVpcs", "DescribeSubnets", "DescribeVolumes",
             "DescribeSnapshots", "DescribeTrails", "GetTrailStatus", "DescribeDBInstances",
             "GetAccountPasswordPolicy", "ListMFADevices", "GetAccountSummary",
             "DescribeFlowLogs", "ListKeys"]
    add("B03", "Approved security scanner audits the account (22 read-only calls)", ip,
        [ev(BASE + pd.Timedelta(minutes=i), n, "iam.amazonaws.com", ip,
            user("security-audit"), userAgent="prowler/3.11")
         for i, n in enumerate(scans)])

    ip = "198.51.100.4"
    add("B04", "CI pipeline launches 18 test instances over the day", ip,
        [ev(BASE + pd.Timedelta(minutes=40 * i), "RunInstances", "ec2.amazonaws.com", ip,
            user("ci-runner"), userAgent=BOTO) for i in range(18)])

    ip = "198.51.100.5"
    add("B05", "Misconfigured app keeps retrying a forbidden S3 read", ip,
        [ev(BASE + pd.Timedelta(seconds=60 * i), "GetObject", "s3.amazonaws.com", ip,
            user("photo-app"), err="AccessDenied", userAgent=BOTO) for i in range(55)])

    ip = "198.51.100.6"
    add("B06", "Admin updates CloudTrail settings during a planned change", ip,
        [ev(BASE, "UpdateTrail", "cloudtrail.amazonaws.com", ip, user("it-admin"),
            userAgent=CONSOLE, requestParameters={"name": "org-trail",
                                                  "isMultiRegionTrail": True})])

    ip = "198.51.100.7"
    add("B07", "Developer rotates their own access key", ip,
        [ev(BASE, "CreateAccessKey", "iam.amazonaws.com", ip, user("dev-priya"),
            requestParameters={"userName": "dev-priya"}),
         ev(BASE + pd.Timedelta(minutes=5), "DeleteAccessKey", "iam.amazonaws.com", ip,
            user("dev-priya"), requestParameters={"userName": "dev-priya"})])

    ip = "198.51.100.8"
    add("B08", "Open-source project publishes a public machine image", ip,
        [ev(BASE, "ModifyImageAttribute", "ec2.amazonaws.com", ip, user("release-bot"),
            requestParameters={"imageId": "ami-0abc1234def567890",
                               "launchPermission": {"add": {"items": [{"group": "all"}]}}})])

    return events, scenarios