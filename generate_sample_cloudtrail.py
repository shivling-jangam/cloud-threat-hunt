"""Writes sample_data/sample_cloudtrail.json: SYNTHETIC CloudTrail-style events for testing."""
import json, random
from datetime import datetime, timedelta, timezone
from pathlib import Path

rnd = random.Random(7)
ACCT = "111122223333"
base = datetime(2024, 5, 2, 9, 0, tzinfo=timezone.utc)
recs = []


def ev(t, name, src, user, ip, ua, err=None, params=None, utype="IAMUser"):
    r = {"eventVersion": "1.08", "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": src, "eventName": name,
         "awsRegion": "us-east-1", "sourceIPAddress": ip, "userAgent": ua,
         "userIdentity": {"type": utype, "arn": f"arn:aws:iam::{ACCT}:user/{user}", "userName": user},
         "requestParameters": params}
    if err:
        r["errorCode"] = err
    recs.append(r)


normal_calls = [("ListBuckets", "s3.amazonaws.com"), ("DescribeInstances", "ec2.amazonaws.com"),
                ("GetCallerIdentity", "sts.amazonaws.com"), ("ListUsers", "iam.amazonaws.com"),
                ("DescribeVolumes", "ec2.amazonaws.com")]
for i in range(150):
    t = base + timedelta(minutes=i * 3 + rnd.randint(0, 2))
    n, s = rnd.choice(normal_calls)
    who = rnd.choice(["alice", "bob"])
    ev(t, n, s, who, "198.51.100.%d" % (10 if who == "alice" else 11), "aws-cli/2.15.0 Python/3.11.6")

# attacker sequence (fake identity and documentation IP)
A = dict(user="svc-backup", ip="203.0.113.50", ua="stratus-red-team_a1b2c3d4 boto3/1.34")
t0 = datetime(2024, 5, 2, 14, 2, tzinfo=timezone.utc)
disc = [("DescribeInstances", "ec2"), ("DescribeVolumes", "ec2"), ("DescribeSecurityGroups", "ec2"), ("DescribeVpcs", "ec2"),
        ("DescribeSubnets", "ec2"), ("ListBuckets", "s3"), ("ListUsers", "iam"), ("ListRoles", "iam"), ("ListPolicies", "iam"),
        ("ListGroups", "iam"), ("ListAccessKeys", "iam"), ("ListSecrets", "secretsmanager"), ("ListFunctions", "lambda"),
        ("DescribeDBInstances", "rds"), ("ListTrails", "cloudtrail"), ("DescribeTrails", "cloudtrail"),
        ("GetAccountSummary", "iam"), ("ListHostedZones", "route53"), ("DescribeKeyPairs", "ec2"), ("ListKeys", "kms")]
for i, (n, s) in enumerate(disc):
    ev(t0 + timedelta(seconds=20 * i), n, f"{s}.amazonaws.com", A["user"], A["ip"], A["ua"])
for i in range(12):
    ev(t0 + timedelta(minutes=8, seconds=10 * i), "ListSecrets" if i % 2 else "GetBucketPolicy",
       "secretsmanager.amazonaws.com", A["user"], A["ip"], A["ua"], err="AccessDenied")
ev(t0 + timedelta(minutes=13), "GetSecretValue", "secretsmanager.amazonaws.com", A["user"], A["ip"], A["ua"], params={"secretId": "prod/db"})
ev(t0 + timedelta(minutes=14), "GetParameter", "ssm.amazonaws.com", A["user"], A["ip"], A["ua"], params={"name": "/prod/api-key"})
ev(t0 + timedelta(minutes=18), "CreateUser", "iam.amazonaws.com", A["user"], A["ip"], A["ua"], params={"userName": "backdoor"})
ev(t0 + timedelta(minutes=19), "CreateAccessKey", "iam.amazonaws.com", A["user"], A["ip"], A["ua"],
   params={"userName": "backdoor", "note": f"arn:aws:iam::{ACCT}:user/backdoor AKIAIOSFODNN7EXAMPLE"})
ev(t0 + timedelta(minutes=21), "AttachUserPolicy", "iam.amazonaws.com", A["user"], A["ip"], A["ua"],
   params={"userName": "backdoor", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
ev(t0 + timedelta(minutes=27), "RunInstances", "ec2.amazonaws.com", A["user"], A["ip"], A["ua"], params={"instanceType": "c5.4xlarge"})
ev(t0 + timedelta(minutes=35), "StopLogging", "cloudtrail.amazonaws.com", A["user"], A["ip"], A["ua"], params={"name": "main-trail"})
ev(t0 + timedelta(minutes=36), "DeleteTrail", "cloudtrail.amazonaws.com", A["user"], A["ip"], A["ua"], params={"name": "main-trail"})

recs.sort(key=lambda r: r["eventTime"])
out = Path(__file__).parent / "sample_data" / "sample_cloudtrail.json"
out.write_text(json.dumps({"Records": recs}), encoding="utf-8")
print(f"wrote {out} ({len(recs)} synthetic events)")
