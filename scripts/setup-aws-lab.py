"""Phase 7 (AWS): build, exercise and remove the lab's CloudTrail pipeline into Wazuh.

usage: python setup-aws-lab.py check       account, root MFA, budget alert, region
       python setup-aws-lab.py setup       trail bucket + multi-region CloudTrail + GuardDuty, read-only
                                           IAM user for Wazuh, aws-s3 wodle on SIEM01
       python setup-aws-lab.py simulate    the detection exercise (see SIMULATE below), then undoes it
       python setup-aws-lab.py status      trail logging state, last delivery, wodle last run
       python setup-aws-lab.py teardown    remove everything setup created (billing back to 0)

Credentials (../.env, never written to the repo):
  AWS_LAB_ACCESS_KEY_ID / AWS_LAB_SECRET_ACCESS_KEY   IAM user with AdministratorAccess, created by the
                                                      account owner (not the root user)
  AWS_LAB_REGION                                      default ap-southeast-1
The script runs on SIEM01 with the Python that ships with Wazuh (boto3 1.34 is included), so the
laptop needs neither the AWS CLI nor boto3. Keys travel on stdin inside the SSH session.

Cost: one trail with management events is free; S3 holds a few MB of logs; GuardDuty is free for
30 days and is disabled by teardown. `check` refuses to continue without a budget alert.
"""
import json
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

PY = "/var/ossec/framework/python/bin/python3"

REMOTE = r'''
import json, sys, time
import boto3
from botocore.exceptions import ClientError

cfg = json.loads(sys.stdin.readline())
action = cfg["action"]
R = cfg["region"]
s = boto3.session.Session(aws_access_key_id=cfg["key"], aws_secret_access_key=cfg["secret"], region_name=R)
sts, iam = s.client("sts"), s.client("iam")
ACC = sts.get_caller_identity()["Account"]
BUCKET = "soclab-trail-%s" % ACC
SIMBUCKET = "soclab-sim-%s" % ACC
TRAIL, READER, SIMUSER = "soclab-trail", "soclab-wazuh-reader", "soclab-sim-victim"
s3, ct, gd = s.client("s3"), s.client("cloudtrail"), s.client("guardduty")


def say(*a):
    print(*a, flush=True)


def ignore(fn, *codes):
    try:
        return fn()
    except ClientError as e:
        if e.response["Error"]["Code"] in codes:
            return None
        raise


def check():
    ident = sts.get_caller_identity()
    say("account", ACC, "as", ident["Arn"])
    if ident["Arn"].endswith(":root"):
        sys.exit("refusing to run as the root user: create an IAM admin user")
    mfa = iam.get_account_summary()["SummaryMap"].get("AccountMFAEnabled")
    say("root MFA enabled:", bool(mfa))
    budgets = s.client("budgets", region_name="us-east-1").describe_budgets(AccountId=ACC).get("Budgets", [])
    for b in budgets:
        say("budget:", b["BudgetName"], b["BudgetLimit"]["Amount"], b["BudgetLimit"]["Unit"])
    if not budgets:
        sys.exit("STOP: create a budget alert first")
    if not mfa:
        say("WARNING: root MFA not enabled. On a managed free-plan (Project) account root"
            " sign-in is controlled centrally and cannot be given an MFA device here; continuing"
            " because a budget alert is set and spend is capped by the account credits.")
    say("region:", R)


def make_bucket(name):
    kw = {} if R == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": R}}
    ignore(lambda: s3.create_bucket(Bucket=name, **kw), "BucketAlreadyOwnedByYou")
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})


def setup():
    check()
    make_bucket(BUCKET)
    s3.put_bucket_lifecycle_configuration(Bucket=BUCKET, LifecycleConfiguration={"Rules": [
        {"ID": "expire-30d", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 30}}]})
    src = "arn:aws:cloudtrail:%s:%s:trail/%s" % (R, ACC, TRAIL)
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "AclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": "arn:aws:s3:::" + BUCKET, "Condition": {"StringEquals": {"aws:SourceArn": src}}},
        {"Sid": "Write", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": "arn:aws:s3:::%s/AWSLogs/%s/*" % (BUCKET, ACC),
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": src}}}]}))
    say("bucket", BUCKET, "ready (private, 30-day expiry)")
    if not ct.describe_trails(trailNameList=[TRAIL])["trailList"]:
        ct.create_trail(Name=TRAIL, S3BucketName=BUCKET, IsMultiRegionTrail=True, IncludeGlobalServiceEvents=True,
                        EnableLogFileValidation=True)
    ct.start_logging(Name=TRAIL)
    say("trail", TRAIL, "logging:", ct.get_trail_status(Name=TRAIL)["IsLogging"])
    try:
        if not gd.list_detectors()["DetectorIds"]:
            gd.create_detector(Enable=True, FindingPublishingFrequency="FIFTEEN_MINUTES")
        say("guardduty detector:", gd.list_detectors()["DetectorIds"])
    except ClientError as ex:
        if ex.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException"):
            say("guardduty skipped: not permitted on this account (optional; CloudTrail covers the lab)")
        else:
            raise
    ignore(lambda: iam.create_user(UserName=READER, Tags=[{"Key": "project", "Value": "soclab"}]), "EntityAlreadyExists")
    iam.put_user_policy(UserName=READER, PolicyName="read-trail-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"], "Resource": "arn:aws:s3:::" + BUCKET},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::%s/*" % BUCKET}]}))
    for k in iam.list_access_keys(UserName=READER)["AccessKeyMetadata"]:
        iam.delete_access_key(UserName=READER, AccessKeyId=k["AccessKeyId"])
    k = iam.create_access_key(UserName=READER)["AccessKey"]
    print("READER_KEY " + json.dumps({"id": k["AccessKeyId"], "secret": k["SecretAccessKey"], "bucket": BUCKET, "region": R}))


SIMULATE = """
Exercise, every step undone at the end (expected Wazuh rule in brackets):
  1. create IAM user soclab-sim-victim; access key for it            [100572]
  2. attach AdministratorAccess to it                                 [100571]
  3. private empty bucket soclab-sim-<account>: remove its public
     access block, then a bucket policy with Principal "*"            [100574, 100573]
     (only if the account-level block allows it; otherwise the
      attempt is logged as AccessDenied)
  4. stop the trail and start it again within seconds                 [100570]
"""


def simulate():
    say(SIMULATE)
    ignore(lambda: iam.create_user(UserName=SIMUSER, Tags=[{"Key": "project", "Value": "soclab"}]), "EntityAlreadyExists")
    key = iam.create_access_key(UserName=SIMUSER)["AccessKey"]["AccessKeyId"]
    say(time.strftime("%H:%M:%S"), "1 access key", key)
    iam.attach_user_policy(UserName=SIMUSER, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    say(time.strftime("%H:%M:%S"), "2 AdministratorAccess attached")
    make_bucket(SIMBUCKET)
    s3.delete_public_access_block(Bucket=SIMBUCKET)
    try:
        s3.put_bucket_policy(Bucket=SIMBUCKET, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::%s/*" % SIMBUCKET}]}))
        say(time.strftime("%H:%M:%S"), "3 bucket policy Principal * set (bucket is empty)")
    except ClientError as e:
        say(time.strftime("%H:%M:%S"), "3 bucket policy refused:", e.response["Error"]["Code"])
    ct.stop_logging(Name=TRAIL)
    ct.start_logging(Name=TRAIL)
    say(time.strftime("%H:%M:%S"), "4 trail stopped and restarted; logging:", ct.get_trail_status(Name=TRAIL)["IsLogging"])
    undo_sim()


def undo_sim():
    ignore(lambda: s3.delete_bucket_policy(Bucket=SIMBUCKET), "NoSuchBucket")
    ignore(lambda: s3.delete_bucket(Bucket=SIMBUCKET), "NoSuchBucket")
    ignore(lambda: iam.detach_user_policy(UserName=SIMUSER, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"),
           "NoSuchEntity")
    try:
        for k in iam.list_access_keys(UserName=SIMUSER)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=SIMUSER, AccessKeyId=k["AccessKeyId"])
        iam.delete_user(UserName=SIMUSER)
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise
    say("simulation undone: user, key, policy and bucket removed")


def status():
    st = ct.get_trail_status(Name=TRAIL)
    say("trail logging:", st["IsLogging"], "last delivery:", st.get("LatestDeliveryTime"), "error:", st.get("LatestDeliveryError"))
    try:
        say("guardduty detectors:", gd.list_detectors()["DetectorIds"])
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException"):
            say("guardduty detectors: n/a (not permitted on this account)")
        else:
            raise


def teardown():
    undo_sim()
    ignore(lambda: ct.delete_trail(Name=TRAIL), "TrailNotFoundException")
    try:
        for d in gd.list_detectors()["DetectorIds"]:
            gd.delete_detector(DetectorId=d)
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
            raise
    try:
        b = s.resource("s3").Bucket(BUCKET)
        b.object_versions.delete()
        b.objects.all().delete()
        b.delete()
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        for k in iam.list_access_keys(UserName=READER)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=READER, AccessKeyId=k["AccessKeyId"])
        ignore(lambda: iam.delete_user_policy(UserName=READER, PolicyName="read-trail-bucket"), "NoSuchEntity")
        iam.delete_user(UserName=READER)
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise
    say("teardown done: trail, GuardDuty, bucket and reader user removed")


{"check": check, "setup": setup, "simulate": simulate, "status": status, "teardown": teardown}[action]()
'''

# aws-s3 wodle for SIEM01 ossec.conf. The profile lives in /root/.aws/credentials (mode 600).
WODLE = """  <wodle name="aws-s3">
    <disabled>no</disabled>
    <interval>5m</interval>
    <run_on_start>yes</run_on_start>
    <skip_on_error>yes</skip_on_error>
    <bucket type="cloudtrail">
      <name>{bucket}</name>
      <aws_profile>soclab</aws_profile>
      <regions>{regions}</regions>
    </bucket>
  </wodle>
"""

INSTALL_WODLE = r"""
set -e
umask 077
mkdir -p /root/.aws
python3 - "$1" <<'PY'
import configparser, json, sys
k = json.loads(open(sys.argv[1]).read())
c = configparser.ConfigParser()
c.read("/root/.aws/credentials")
c["soclab"] = {"aws_access_key_id": k["id"], "aws_secret_access_key": k["secret"], "region": k["region"]}
with open("/root/.aws/credentials", "w") as fh:
    c.write(fh)
PY
rm -f "$1"
F=/var/ossec/etc/ossec.conf
cp -a $F /var/ossec/etc/ossec.conf.bak-aws
python3 - /tmp/soclab-wodle.xml <<'PY'
import re, sys
f = "/var/ossec/etc/ossec.conf"
s = open(f).read()
s = re.sub(r'\s*<wodle name="aws-s3">.*?</wodle>\n', "\n", s, flags=re.S)
w = open(sys.argv[1]).read()
s = s.replace("</ossec_config>", w + "</ossec_config>", 1)
open(f, "w").write(s)
PY
rm -f /tmp/soclab-wodle.xml
/var/ossec/bin/wazuh-analysisd -t && echo "config test OK" || { cp -a /var/ossec/etc/ossec.conf.bak-aws $F; echo "config test failed, restored"; exit 1; }
systemctl restart wazuh-manager
sleep 20
systemctl is-active wazuh-manager
grep -i "aws" /var/ossec/logs/ossec.log | tail -3
"""

# Index-template fix: without it the stock wazuh template maps data.aws.responseElements and
# data.aws.requestParameters as keyword, and the indexer drops (mapper_parsing_exception) any
# CloudTrail alert whose value there is a nested object - CreateAccessKey/CreateUser (100572),
# and bucket-policy events. The rule fires in analysisd but the alert never reaches the index.
# flat_object stores the whole object without per-subfield mappings, so no type conflict. Applies
# to indices created after it is loaded (alerts roll over daily).
INSTALL_TEMPLATE = r"""
set -e
U="$1"; P="$2"
code=$(curl -sk -o /tmp/tmpl-resp -w '%{http_code}' -u "$U:$P" -X PUT \
  -H 'Content-Type: application/json' \
  https://localhost:9200/_template/wazuh-aws-nested-fields \
  --data-binary @/tmp/soclab-aws-template.json)
echo "index template wazuh-aws-nested-fields: HTTP $code $(cat /tmp/tmpl-resp)"
rm -f /tmp/soclab-aws-template.json /tmp/tmpl-resp
test "$code" = "200"
"""


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("check", "setup", "simulate", "status", "teardown"):
        print(__doc__)
        return 2
    action = sys.argv[1]
    e = env()
    missing = [k for k in ("AWS_LAB_ACCESS_KEY_ID", "AWS_LAB_SECRET_ACCESS_KEY") if not e.get(k)]
    if missing:
        print("missing in .env:", ", ".join(missing))
        return 2
    cfg = {"action": action, "region": e.get("AWS_LAB_REGION", "ap-southeast-1"),
           "key": e["AWS_LAB_ACCESS_KEY_ID"], "secret": e["AWS_LAB_SECRET_ACCESS_KEY"]}
    c, pw = connect("siem01")
    sftp = c.open_sftp()
    with sftp.open("/tmp/soclab-aws.py", "wb") as fh:
        fh.write(REMOTE.encode())
    sftp.close()
    _, out, err = c.exec_command(f"sudo {PY} /tmp/soclab-aws.py; rc=$?; rm -f /tmp/soclab-aws.py; exit $rc")
    out.channel.sendall((json.dumps(cfg) + "\n").encode())
    out.channel.shutdown_write()
    reader = None
    for line in out:
        if line.startswith("READER_KEY "):
            reader = json.loads(line[len("READER_KEY "):])
            print("reader access key created for", reader["bucket"])
        else:
            print(line, end="")
    errtext = err.read().decode()
    rc = out.channel.recv_exit_status()
    if rc:
        print(errtext[-2000:])
        return rc
    if action == "setup" and reader:
        sftp = c.open_sftp()
        with sftp.open("/tmp/soclab-reader.json", "wb") as fh:
            fh.chmod(0o600)
            fh.write(json.dumps(reader).encode())
        with sftp.open("/tmp/soclab-wodle.xml", "wb") as fh:
            rr = reader["region"]
            regions = rr if rr == "us-east-1" else rr + ",us-east-1"  # IAM/global events land in us-east-1
            fh.write(WODLE.format(bucket=reader["bucket"], regions=regions).encode())
        sftp.close()
        rc = run(c, pw, "sudo bash -s -- /tmp/soclab-reader.json", INSTALL_WODLE.encode())
        if rc:
            return rc
        tmpl_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                 "configs", "wazuh", "indexer", "aws-nested-fields-template.json")
        sftp = c.open_sftp()
        with sftp.open("/tmp/soclab-aws-template.json", "w") as fh:
            fh.write(open(tmpl_path, encoding="utf-8").read())
        sftp.close()
        du = shlex.quote(e.get("WAZUH_DASHBOARD_USER", "admin"))
        dp = shlex.quote(e.get("WAZUH_DASHBOARD_PASSWORD", ""))
        rc = run(c, pw, f"sudo bash -s -- {du} {dp}", INSTALL_TEMPLATE.encode())
    return rc


if __name__ == "__main__":
    sys.exit(main())
