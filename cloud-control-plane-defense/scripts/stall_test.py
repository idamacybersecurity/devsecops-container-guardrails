import boto3, json, sys, time, uuid
from botocore.config import Config
from botocore.exceptions import ClientError

EP = "http://localhost:4566"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 5
CFG = Config(retries={"max_attempts": 1}, connect_timeout=5, read_timeout=10)

def client(svc, ak="test", sk="test"):
    return boto3.client(svc, endpoint_url=EP, region_name="us-east-1",
                        aws_access_key_id=ak, aws_secret_access_key=sk, config=CFG)

pol = lambda eff: json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": eff, "Action": "*", "Resource": "*"}]})

iam = client("iam")
results = []
for i in range(N):
    u = "stall-" + uuid.uuid4().hex[:8]
    iam.create_user(UserName=u)
    k = iam.create_access_key(UserName=u)["AccessKey"]
    iam.put_user_policy(UserName=u, PolicyName="allow", PolicyDocument=pol("Allow"))
    s3 = client("s3", k["AccessKeyId"], k["SecretAccessKey"])

    # wait until the allow is effective
    t_end = time.monotonic() + 30
    while time.monotonic() < t_end:
        try:
            s3.list_buckets(); break
        except ClientError:
            time.sleep(0.1)

    iam.put_user_policy(UserName=u, PolicyName="deny", PolicyDocument=pol("Deny"))
    t0 = time.monotonic()
    denied = None
    while time.monotonic() - t0 < 60:
        try:
            s3.list_buckets()
            time.sleep(0.1)
        except ClientError as e:
            denied = round(time.monotonic() - t0, 3)
            break
    results.append({"trial": i + 1, "user": u, "deny_effective_s": denied})
    print(results[-1], flush=True)

    iam.delete_user_policy(UserName=u, PolicyName="allow")
    iam.delete_user_policy(UserName=u, PolicyName="deny")
    iam.delete_access_key(UserName=u, AccessKeyId=k["AccessKeyId"])
    iam.delete_user(UserName=u)

json.dump(results, open("stall_test_results.json", "w"), indent=2)
