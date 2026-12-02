#!/usr/bin/env python3
"""Create an isolated ccpd-autonomous-test-* SQS queue, an SQS policy for EventBridge,
and a routing rule in us-east-1 on LocalStack. Prints the queue URL."""
import json, time, uuid, boto3

EP, R = "http://127.0.0.1:4566", "us-east-1"
kw = dict(endpoint_url=EP, region_name=R, aws_access_key_id="test", aws_secret_access_key="test")
sqs, ev = boto3.client("sqs", **kw), boto3.client("events", **kw)
name = "ccpd-autonomous-test-" + time.strftime("%H%M%S") + "-" + uuid.uuid4().hex[:4]
rule = name + "-rule"
url = sqs.create_queue(QueueName=name)["QueueUrl"]
arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Sid": "AllowEventBridge", "Effect": "Allow",
                   "Principal": {"Service": "events.amazonaws.com"},
                   "Action": "sqs:SendMessage", "Resource": arn,
                   "Condition": {"ArnEquals": {"aws:SourceArn": f"arn:aws:events:{R}:000000000000:rule/{rule}"}}}]})})
pattern = {"source": ["aws.iam", "aws.sts"], "detail-type": ["AWS API Call via CloudTrail"],
           "detail": {"eventSource": ["iam.amazonaws.com", "sts.amazonaws.com"],
                      "eventName": ["AssumeRole", "PutUserPolicy", "PutRolePolicy", "AttachUserPolicy",
                                    "AttachRolePolicy", "CreateAccessKey", "UpdateAssumeRolePolicy",
                                    "CreatePolicyVersion", "SetDefaultPolicyVersion", "AddUserToGroup",
                                    "PutGroupPolicy", "AttachGroupPolicy"]}}
ev.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED")
ev.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": arn}])
print(url)
