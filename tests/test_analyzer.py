import pytest
import os
import json
from analyzer import IAMPolicyAnalyzer

@pytest.fixture
def vulnerable_policy():
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }]
    }

@pytest.fixture
def secure_policy():
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": "arn:aws:s3:::my-bucket",
            "Condition": {
                "Bool": {
                    "aws:MultiFactorAuthPresent": "true"
                }
            }
        }]
    }

def test_wildcard_resource_detection(tmp_path, vulnerable_policy):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(vulnerable_policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    analyzer.check_wildcard_resources()
    
    assert len(analyzer.findings) > 0
    assert analyzer.findings[0]['severity'] == 'HIGH'
    assert analyzer.findings[0]['check'] == 'wildcard_resource'

def test_privilege_escalation_detection(tmp_path):
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:AttachUserPolicy",
            "Resource": "*"
        }]
    }
    p = tmp_path / "escalation.json"
    p.write_text(json.dumps(policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    analyzer.check_privilege_escalation()
    
    assert len(analyzer.findings) > 0
    assert analyzer.findings[0]['severity'] == 'CRITICAL'
    assert analyzer.findings[0]['check'] == 'privilege_escalation'

def test_mfa_enforcement(tmp_path):
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:DeleteUser",
            "Resource": "*"
        }]
    }
    p = tmp_path / "no_mfa.json"
    p.write_text(json.dumps(policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    analyzer.check_mfa_enforcement()
    
    assert len(analyzer.findings) > 0
    assert analyzer.findings[0]['severity'] == 'MEDIUM'
    assert analyzer.findings[0]['check'] == 'mfa_enforcement'

def test_secure_policy(tmp_path, secure_policy):
    p = tmp_path / "secure.json"
    p.write_text(json.dumps(secure_policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    findings = analyzer.analyze()
    
    assert len(findings) == 0

def test_cross_account_access(tmp_path):
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::999999999999:root"
            },
            "Action": "s3:GetObject",
            "Resource": "*"
        }]
    }
    p = tmp_path / "cross_account.json"
    p.write_text(json.dumps(policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    analyzer.check_cross_account_access()
    
    assert len(analyzer.findings) > 0
    assert analyzer.findings[0]['severity'] == 'HIGH'
    assert analyzer.findings[0]['check'] == 'cross_account_access'

def test_s3_public_access(tmp_path):
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::my-bucket/*"
        }]
    }
    p = tmp_path / "s3_public.json"
    p.write_text(json.dumps(policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    analyzer.check_s3_permissions()
    
    assert len(analyzer.findings) > 0
    assert analyzer.findings[0]['severity'] == 'CRITICAL'
    assert analyzer.findings[0]['check'] == 's3_public_access'

def test_missing_ip_restriction(tmp_path):
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:CreateUser",
            "Resource": "*"
        }]
    }
    p = tmp_path / "no_ip.json"
    p.write_text(json.dumps(policy))
    
    analyzer = IAMPolicyAnalyzer(str(p))
    analyzer.check_condition_keys()
    
    assert len(analyzer.findings) > 0
    assert analyzer.findings[0]['severity'] == 'LOW'
    assert analyzer.findings[0]['check'] == 'missing_ip_restriction'
