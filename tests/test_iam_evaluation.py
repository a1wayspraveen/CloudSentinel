"""Validation tests for the IAM policy evaluation engine."""
import pytest
from cloudsentinel.engine.iam_evaluator import can_identity_access

# --- Test Helper ---
def make_policy(effect: str, action: str, resource: str, condition: dict = None):
    stmt = {"Effect": effect, "Action": action, "Resource": resource}
    if condition:
        stmt["Condition"] = condition
    return {"document": {"Statement": [stmt]}}

# --- Test Cases ---

def test_simple_allow():
    """Test that a basic Allow statement grants access."""
    policies = [make_policy("Allow", "s3:GetObject", "arn:aws:s3:::bucket/*")]
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::bucket/data.txt")
    assert result["allowed"] is True
    assert result["confidence"] == "confirmed"

def test_wildcard_allow():
    """Test that s3:* grants access to GetObject."""
    policies = [make_policy("Allow", "s3:*", "arn:aws:s3:::bucket/*")]
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::bucket/data.txt")
    assert result["allowed"] is True

def test_explicit_deny_overrides_allow():
    """Test that an explicit Deny always wins, even if an Allow exists."""
    policies = [
        make_policy("Allow", "s3:*", "*"),
        make_policy("Deny", "s3:*", "arn:aws:s3:::sensitive-bucket/*")
    ]
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::sensitive-bucket/data.txt")
    assert result["allowed"] is False

def test_implicit_deny():
    """Test that no statement means implicit deny."""
    policies = [make_policy("Allow", "ec2:DescribeInstances", "*")]
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::bucket/*")
    assert result["allowed"] is False

def test_conditional_allow():
    """Test that a Condition block marks the edge as conditional."""
    policies = [make_policy(
        "Allow", 
        "s3:GetObject", 
        "arn:aws:s3:::bucket/*",
        condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    )]
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::bucket/data.txt")
    assert result["allowed"] is True
    assert result["confidence"] == "conditional"

def test_partial_wildcard_resource():
    """Test that ARN wildcards match correctly."""
    policies = [make_policy("Allow", "s3:GetObject", "arn:aws:s3:::bucket/prod/*")]
    
    # Should match
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::bucket/prod/data.txt")
    assert result["allowed"] is True
    
    # Should NOT match
    result = can_identity_access(policies, "s3:GetObject", "arn:aws:s3:::bucket/dev/data.txt")
    assert result["allowed"] is False