"""AWS IAM Policy Evaluation Engine.
Implements the official AWS evaluation logic:
1. Explicit Deny (overrides everything)
2. Allow (if no Deny exists)
3. Implicit Deny (default)
"""
from typing import Any

def _matches_resource(pattern: str, resource_arn: str) -> bool:
    """Check if a resource ARN matches a policy pattern (supports wildcards)."""
    if pattern == "*":
        return True
    # Convert wildcard ARN to a simple check
    if pattern.endswith("*"):
        return resource_arn.startswith(pattern[:-1])
    return pattern == resource_arn

def _matches_action(action_pattern: str, action: str) -> bool:
    """Check if an action matches a policy pattern (supports wildcards)."""
    if action_pattern == "*":
        return True
    if action_pattern.endswith("*"):
        return action.lower().startswith(action_pattern[:-1].lower())
    return action_pattern.lower() == action.lower()

def can_identity_access(policies: list[dict], action: str, resource_arn: str) -> dict:
    """
    Evaluate a list of IAM policies for a specific action.
    Combines ALL statements from ALL policies before making a decision.
    """
    has_allow = False
    is_conditional = False

    # 1. Flatten all statements from all policies into one big list
    all_statements = []
    for policy in policies:
        doc = policy.get("document", policy)
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        all_statements.extend(statements)

    # 2. First Pass: Check for Explicit Deny (Highest Priority)
    for stmt in all_statements:
        if stmt.get("Effect") == "Deny":
            actions = stmt.get("Action", [])
            if isinstance(actions, str): actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str): resources = [resources]
            
            if any(_matches_action(a, action) for a in actions) and any(_matches_resource(r, resource_arn) for r in resources):
                return {"allowed": False, "confidence": "confirmed"}

    # 3. Second Pass: Check for Allow
    for stmt in all_statements:
        if stmt.get("Effect") == "Allow":
            # Handle NotAction / NotResource
            if "NotAction" in stmt or "NotResource" in stmt:
                has_allow = True
                is_conditional = True 
                continue

            actions = stmt.get("Action", [])
            if isinstance(actions, str): actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str): resources = [resources]
            
            if any(_matches_action(a, action) for a in actions) and any(_matches_resource(r, resource_arn) for r in resources):
                has_allow = True
                if "Condition" in stmt:
                    is_conditional = True

    # 4. Final Decision
    if has_allow:
        confidence = "conditional" if is_conditional else "confirmed"
        return {"allowed": True, "confidence": confidence}
    
    return {"allowed": False, "confidence": "confirmed"}