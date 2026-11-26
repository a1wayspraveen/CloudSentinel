"""Advanced 100-point risk scoring and prioritization."""
from __future__ import annotations
from cloudsentinel.engine.mitre import get_mitre_technique
import networkx as nx

def score_path(path: list[str], G: nx.DiGraph) -> dict:
    """
    Calculate an explainable 100-point risk score for a single attack path.
    """
    source = path[0]
    target = path[-1]

    score = 0
    breakdown = {}

    # 1. Public Exposure (+25)
    if source == "Internet":
        score += 25
        breakdown["public_exposure"] = 25

    # 2. Sensitive Resource (+25)
    target_node = G.nodes[target]
    if target_node.get("type") in ["storage", "database"]:
        score += 25
        breakdown["sensitive_resource"] = 25

    # 3. Privilege Escalation (+25)
    # Did the path touch a privileged identity?
    if any(G.nodes[n].get("privileged") for n in path):
        score += 25
        breakdown["privilege_escalation"] = 25

    # 4. Excessive Permissions (+25)
    # A path longer than 2 hops implies chaining multiple permissions
    if len(path) > 2:
        score += 25
        breakdown["excessive_permissions"] = 25

    # Calculate Severity
    if score >= 75:
        severity = "CRITICAL"
        action = "Fix IMMEDIATELY. Full compromise path detected."
    elif score >= 50:
        severity = "HIGH"
        action = "Fix this sprint. High risk of lateral movement."
    elif score >= 25:
        severity = "MEDIUM"
        action = "Review this quarter."
    else:
        severity = "LOW"
        action = "Defense-in-depth check."

    # 5. MITRE ATT&CK Integration
    mitre_techniques = []
    for i in range(len(path) - 1):
        edge_data = G.edges[path[i], path[i+1]]
        relation = edge_data.get("relation")
        if relation:
            technique = get_mitre_technique(relation)
            if technique["id"] != "T0000":
                mitre_techniques.append(technique)

    return {
        "score": score,
        "severity": severity,
        "action": action,
        "breakdown": breakdown,
        "mitre": mitre_techniques  # <-- Added MITRE
    }
