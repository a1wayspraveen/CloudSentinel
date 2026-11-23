"""Risk scoring and prioritization for attack paths."""
from __future__ import annotations
import networkx as nx

def score_path(path: list[str], G: nx.DiGraph) -> dict:
    """
    Calculate an explainable risk score for a single attack path.
    Returns a dict with the composite score, severity label, and reasoning.
    """
    source = path[0]
    target = path[-1]

    # 1. Exposure (0.0 to 1.0)
    # If the path starts at "Internet", full exposure. Otherwise, lower.
    exposure = 1.0 if source == "Internet" else 0.5

    # 2. Privilege (0.0 to 1.0)
    # Did the path reach a node marked as "privileged" (e.g., Admin)?
    # Or is the target itself highly privileged?
    target_privileged = any(G.nodes[n].get("privileged") for n in path)
    privilege = 1.0 if target_privileged else 0.4

    # 3. Data Sensitivity (0.0 to 1.0)
    # Is the target a storage bucket or database?
    target_node = G.nodes[target]
    is_sensitive = target_node.get("type") in ["storage", "database"]
    data_sensitivity = 1.0 if is_sensitive else 0.3

    # 4. Blast Radius (0.0 to 1.0)
    # How many other nodes can be reached FROM the target?
    try:
        reachable = len(list(nx.descendants(G, target)))
    except nx.NetworkXError:
        reachable = 0
    # Cap at 10 resources for normalization
    blast_radius = min(reachable / 10.0, 1.0)

    # Weighted composite score
    composite = (exposure * 0.35) + (privilege * 0.30) + (data_sensitivity * 0.20) + (blast_radius * 0.15)

    # Determine severity label
    if composite >= 0.8:
        severity = "CRITICAL"
        action = "Fix IMMEDIATELY. This path allows full compromise of sensitive data."
    elif composite >= 0.6:
        severity = "HIGH"
        action = "Fix this sprint. Reachable escalation to privileged resources."
    elif composite >= 0.4:
        severity = "MEDIUM"
        action = "Schedule for review. Limited exposure or constrained target."
    else:
        severity = "LOW"
        action = "Defense-in-depth issue. Not directly exploitable."

    return {
        "score": round(composite, 2),
        "severity": severity,
        "action": action,
        "breakdown": {
            "exposure": exposure,
            "privilege": privilege,
            "data_sensitivity": data_sensitivity,
            "blast_radius": blast_radius
        }
    }