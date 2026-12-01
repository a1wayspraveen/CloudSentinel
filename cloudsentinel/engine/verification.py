"""Attack Path Regression Testing engine.
Compares two snapshots to verify that remediation actually worked.
"""
import networkx as nx
from cloudsentinel.models.snapshot import Snapshot
from cloudsentinel.engine.graph_builder import build_graph
from cloudsentinel.engine.scoring import score_path

def get_critical_paths(snapshot: Snapshot) -> list[dict]:
    """Build a graph from a snapshot and return all CRITICAL (Score 75+) paths."""
    G = build_graph(snapshot)
    critical_paths = []
    
    targets = [n for n in G.nodes if G.nodes[n].get("type") in ["storage", "database"]]
    
    for target in targets:
        try:
            paths = nx.all_simple_paths(G, source="Internet", target=target)
            for path in paths:
                risk = score_path(path, G)
                if risk["score"] >= 75:
                    critical_paths.append({
                        "path_str": " -> ".join(path),
                        "target": target,
                        "score": risk["score"],
                    })
        except nx.NetworkXNoPath:
            continue
            
    return critical_paths

def verify_remediation(before: Snapshot, after: Snapshot) -> dict:
    """Compare two snapshots and produce a regression report."""
    before_paths = get_critical_paths(before)
    after_paths = get_critical_paths(after)
    
    # Extract just the path strings to compare them
    before_set = {p["path_str"] for p in before_paths}
    after_set = {p["path_str"] for p in after_paths}
    
    resolved = before_set - after_set
    introduced = after_set - before_set
    still_present = before_set & after_set
    
    # Calculate highest score
    max_before = max([p["score"] for p in before_paths], default=0)
    max_after = max([p["score"] for p in after_paths], default=0)
    
    return {
        "before_count": len(before_paths),
        "after_count": len(after_paths),
        "max_score_before": max_before,
        "max_score_after": max_after,
        "resolved": list(resolved),
        "introduced": list(introduced),
        "still_present": list(still_present),
        "success": len(still_present) == 0 and len(introduced) == 0,
    }