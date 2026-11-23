"""Builds an attack-path graph from a cloud configuration snapshot."""
from __future__ import annotations
import networkx as nx
from cloudsentinel.models.snapshot import Snapshot

def build_graph(snapshot: Snapshot) -> nx.DiGraph:
    """Construct a directed graph connecting public entry points to sensitive resources."""
    G = nx.DiGraph()

    # 1. Add a virtual "Internet" node. This is the ultimate entry point.
    G.add_node("Internet", type="entry_point", label="Public Internet")

    # 2. Add IAM Users
    for user in snapshot.iam_users:
        user_id = f"user:{user.username}"
        G.add_node(user_id, type="identity", label=user.username)
        
        # If the user has admin access, mark them as privileged
        is_admin = any("AdministratorAccess" in p.get("PolicyArn", "") for p in user.attached_policies)
        if is_admin:
            G.nodes[user_id]["privileged"] = True
            G.nodes[user_id]["label"] += " (Admin)"

    # 3. Add S3 Buckets
    for bucket in snapshot.s3_buckets:
        bucket_id = f"s3:{bucket.name}"
        G.add_node(bucket_id, type="storage", label=bucket.name)
        
        # Check if the bucket is public (no Public Access Block configured)
        if bucket.public_access_block is None:
            G.nodes[bucket_id]["public"] = True
            # Connect Internet -> Bucket directly
            G.add_edge("Internet", bucket_id, relation="public_access", risk="CRITICAL")

    # 4. Add Security Groups
    for sg in snapshot.security_groups:
        sg_id = f"sg:{sg.group_name}"
        G.add_node(sg_id, type="network", label=sg.group_name)
        
        # Check if open to the world
        for rule in sg.ingress_rules:
            if "0.0.0.0/0" in rule.cidr_blocks:
                G.nodes[sg_id]["internet_reachable"] = True
                G.add_edge("Internet", sg_id, relation="open_ingress", risk="HIGH")

    # 5. Create connections between resources (simulated IAM access)
    # Link IAM users to storage buckets based on privileges
    for user in snapshot.iam_users:
        user_id = f"user:{user.username}"
        if G.nodes[user_id].get("privileged"):
            for bucket in snapshot.s3_buckets:
                bucket_id = f"s3:{bucket.name}"
                G.add_edge(user_id, bucket_id, relation="iam_access", risk="MEDIUM")

    # 6. Link internet-reachable compute/network to identities 
    # (Simulating: attacker compromises open port, steals admin credentials)
    for sg in snapshot.security_groups:
        sg_id = f"sg:{sg.group_name}"
        if G.nodes[sg_id].get("internet_reachable"):
            for user in snapshot.iam_users:
                user_id = f"user:{user.username}"
                if G.nodes[user_id].get("privileged"):
                    # Attacker connects to open port -> becomes admin user
                    G.add_edge(sg_id, user_id, relation="compromised_credentials", risk="CRITICAL")    

    return G