"""Builds an attack-path graph from a cloud configuration snapshot."""
from __future__ import annotations
import networkx as nx
import json
import copy
from cloudsentinel.models.snapshot import Snapshot
from cloudsentinel.engine.iam_evaluator import can_identity_access

def build_graph(snapshot: Snapshot) -> nx.DiGraph:
    """Construct a directed graph connecting public entry points to sensitive resources."""
    G = nx.DiGraph()

    # 1. Internet Node
    G.add_node("Internet", type="entry_point", label="Public Internet")

    # 2. IAM Users
    for user in snapshot.iam_users:
        user_id = f"user:{user.username}"
        G.add_node(user_id, type="identity", label=user.username)
        is_admin = any("AdministratorAccess" in p.get("PolicyArn", "") for p in user.attached_policies)
        if is_admin:
            G.nodes[user_id]["privileged"] = True
            G.nodes[user_id]["label"] += " (Admin)"

    # 3. S3 Buckets
    for bucket in snapshot.s3_buckets:
        bucket_id = f"s3:{bucket.name}"
        G.add_node(bucket_id, type="storage", label=bucket.name)
        if bucket.public_access_block is None:
            G.nodes[bucket_id]["public"] = True
            G.add_edge("Internet", bucket_id, relation="public_access", risk="CRITICAL")

    # 4. Security Groups
    for sg in snapshot.security_groups:
        sg_id = f"sg:{sg.group_name}"
        G.add_node(sg_id, type="network", label=sg.group_name)
        for rule in sg.ingress_rules:
            if "0.0.0.0/0" in rule.cidr_blocks:
                G.nodes[sg_id]["internet_reachable"] = True
                G.add_edge("Internet", sg_id, relation="open_ingress", risk="HIGH")

    # 5. Link IAM Users to S3 (Using the new Evaluator)
    for user in snapshot.iam_users:
        user_id = f"user:{user.username}"
        all_policies = user.attached_policies + [
            {"document": json.loads(p) if isinstance(p, str) else p} 
            for p in user.inline_policies
        ]
        for bucket in snapshot.s3_buckets:
            bucket_arn = f"arn:aws:s3:::{bucket.name}/*"
            
            # Use the real evaluator
            result = can_identity_access(all_policies, "s3:GetObject", bucket_arn)
            if result["allowed"]:
                G.add_edge(user_id, f"s3:{bucket.name}", relation="iam_access", risk="MEDIUM", confidence=result["confidence"])
        
    # 6. Link Internet-reachable SGs to Admin Users
    for sg in snapshot.security_groups:
        sg_id = f"sg:{sg.group_name}"
        if G.nodes[sg_id].get("internet_reachable"):
            for user in snapshot.iam_users:
                user_id = f"user:{user.username}"
                if G.nodes[user_id].get("privileged"):
                    G.add_edge(sg_id, user_id, relation="compromised_credentials", risk="CRITICAL")    

    # 7. Compute Instances (EC2)
    for instance in snapshot.compute_instances:
        ec2_id = f"ec2:{instance.instance_id}"
        G.add_node(ec2_id, type="compute", label=instance.instance_id)
        
        for sg_id in instance.security_group_ids:
            for sg in snapshot.security_groups:
                if sg.group_id == sg_id:
                    G.add_edge(f"sg:{sg.group_name}", ec2_id, relation="network_to_compute", risk="HIGH")

        if instance.attached_role_arn:
            role_name = instance.attached_role_arn.split("/")[-1]
            role_id = f"role:{role_name}"
            if role_id not in G.nodes:
                G.add_node(role_id, type="identity", label=role_name, privileged=True)
            G.add_edge(ec2_id, role_id, relation="assume_role", risk="CRITICAL")

    # 8. Databases (RDS)
    for db in snapshot.databases:
        db_id = f"db:{db.db_identifier}"
        G.add_node(db_id, type="database", label=db.db_identifier)
        if db.publicly_accessible:
            G.add_edge("Internet", db_id, relation="public_access", risk="CRITICAL")

    # 9. Link IAM Roles to S3 and DBs (Using the new Evaluator)
    for role in snapshot.iam_roles:
        role_id = f"role:{role.rolename}"
        G.add_node(role_id, type="identity", label=role.rolename)
        
        is_admin = any("AdministratorAccess" in p.get("PolicyArn", "") for p in role.attached_policies)
        if is_admin:
            G.nodes[role_id]["privileged"] = True
            G.nodes[role_id]["label"] += " (Admin)"
            for db in snapshot.databases:
                G.add_edge(role_id, f"db:{db.db_identifier}", relation="iam_access", risk="CRITICAL")
            for bucket in snapshot.s3_buckets:
                G.add_edge(role_id, f"s3:{bucket.name}", relation="iam_access", risk="CRITICAL")
        else:
            all_policies = role.attached_policies + [
                {"document": json.loads(p) if isinstance(p, str) else p} 
                for p in role.inline_policies
            ]
            for bucket in snapshot.s3_buckets:
                bucket_arn = f"arn:aws:s3:::{bucket.name}/*"
                
                # Use the real evaluator
                result = can_identity_access(all_policies, "s3:GetObject", bucket_arn)
                if result["allowed"]:
                    G.add_edge(role_id, f"s3:{bucket.name}", relation="iam_access", risk="MEDIUM", confidence=result["confidence"])

    # 10. Azure Storage
    for storage in snapshot.azure_storage:
        az_id = f"azure_blob:{storage.name}"
        G.add_node(az_id, type="storage", label=storage.name)
        if storage.public_access:
            G.add_edge("Internet", az_id, relation="public_access", risk="CRITICAL")

    # 11. Azure Service Principals
    for sp in snapshot.azure_principals:
        sp_id = f"azure_sp:{sp.name}"
        G.add_node(sp_id, type="identity", label=sp.name)
        is_priv = any(r in ["Owner", "Contributor"] for r in sp.roles)
        if is_priv:
            G.nodes[sp_id]["privileged"] = True
            G.nodes[sp_id]["label"] += " (Privileged)"
            for storage in snapshot.azure_storage:
                G.add_edge(sp_id, f"azure_blob:{storage.name}", relation="iam_access", risk="CRITICAL")

    # 12. GCP Storage
    for storage in snapshot.gcp_storage:
        gcs_id = f"gcs:{storage.name}"
        G.add_node(gcs_id, type="storage", label=storage.name)
        if storage.public_access:
            G.add_edge("Internet", gcs_id, relation="public_access", risk="CRITICAL")

    # 13. GCP Service Accounts
    for sa in snapshot.gcp_service_accounts:
        sa_id = f"gcp_sa:{sa.display_name}"
        G.add_node(sa_id, type="identity", label=sa.display_name)
        is_priv = any(r in ["roles/owner", "roles/editor", "roles/storage.admin"] for r in sa.roles)
        if is_priv:
            G.nodes[sa_id]["privileged"] = True
            G.nodes[sa_id]["label"] += " (Privileged)"
            for storage in snapshot.gcp_storage:
                G.add_edge(sa_id, f"gcs:{storage.name}", relation="iam_access", risk="CRITICAL")

    return G

def remediate_snapshot(snapshot: Snapshot) -> Snapshot:
    """Returns a copy of the snapshot with the top vulnerabilities fixed."""
    fixed = copy.deepcopy(snapshot)
    
    for sg in fixed.security_groups:
        for rule in sg.ingress_rules:
            if "0.0.0.0/0" in rule.cidr_blocks:
                rule.cidr_blocks.remove("0.0.0.0/0")
                rule.cidr_blocks.append("10.0.0.0/8")
                
    for bucket in fixed.s3_buckets:
        if bucket.public_access_block is None:
            bucket.public_access_block = {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True
            }
            
    for role in fixed.iam_roles:
        role.attached_policies = [
            p for p in role.attached_policies 
            if "AdministratorAccess" not in p.get("PolicyArn", "")
        ]
        
    return fixed