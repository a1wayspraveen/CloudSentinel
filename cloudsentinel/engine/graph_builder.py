"""Builds an attack-path graph from a cloud configuration snapshot."""
from __future__ import annotations
import networkx as nx
import json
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

        # 5. Create real IAM permissions based on policy documents
    def can_access(user_policies, resource_arn):
        """Check if any Allow statement grants access to the target ARN."""
        for policy in user_policies:
            doc = policy.get("document", {})
            statements = doc.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]  # Handle single-statement policies
            
            for stmt in statements:
                if stmt.get("Effect") != "Allow":
                    continue
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                
                # Check if the action is relevant (s3:*, s3:GetObject, etc.)
                has_s3_action = any(a.startswith("s3:") or a == "*" for a in actions)
                if not has_s3_action:
                    continue
                
                resources = stmt.get("Resource", [])
                if isinstance(resources, str):
                    resources = [resources]
                
                # Check if resource matches target ARN or wildcard
                for res in resources:
                    if res == "*" or res == resource_arn or (res.endswith("*") and resource_arn.startswith(res[:-1])):
                        return True
        return False

    for user in snapshot.iam_users:
        user_id = f"user:{user.username}"
        # Gather all the user's policies
        all_policies = user.attached_policies + [
            {"document": json.loads(p) if isinstance(p, str) else p} 
            for p in user.inline_policies
        ]
        for bucket in snapshot.s3_buckets:
            bucket_arn = f"arn:aws:s3:::{bucket.name}/*"
            if can_access(all_policies, bucket_arn):
                G.add_edge(user_id, f"s3:{bucket.name}", relation="iam_access", risk="MEDIUM")
        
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
    # 7. Add Compute Instances (EC2)
    for instance in snapshot.compute_instances:
        ec2_id = f"ec2:{instance.instance_id}"
        G.add_node(ec2_id, type="compute", label=instance.instance_id)
        
        # Connect Security Groups to EC2
        for sg_id in instance.security_group_ids:
            # Find the matching SG in the snapshot to get its real name
            for sg in snapshot.security_groups:
                if sg.group_id == sg_id:
                    G.add_edge(f"sg:{sg.group_name}", ec2_id, relation="network_to_compute", risk="HIGH")

        # Connect EC2 to IAM Role (Instance Profile)
        if instance.attached_role_arn:
            role_name = instance.attached_role_arn.split("/")[-1]
            role_id = f"role:{role_name}"
            # Even if the role doesn't exist yet, create the node so we can link to it
            if role_id not in G.nodes:
                G.add_node(role_id, type="identity", label=role_name, privileged=True)
            G.add_edge(ec2_id, role_id, relation="assume_role", risk="CRITICAL")

    # 8. Add Databases (RDS)
    for db in snapshot.databases:
        db_id = f"db:{db.db_identifier}"
        G.add_node(db_id, type="database", label=db.db_identifier)
        
        if db.publicly_accessible:
            G.add_edge("Internet", db_id, relation="public_access", risk="CRITICAL")

    # 9. Add Roles to Graph and link to Databases/S3
    for role in snapshot.iam_roles:
        role_id = f"role:{role.rolename}"
        G.add_node(role_id, type="identity", label=role.rolename)
        
        # Determine if admin
        is_admin = any("AdministratorAccess" in p.get("PolicyArn", "") for p in role.attached_policies)
        if is_admin:
            G.nodes[role_id]["privileged"] = True
            G.nodes[role_id]["label"] += " (Admin)"
            # Admins can reach all DBs
            for db in snapshot.databases:
                G.add_edge(role_id, f"db:{db.db_identifier}", relation="iam_access", risk="CRITICAL")
            # Admins can reach all S3
            for bucket in snapshot.s3_buckets:
                G.add_edge(role_id, f"s3:{bucket.name}", relation="iam_access", risk="CRITICAL")
        else:
            # Even if not admin, check if their inline/attached policies allow S3 access
            all_policies = role.attached_policies + [
                {"document": json.loads(p) if isinstance(p, str) else p} 
                for p in role.inline_policies
            ]
            for bucket in snapshot.s3_buckets:
                bucket_arn = f"arn:aws:s3:::{bucket.name}/*"
                if can_access(all_policies, bucket_arn):
                    G.add_edge(role_id, f"s3:{bucket.name}", relation="iam_access", risk="MEDIUM")

    # 10. Azure Storage (Blob)
    for storage in snapshot.azure_storage:
        az_id = f"azure_blob:{storage.name}"
        G.add_node(az_id, type="storage", label=storage.name)
        if storage.public_access:
            G.add_edge("Internet", az_id, relation="public_access", risk="CRITICAL")

    # 11. Azure Service Principals
    for sp in snapshot.azure_principals:
        sp_id = f"azure_sp:{sp.name}"
        G.add_node(sp_id, type="identity", label=sp.name)
        
        # Check for privileged roles (Owner, Contributor)
        is_priv = any(r in ["Owner", "Contributor"] for r in sp.roles)
        if is_priv:
            G.nodes[sp_id]["privileged"] = True
            G.nodes[sp_id]["label"] += " (Privileged)"
            
            # Link to storage
            for storage in snapshot.azure_storage:
                az_id = f"azure_blob:{storage.name}"
                G.add_edge(sp_id, az_id, relation="iam_access", risk="CRITICAL")

    # 12. GCP Storage (Cloud Storage)
    for storage in snapshot.gcp_storage:
        gcs_id = f"gcs:{storage.name}"
        G.add_node(gcs_id, type="storage", label=storage.name)
        if storage.public_access:
            G.add_edge("Internet", gcs_id, relation="public_access", risk="CRITICAL")

    # 13. GCP Service Accounts
    for sa in snapshot.gcp_service_accounts:
        sa_id = f"gcp_sa:{sa.display_name}"
        G.add_node(sa_id, type="identity", label=sa.display_name)
        
        # Check for privileged roles (Owner, Editor, storage.admin)
        is_priv = any(
            r in ["roles/owner", "roles/editor", "roles/storage.admin"] 
            for r in sa.roles
        )
        if is_priv:
            G.nodes[sa_id]["privileged"] = True
            G.nodes[sa_id]["label"] += " (Privileged)"
            
            # Link to GCP storage
            for storage in snapshot.gcp_storage:
                gcs_id = f"gcs:{storage.name}"
                G.add_edge(sa_id, gcs_id, relation="iam_access", risk="CRITICAL")

    return G

def remediate_snapshot(snapshot: Snapshot) -> Snapshot:
    """Returns a copy of the snapshot with the top vulnerabilities fixed."""
    import copy
    fixed = copy.deepcopy(snapshot)
    
    # Fix 1: Close all open security groups
    for sg in fixed.security_groups:
        for rule in sg.ingress_rules:
            if "0.0.0.0/0" in rule.cidr_blocks:
                rule.cidr_blocks.remove("0.0.0.0/0")
                rule.cidr_blocks.append("10.0.0.0/8") # Restrict to internal VPN
                
    # Fix 2: Enable Public Access Block on all buckets
    for bucket in fixed.s3_buckets:
        if bucket.public_access_block is None:
            bucket.public_access_block = {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True
            }
            
    # Fix 3: Remove Admin access from EC2 roles
    for role in fixed.iam_roles:
        role.attached_policies = [
            p for p in role.attached_policies 
            if "AdministratorAccess" not in p.get("PolicyArn", "")
        ]
        
    return fixed