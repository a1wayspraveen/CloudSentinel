"""Unit tests for the CloudSentinel attack path engine."""
import pytest
import networkx as nx
from cloudsentinel.models.snapshot import Snapshot, SnapshotMetadata, SecurityGroup, SecurityGroupRule, IAMUser, S3Bucket, ComputeInstance, IAMRole
from cloudsentinel.engine.graph_builder import build_graph
from cloudsentinel.engine.scoring import score_path

def create_mock_snapshot():
    """Helper to create a deliberately vulnerable snapshot for testing."""
    return Snapshot(
        metadata=SnapshotMetadata(account_id="test-123", regions=["us-east-1"], provider="aws"),
        iam_users=[
            IAMUser(username="test-admin", arn="arn:aws:iam::123:user/test-admin", user_id="AIDA1", attached_policies=[{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}])
        ],
        s3_buckets=[
            S3Bucket(name="vulnerable-bucket", public_access_block=None)
        ],
        security_groups=[
            SecurityGroup(group_id="sg-123", group_name="open-ssh", ingress_rules=[
                SecurityGroupRule(protocol="tcp", from_port=22, to_port=22, cidr_blocks=["0.0.0.0/0"])
            ])
        ],
        compute_instances=[
            ComputeInstance(instance_id="i-123", instance_type="t3.micro", security_group_ids=["sg-123"], attached_role_arn="arn:aws:iam::123:role/AdminEC2Role")
        ],
        iam_roles=[
            IAMRole(rolename="AdminEC2Role", arn="arn:aws:iam::123:role/AdminEC2Role", role_id="AROA1", attached_policies=[{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}])
        ]
    )

def test_graph_builds_successfully():
    """Test that the graph engine doesn't crash and creates the right number of nodes."""
    snap = create_mock_snapshot()
    G = build_graph(snap)
    
    # We should have 7 nodes: Internet, open-ssh SG, test-admin user, bucket, ec2, role, database
    assert G.number_of_nodes() == 7
    assert G.has_node("Internet")
    assert G.has_node("sg:open-ssh")

def test_attack_path_is_found():
    """Test that the engine finds the Internet -> SG -> EC2 -> Role -> Bucket path."""
    snap = create_mock_snapshot()
    G = build_graph(snap)
    
    # Find all paths from Internet to the bucket
    paths = list(nx.all_simple_paths(G, source="Internet", target="s3:vulnerable-bucket"))
    
    # Assert we found exactly 2 paths (Direct, and the long chain)
    assert len(paths) == 2
    
    # Check if the long chain exists
    long_path = ["Internet", "sg:open-ssh", "ec2:i-123", "role:AdminEC2Role", "s3:vulnerable-bucket"]
    assert long_path in paths

def test_risk_scoring_is_accurate():
    """Test that the 100-point scoring engine correctly scores a critical path."""
    snap = create_mock_snapshot()
    G = build_graph(snap)
    
    long_path = ["Internet", "sg:open-ssh", "ec2:i-123", "role:AdminEC2Role", "s3:vulnerable-bucket"]
    risk = score_path(long_path, G)
    
    # The path hits all 4 categories (Exposure, Sensitive, Priv, Multi-hop)
    assert risk["score"] == 100
    assert risk["severity"] == "CRITICAL"
    assert len(risk["mitre"]) > 0