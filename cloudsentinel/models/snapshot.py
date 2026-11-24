"""Pydantic schema for cloud configuration snapshots."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any, Optional
from pydantic import BaseModel, Field


class IAMUser(BaseModel):
    username: str
    arn: str
    user_id: str
    attached_policies: list[dict[str, Any]] = Field(default_factory=list)
    inline_policies: list[dict[str, Any]] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    access_keys: list[dict[str, Any]] = Field(default_factory=list)


class IAMRole(BaseModel):
    rolename: str
    arn: str
    role_id: str
    assume_role_policy: dict[str, Any] = Field(default_factory=dict)
    attached_policies: list[dict[str, Any]] = Field(default_factory=list)
    inline_policies: list[str] = Field(default_factory=list)


class IAMPolicy(BaseModel):
    name: str
    arn: str
    document: dict[str, Any] = Field(default_factory=dict)
    attachment_count: int = 0


class S3Bucket(BaseModel):
    name: str
    creation_date: Optional[str] = None
    public_access_block: Optional[dict[str, Any]] = None
    policy: Optional[dict[str, Any]] = None
    acl: Optional[dict[str, Any]] = None
    encryption: Optional[dict[str, Any]] = None
    versioning: Optional[dict[str, Any]] = None


class SecurityGroupRule(BaseModel):
    protocol: str = "-1"
    from_port: Optional[int] = None
    to_port: Optional[int] = None
    cidr_blocks: list[str] = Field(default_factory=list)
    ipv6_cidr_blocks: list[str] = Field(default_factory=list)


class SecurityGroup(BaseModel):
    group_id: str
    group_name: str
    vpc_id: Optional[str] = None
    ingress_rules: list[SecurityGroupRule] = Field(default_factory=list)
    egress_rules: list[SecurityGroupRule] = Field(default_factory=list)

class ComputeInstance(BaseModel):
    instance_id: str
    instance_type: str
    security_group_ids: list[str] = Field(default_factory=list)
    attached_role_arn: Optional[str] = None

class Database(BaseModel):
    db_identifier: str
    engine: str
    publicly_accessible: bool = False

class SnapshotMetadata(BaseModel):
    account_id: str
    regions: list[str]
    provider: str = "generic" # was "aws"
    collected_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    endpoint: Optional[str] = None
    collector_version: str = "0.1.0"

class AzureStorage(BaseModel):
    name: str
    account_name: str
    public_access: bool = False

class AzureServicePrincipal(BaseModel):
    name: str
    object_id: str
    roles: list[str] = Field(default_factory=list)  # e.g. ["Contributor", "Owner"]

class GCPStorage(BaseModel):
    name: str
    bucket_location: str
    public_access: bool = False

class GCPServiceAccount(BaseModel):
    email: str
    display_name: str
    roles: list[str] = Field(default_factory=list)

class Snapshot(BaseModel):
    metadata: SnapshotMetadata
    iam_users: list[IAMUser] = Field(default_factory=list)
    iam_roles: list[IAMRole] = Field(default_factory=list)
    iam_policies: list[IAMPolicy] = Field(default_factory=list)
    s3_buckets: list[S3Bucket] = Field(default_factory=list)
    security_groups: list[SecurityGroup] = Field(default_factory=list)
    compute_instances: list[ComputeInstance] = Field(default_factory=list)
    databases: list[Database] = Field(default_factory=list)
    #24/11/2026
    azure_storage: list[AzureStorage] = Field(default_factory=list)
    azure_principals: list[AzureServicePrincipal] = Field(default_factory=list)
    gcp_storage: list[GCPStorage] = Field(default_factory=list)
    gcp_service_accounts: list[GCPServiceAccount] = Field(default_factory=list)