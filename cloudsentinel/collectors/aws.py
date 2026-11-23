"""AWS collector - read-only enumeration via boto3."""
from __future__ import annotations
import logging
from typing import Any, Optional

import boto3
from botocore.exceptions import ClientError

from cloudsentinel.collectors.base import BaseCollector
from cloudsentinel.models.snapshot import (
    Snapshot, SnapshotMetadata,
    IAMUser, IAMRole, IAMPolicy,
    S3Bucket, SecurityGroup, SecurityGroupRule,
)

log = logging.getLogger("cloudsentinel.aws")


class AWSCollector(BaseCollector):
    def __init__(
        self,
        regions: Optional[list[str]] = None,
        endpoint_url: Optional[str] = None,
        profile: Optional[str] = None,
    ) -> None:
        self.regions = regions or ["us-east-1"]
        self.endpoint_url = endpoint_url
        self.session = boto3.Session(profile_name=profile)
        self._client_kwargs: dict[str, Any] = {}
        if endpoint_url:
            self._client_kwargs["endpoint_url"] = endpoint_url

    def _iam(self):
        return self.session.client("iam", **self._client_kwargs)

    def _s3(self):
        return self.session.client("s3", **self._client_kwargs)

    def _ec2(self, region: str):
        return self.session.client(
            "ec2", region_name=region, **self._client_kwargs
        )

    def collect(self) -> Snapshot:
        account_id = self._get_account_id()
        log.info(f"Collecting AWS config for account {account_id}")
        meta = SnapshotMetadata(
            account_id=account_id,
            regions=self.regions,
            endpoint=self.endpoint_url,
        )
        return Snapshot(
            metadata=meta,
            iam_users=self._collect_users(),
            iam_roles=self._collect_roles(),
            iam_policies=self._collect_policies(),
            s3_buckets=self._collect_buckets(),
            security_groups=self._collect_security_groups(),
        )

    def _get_account_id(self) -> str:
        try:
            return self._iam().get_user()["User"]["Arn"].split(":")[4]
        except ClientError:
            try:
                return self.session.client(
                    "sts", **self._client_kwargs
                ).get_caller_identity()["Account"]
            except ClientError:
                return "unknown"

    def _collect_users(self) -> list[IAMUser]:
        iam = self._iam()
        users: list[IAMUser] = []
        try:
            paginator = iam.get_paginator("list_users")
            for page in paginator.paginate():
                for u in page["Users"]:
                    name = u["UserName"]
                    users.append(
                        IAMUser(
                            username=name,
                            arn=u["Arn"],
                            user_id=u["UserId"],
                            attached_policies=self._safe_call(
                                lambda: iam.list_attached_user_policies(
                                    UserName=name
                                )["AttachedPolicies"]
                            ) or [],
                            inline_policies=self._safe_call(
                                lambda: iam.list_user_policies(
                                    UserName=name
                                )["PolicyNames"]
                            ) or [],
                            groups=self._safe_call(
                                lambda: [
                                    g["GroupName"]
                                    for g in iam.list_groups_for_user(
                                        UserName=name
                                    )["Groups"]
                                ]
                            ) or [],
                        )
                    )
        except ClientError as e:
            log.warning(f"Failed to list IAM users: {e}")
        return users

    def _collect_roles(self) -> list[IAMRole]:
        iam = self._iam()
        roles: list[IAMRole] = []
        try:
            paginator = iam.get_paginator("list_roles")
            for page in paginator.paginate():
                for r in page["Roles"]:
                    name = r["RoleName"]
                    roles.append(
                        IAMRole(
                            rolename=name,
                            arn=r["Arn"],
                            role_id=r["RoleId"],
                            assume_role_policy=r.get(
                                "AssumeRolePolicyDocument", {}
                            ),
                            attached_policies=self._safe_call(
                                lambda: iam.list_attached_role_policies(
                                    RoleName=name
                                )["AttachedPolicies"]
                            ) or [],
                            inline_policies=self._safe_call(
                                lambda: iam.list_role_policies(
                                    RoleName=name
                                )["PolicyNames"]
                            ) or [],
                        )
                    )
        except ClientError as e:
            log.warning(f"Failed to list IAM roles: {e}")
        return roles

    def _collect_policies(self) -> list[IAMPolicy]:
        iam = self._iam()
        policies: list[IAMPolicy] = []
        try:
            paginator = iam.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                for p in page["Policies"]:
                    policy_doc = None
                    if p.get("DefaultVersionId"):
                        policy_doc = self._safe_call(
                            lambda: iam.get_policy_version(
                                PolicyArn=p["Arn"],
                                VersionId=p["DefaultVersionId"],
                            )["PolicyVersion"]["Document"]
                        )
                    policies.append(
                        IAMPolicy(
                            name=p["PolicyName"],
                            arn=p["Arn"],
                            document=policy_doc or {},
                            attachment_count=p.get("AttachmentCount", 0),
                        )
                    )
        except ClientError as e:
            log.warning(f"Failed to list policies: {e}")
        return policies

    def _collect_buckets(self) -> list[S3Bucket]:
        s3 = self._s3()
        buckets: list[S3Bucket] = []
        try:
            for b in s3.list_buckets().get("Buckets", []):
                name = b["Name"]
                buckets.append(
                    S3Bucket(
                        name=name,
                        creation_date=str(b.get("CreationDate")),
                        public_access_block=self._safe_call(
                            lambda: s3.get_public_access_block(
                                Bucket=name
                            ).get("PublicAccessBlockConfiguration")
                        ),
                        policy=self._safe_call(
                            lambda: s3.get_bucket_policy(
                                Bucket=name
                            ).get("Policy")
                        ),
                        acl=self._safe_call(
                            lambda: s3.get_bucket_acl(Bucket=name)
                        ),
                        encryption=self._safe_call(
                            lambda: s3.get_bucket_encryption(Bucket=name)
                        ),
                        versioning=self._safe_call(
                            lambda: s3.get_bucket_versioning(Bucket=name)
                        ),
                    )
                )
        except ClientError as e:
            log.warning(f"Failed to list S3 buckets: {e}")
        return buckets

    def _collect_security_groups(self) -> list[SecurityGroup]:
        out: list[SecurityGroup] = []
        for region in self.regions:
            ec2 = self._ec2(region)
            try:
                paginator = ec2.get_paginator("describe_security_groups")
                for page in paginator.paginate():
                    for sg in page["SecurityGroups"]:
                        out.append(
                            SecurityGroup(
                                group_id=sg["GroupId"],
                                group_name=sg["GroupName"],
                                vpc_id=sg.get("VpcId"),
                                ingress_rules=[
                                    self._parse_rule(p)
                                    for p in sg.get("IpPermissions", [])
                                ],
                                egress_rules=[
                                    self._parse_rule(p)
                                    for p in sg.get("IpPermissionsEgress", [])
                                ],
                            )
                        )
            except ClientError as e:
                log.warning(
                    f"Failed to list security groups in {region}: {e}"
                )
        return out

    @staticmethod
    def _parse_rule(perm: dict[str, Any]) -> SecurityGroupRule:
        return SecurityGroupRule(
            protocol=perm.get("IpProtocol", "-1"),
            from_port=perm.get("FromPort"),
            to_port=perm.get("ToPort"),
            cidr_blocks=[r["CidrIp"] for r in perm.get("IpRanges", [])],
            ipv6_cidr_blocks=[r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])],
        )

    @staticmethod
    def _safe_call(fn):
        try:
            return fn()
        except ClientError:
            return None