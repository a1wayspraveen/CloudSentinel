"""Generates exact fix commands for attack paths."""
from __future__ import annotations
import networkx as nx

def generate_fixes(path: list[str], G: nx.DiGraph) -> list[dict]:
    """Look at the edges in a path and return provider-specific fixes."""
    fixes = []
    
    for i in range(len(path) - 1):
        source = path[i]
        target = path[i + 1]
        edge = G.edges[source, target]
        relation = edge.get("relation")

        # Fix 1: Public Storage (AWS S3 or Azure Blob)
        if relation == "public_access":
            if target.startswith("s3:"):
                bucket_name = target.replace("s3:", "")
                fixes.append({
                    "issue": f"AWS S3 Bucket '{bucket_name}' allows public access.",
                    "cli": f"aws s3api put-public-access-block --bucket {bucket_name} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                    "terraform": f'resource "aws_s3_bucket_public_access_block" "{bucket_name}" {{\n  bucket = aws_s3_bucket.{bucket_name}.id\n  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}}'
                })
            elif target.startswith("azure_blob:"):
                blob_name = target.replace("azure_blob:", "")
                fixes.append({
                    "issue": f"Azure Blob Container '{blob_name}' allows public access.",
                    "cli": f"az storage container set-permission --name {blob_name} --account-name prodstorage --public-access off",
                    "terraform": f'resource "azurerm_storage_container" "{blob_name}" {{\n  name = "{blob_name}"\n  storage_account_name = "prodstorage"\n  container_access_type = "private"\n}}'
                })
            elif target.startswith("gcs:"):
                bucket_name = target.replace("gcs:", "")
                fixes.append({
                    "issue": f"GCP Cloud Storage Bucket '{bucket_name}' allows public access.",
                    "cli": f"gcloud storage buckets update gs://{bucket_name} --no-uniform-bucket-level-access\n# Then remove allUsers and allAuthenticatedUsers from IAM:\ngcloud storage buckets remove-iam-policy-binding gs://{bucket_name} --member=allUsers --role=roles/storage.objectViewer",
                    "terraform": f'resource "google_storage_bucket_iam_binding" "{bucket_name}_public" {{\n  bucket = google_storage_bucket.{bucket_name}.name\n  role   = "roles/storage.objectViewer"\n  members = []\n}}'
                })

        # Fix 2: Open Security Group (0.0.0.0/0)
        if relation == "open_ingress":
            sg_name = target.replace("sg:", "")
            fixes.append({
                "issue": f"Security Group '{sg_name}' allows open ingress from 0.0.0.0/0.",
                "cli": f"aws ec2 revoke-security-group-ingress --group-name {sg_name} --protocol tcp --port 22 --cidr 0.0.0.0/0\n# Then add your VPN CIDR:\n# aws ec2 authorize-security-group-ingress --group-name {sg_name} --protocol tcp --port 22 --cidr 10.0.0.0/8",
                "terraform": f'# Edit your security group resource to restrict the cidr_blocks\n# from ["0.0.0.0/0"] to ["10.0.0.0/8"]'
            })

        # Fix 3: Admin IAM User attached to compute
        if relation == "compromised_credentials":
            user_name = target.replace("user:", "")
            fixes.append({
                "issue": f"IAM User '{user_name}' has AdministratorAccess and can be compromised via attached compute.",
                "cli": f"aws iam detach-user-policy --user-name {user_name} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess\n# Attach a least-privilege policy instead.",
                "terraform": f'# Remove the aws_iam_user_policy_attachment for AdministratorAccess\n# and attach a scoped policy to the user.'
            })

        # Fix 4: Admin Role attached to Compute
        if relation == "assume_role":
            role_name = target.replace("role:", "")
            fixes.append({
                "issue": f"Compute instance has admin role '{role_name}' attached.",
                "cli": f"# Remove the instance profile from the EC2 instance\naws ec2 disassociate-iam-instance-profile --association-id <ASSOCIATION_ID>\n# Or detach the admin policy from the role:\naws iam detach-role-policy --role-name {role_name} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
                "terraform": f"# Change the instance profile attached to the EC2 resource to a least-privilege role."
            })

    return fixes