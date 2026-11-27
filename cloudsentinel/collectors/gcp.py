"""GCP collector - real read-only enumeration via Google Cloud SDKs."""
from __future__ import annotations
import logging
from typing import Optional
from cloudsentinel.collectors.base import BaseCollector
from cloudsentinel.models.snapshot import (
    Snapshot, SnapshotMetadata,
    GCPStorage, GCPServiceAccount,
)

# Real GCP SDK imports
from google.cloud import storage
from google.auth import default
from google.auth.exceptions import DefaultCredentialsError

log = logging.getLogger("cloudsentinel.gcp")

class GCPCollector(BaseCollector):
    def __init__(
        self,
        project_id: Optional[str] = None,
        regions: Optional[list[str]] = None,
    ) -> None:
        self.regions = regions or ["us-central1"]
        
        try:
            # Auto-detect credentials from the environment (GOOGLE_APPLICATION_CREDENTIALS)
            credentials, detected_project = default()
            self.project_id = project_id or detected_project
            if not self.project_id:
                raise ValueError("No GCP project ID provided and none detected.")
                
            self.storage_client = storage.Client(project=self.project_id, credentials=credentials)
            log.info(f"Initialized Real GCPCollector for project {self.project_id}")
        except DefaultCredentialsError:
            log.warning("No GCP credentials found. Scans will be empty.")
            self.project_id = project_id or "unknown"
            self.storage_client = None

    def collect(self) -> Snapshot:
        log.info(f"Collecting real GCP config for project {self.project_id}")
        
        meta = SnapshotMetadata(
            account_id=self.project_id,
            regions=self.regions,
            provider="gcp",
        )

        return Snapshot(
            metadata=meta,
            gcp_storage=self._collect_storage(),
            gcp_service_accounts=self._collect_service_accounts(),
        )

    def _collect_storage(self) -> list[GCPStorage]:
        """Enumerate real GCP Cloud Storage buckets."""
        buckets = []
        if not self.storage_client:
            return buckets
            
        try:
            # Ask GCP for all buckets in the project
            for bucket in self.storage_client.list_buckets():
                # Check IAM policy to see if 'allUsers' (public) has access
                policy = bucket.get_iam_policy(requested_policy_version=3)
                is_public = any(
                    "allUsers" in binding["members"] or "allAuthenticatedUsers" in binding["members"]
                    for binding in policy.bindings
                )
                
                buckets.append(GCPStorage(
                    name=bucket.name,
                    bucket_location=bucket.location or "UNKNOWN",
                    public_access=is_public
                ))
        except Exception as e:
            log.warning(f"Failed to list GCP buckets: {e}")
        return buckets

    def _collect_service_accounts(self) -> list[GCPServiceAccount]:
        """Mocking this for now. Getting real GCP IAM requires google-cloud-iam."""
        return []