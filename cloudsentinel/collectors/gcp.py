"""GCP collector - read-only enumeration via Google Cloud SDKs."""
from __future__ import annotations
import logging
from typing import Any, Optional
from cloudsentinel.collectors.base import BaseCollector
from cloudsentinel.models.snapshot import (
    Snapshot, SnapshotMetadata,
    GCPStorage, GCPServiceAccount,
)

log = logging.getLogger("cloudsentinel.gcp")

class GCPCollector(BaseCollector):
    def __init__(
        self,
        project_id: str,
        regions: Optional[list[str]] = None,
        endpoint_url: Optional[str] = None,
    ) -> None:
        self.project_id = project_id
        self.regions = regions or ["us-central1"]
        self.endpoint_url = endpoint_url
        
        # In a real environment, you would initialize the Google Cloud SDK here:
        # from google.cloud import storage, resourcemanager_v3
        # self.storage_client = storage.Client(project=project_id)
        log.info(f"Initialized GCPCollector for project {self.project_id}")

    def collect(self) -> Snapshot:
        log.info(f"Collecting GCP config for project {self.project_id}")
        
        meta = SnapshotMetadata(
            account_id=self.project_id,
            regions=self.regions,
            provider="gcp",
            endpoint=self.endpoint_url,
        )

        return Snapshot(
            metadata=meta,
            gcp_storage=self._collect_storage(),
            gcp_service_accounts=self._collect_service_accounts(),
        )

    def _collect_storage(self) -> list[GCPStorage]:
        """Enumerate GCP Cloud Storage buckets."""
        buckets = []
        
        # SIMULATED SDK CALL:
        # for bucket in self.storage_client.list_buckets():
        #     buckets.append(GCPStorage(
        #         name=bucket.name,
        #         bucket_location=bucket.location,
        #         public_access=bucket.iam_configuration.uniform_bucket_level_access_enabled is False
        #     ))
        
        # For now, we return the mock data to prove the pipeline works
        buckets.append(GCPStorage(
            name="customer-backups",
            bucket_location="US",
            public_access=True
        ))
        
        return buckets

    def _collect_service_accounts(self) -> list[GCPServiceAccount]:
        """Enumerate GCP Service Accounts."""
        accounts = []
        
        # SIMULATED SDK CALL:
        # from google.cloud import iam_credentials_v1
        # for sa in iam_client.list_service_accounts():
        #     accounts.append(GCPServiceAccount(
        #         email=sa.email,
        #         display_name=sa.display_name,
        #         roles=[] # You would fetch IAM policy bindings here
        #     ))
        
        accounts.append(GCPServiceAccount(
            email="app-sa@project.iam.gserviceaccount.com",
            display_name="app-sa",
            roles=["roles/owner"]
        ))
        
        return accounts