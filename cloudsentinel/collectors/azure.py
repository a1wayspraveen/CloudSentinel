"""Azure collector - real read-only enumeration via Azure SDKs."""
from __future__ import annotations
import logging
from typing import Optional
from cloudsentinel.collectors.base import BaseCollector
from cloudsentinel.models.snapshot import (
    Snapshot, SnapshotMetadata,
    AzureStorage, AzureServicePrincipal,
)

# Real Azure SDK imports
from azure.identity import DefaultAzureCredential
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.subscription import SubscriptionClient

log = logging.getLogger("cloudsentinel.azure")

class AzureCollector(BaseCollector):
    def __init__(
        self,
        subscription_id: Optional[str] = None,
        regions: Optional[list[str]] = None,
    ) -> None:
        self.regions = regions or ["eastus"]
        self.credential = DefaultAzureCredential()
        
        # If no subscription ID is provided, try to grab the first one from the account
        if not subscription_id:
            sub_client = SubscriptionClient(self.credential)
            subs = list(sub_client.subscriptions.list())
            if not subs:
                raise ValueError("No Azure subscriptions found for this credential.")
            self.subscription_id = subs[0].subscription_id
            log.info(f"Auto-detected Azure Subscription: {self.subscription_id}")
        else:
            self.subscription_id = subscription_id

        # Initialize the storage client
        self.storage_client = StorageManagementClient(self.credential, self.subscription_id)
        log.info(f"Initialized Real AzureCollector for subscription {self.subscription_id}")

    def collect(self) -> Snapshot:
        log.info(f"Collecting real Azure config for subscription {self.subscription_id}")
        
        meta = SnapshotMetadata(
            account_id=self.subscription_id,
            regions=self.regions,
            provider="azure",
        )

        return Snapshot(
            metadata=meta,
            azure_storage=self._collect_storage(),
            azure_principals=self._collect_service_principals(),
        )

    def _collect_storage(self) -> list[AzureStorage]:
        """Enumerate real Azure Storage accounts and containers."""
        storage = []
        try:
            # Ask Azure for all storage accounts in the subscription
            accounts = self.storage_client.storage_accounts.list()
            for account in accounts:
                # For each account, list the blob containers
                containers = self.storage_client.blob_containers.list(
                    resource_group_name=account.id.split("/")[4],
                    account_name=account.name
                )
                for container in containers:
                    # Check if the container allows public blob access
                    public = container.public_access is not None and container.public_access != "None"
                    storage.append(AzureStorage(
                        name=container.name,
                        account_name=account.name,
                        public_access=public
                    ))
        except Exception as e:
            log.warning(f"Failed to list Azure storage: {e}")
        return storage

    def _collect_service_principals(self) -> list[AzureServicePrincipal]:
        """Mocking this for now. Getting real RBAC requires azure-mgmt-authorization."""
        # (We will add the real Azure RBAC client in Sprint 2)
        return []