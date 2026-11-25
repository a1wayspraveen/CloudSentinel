"""Azure collector - read-only enumeration via Azure SDKs."""
from __future__ import annotations
import logging
from typing import Optional
from cloudsentinel.collectors.base import BaseCollector
from cloudsentinel.models.snapshot import (
    Snapshot, SnapshotMetadata,
    AzureStorage, AzureServicePrincipal,
)

log = logging.getLogger("cloudsentinel.azure")

class AzureCollector(BaseCollector):
    def __init__(
        self,
        subscription_id: str,
        regions: Optional[list[str]] = None,
        endpoint_url: Optional[str] = None,
    ) -> None:
        self.subscription_id = subscription_id
        self.regions = regions or ["eastus"]
        self.endpoint_url = endpoint_url
        
        # In a real environment, you would initialize the Azure SDK here:
        # from azure.identity import DefaultAzureCredential
        # from azure.mgmt.storage import StorageManagementClient
        # self.credential = DefaultAzureCredential()
        # self.storage_client = StorageManagementClient(self.credential, subscription_id)
        log.info(f"Initialized AzureCollector for subscription {self.subscription_id}")

    def collect(self) -> Snapshot:
        log.info(f"Collecting Azure config for subscription {self.subscription_id}")
        
        meta = SnapshotMetadata(
            account_id=self.subscription_id,
            regions=self.regions,
            provider="azure",
            endpoint=self.endpoint_url,
        )

        return Snapshot(
            metadata=meta,
            azure_storage=self._collect_storage(),
            azure_principals=self._collect_service_principals(),
        )

    def _collect_storage(self) -> list[AzureStorage]:
        """Enumerate Azure Blob Storage accounts."""
        storage = []
        
        # SIMULATED SDK CALL:
        # for account in self.storage_client.storage_accounts.list():
        #     for container in self.storage_client.blob_containers.list(account.name):
        #         storage.append(AzureStorage(
        #             name=container.name,
        #             account_name=account.name,
        #             public_access=container.public_access != "None"
        #         ))
        
        storage.append(AzureStorage(
            name="customer-data",
            account_name="prodstorage",
            public_access=True
        ))
        
        return storage

    def _collect_service_principals(self) -> list[AzureServicePrincipal]:
        """Enumerate Azure Service Principals and their roles."""
        principals = []
        
        # SIMULATED SDK CALL:
        # from azure.mgmt.authorization import AuthorizationManagementClient
        # auth_client = AuthorizationManagementClient(self.credential, subscription_id)
        # for sp in auth_client.role_assignments.list():
        #     principals.append(AzureServicePrincipal(...))
        
        principals.append(AzureServicePrincipal(
            name="web-app-sp",
            object_id="sp-1111",
            roles=["Owner"]
        ))
        
        return principals