# Two BYOC-style tenants (one resource group + storage account + Key Vault + identity each) on
# floci-az with TLS. EMULATOR ONLY. floci-az stores RBAC role assignments, Key Vault network and
# purge settings and storage network rules but enforces none of them (docs/EMULATOR_LIMITATIONS.md).

terraform {
  required_version = ">= 1.13.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.40"
    }
  }
}

variable "metadata_host" {
  type    = string
  default = "localhost:4577"
  validation {
    condition     = can(regex("^(localhost|127\\.0\\.0\\.1):[0-9]+$", var.metadata_host))
    error_message = "Emulator fixtures only run against a loopback metadata host."
  }
}

variable "tenants" {
  type    = set(string)
  default = ["tenanta", "tenantb"]
}

# client_secret comes from ARM_CLIENT_SECRET (random per CI run; floci-az does not check it).
provider "azurerm" {
  features {
    storage {
      data_plane_available = false
    }
    key_vault {
      purge_soft_delete_on_destroy = true
    }
  }
  use_cli         = false
  environment     = "stack"
  metadata_host   = var.metadata_host
  subscription_id = "00000000-0000-0000-0000-000000000001"
  tenant_id       = "00000000-0000-0000-0000-000000000002"
  client_id       = "11111111-1111-1111-1111-111111111111"
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "tenant" {
  for_each = var.tenants
  name     = "rg-axiom-${each.value}"
  location = "westeurope"
  tags     = { "axiom-tenant" = each.value, "environment" = "ci-emulator" }
}

resource "azurerm_user_assigned_identity" "runtime" {
  for_each            = var.tenants
  name                = "id-axiom-${each.value}-runtime"
  resource_group_name = azurerm_resource_group.tenant[each.value].name
  location            = azurerm_resource_group.tenant[each.value].location
}

resource "azurerm_storage_account" "tenant" {
  #checkov:skip=CKV2_AZURE_1:CMEK for storage is a production module concern; emulator fixture.
  for_each                        = var.tenants
  name                            = "staxiom${each.value}ci"
  resource_group_name             = azurerm_resource_group.tenant[each.value].name
  location                        = azurerm_resource_group.tenant[each.value].location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  public_network_access_enabled   = false

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }

  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = 7
    }
  }
}

resource "azurerm_storage_container" "documents" {
  for_each              = var.tenants
  name                  = "documents"
  storage_account_id    = azurerm_storage_account.tenant[each.value].id
  container_access_type = "private"
}

resource "azurerm_storage_queue" "events" {
  for_each           = var.tenants
  name               = "axiom-events"
  storage_account_id = azurerm_storage_account.tenant[each.value].id
}

resource "azurerm_key_vault" "tenant" {
  for_each                      = var.tenants
  name                          = "kv-axiom-${each.value}-ci"
  resource_group_name           = azurerm_resource_group.tenant[each.value].name
  location                      = azurerm_resource_group.tenant[each.value].location
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "premium"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = false # emulator destroy must purge; production sets true
  soft_delete_retention_days    = 7
  public_network_access_enabled = false # also skips azurerm's data-plane poll on the emulator

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }
}

resource "azurerm_role_assignment" "runtime_secrets" {
  for_each             = var.tenants
  scope                = azurerm_key_vault.tenant[each.value].id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.runtime[each.value].principal_id
}

output "tenants" {
  value = { for t in var.tenants : t => { storage_account = azurerm_storage_account.tenant[t].name, key_vault = azurerm_key_vault.tenant[t].name, identity = azurerm_user_assigned_identity.runtime[t].client_id } }
}
