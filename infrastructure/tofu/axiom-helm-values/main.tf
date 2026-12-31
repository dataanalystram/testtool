# Axiom - deploy stack outputs -> Helm values (M8). PROVIDER-FREE: no resources, no cloud calls.
#
# Turns the outputs of a deploy stack (gcp-sandbox-deploy `tenants`, or the same shape from the
# emulator fixture tests/tofu-emulators/gcp) plus release inputs into the values file for
# deployment/helm/axiom. `tofu apply` here only evaluates locals and writes outputs, so CI applies
# it with no credentials. Secret VALUES never pass through: only secret-manager entry NAMES.
#
#   tofu -chdir=infrastructure/tofu/axiom-helm-values apply -auto-approve -var-file=release.tfvars.json
#   tofu -chdir=infrastructure/tofu/axiom-helm-values output -raw helm_values_yaml > values-release.yaml

terraform {
  required_version = ">= 1.13.0"
}

variable "profile" {
  description = "AXIOM_PROFILE for the release (staging-gcp, production-gcp, byoc-gcp)."
  type        = string
  validation {
    condition     = contains(["staging-gcp", "production-gcp", "byoc-gcp"], var.profile)
    error_message = "Only GCP staging/production/BYOC profiles are wired from this stack."
  }
}

variable "deployment_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9_-]{1,63}$", var.deployment_id))
    error_message = "deployment_id must be lowercase [a-z0-9_-]{1,63}."
  }
}

variable "isolation" {
  type    = string
  default = "pooled"
  validation {
    condition     = contains(["pooled", "silo", "byoc"], var.isolation)
    error_message = "isolation must be pooled, silo or byoc."
  }
}

variable "silo_tenant" {
  description = "Tenant UUID for isolation=silo."
  type        = string
  default     = ""
}

variable "images" {
  description = "Images pinned by digest: { server = { repository, digest }, worker = {...}, web = {...} }."
  type        = map(object({ repository = string, digest = string }))
  validation {
    condition     = alltrue([for k in ["server", "worker", "web"] : contains(keys(var.images), k)]) && alltrue([for i in values(var.images) : can(regex("^sha256:[a-f0-9]{64}$", i.digest))])
    error_message = "images must define server, worker and web, each pinned by a sha256 digest."
  }
}

variable "oidc_issuer" {
  type = string
  validation {
    condition     = startswith(var.oidc_issuer, "https://")
    error_message = "oidc_issuer must be https."
  }
}

variable "gcp_project" {
  type = string
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "runtime_service_account" {
  description = "GKE Workload Identity: the Google service account the Kubernetes service account impersonates."
  type        = string
  default     = ""
}

variable "tenants" {
  description = "Deploy-stack output `tenants`: map of tenant slug -> { bucket, kms_key, topic, ... }."
  type        = map(map(string))
}

variable "outbox_tenant" {
  description = "Tenant whose Pub/Sub topic the outbox relay publishes to (silo/BYOC: the one tenant). Empty disables the relay."
  type        = string
  default     = ""
}

variable "worker_tenants" {
  description = "Tenant UUIDs served by the worker (operator tenant registry)."
  type        = list(string)
  default     = []
}

variable "secret_store" {
  description = "External Secrets Operator ClusterSecretStore backed by the cloud secret manager."
  type        = string
}

variable "runtime_secret_k8s_name" {
  description = "Name of the Kubernetes Secret the External Secrets Operator writes (a name, never a value)."
  type        = string
  default     = "axiom-runtime"
}

variable "secret_names" {
  description = "Secret-manager entry NAMES (never values): database_url, relay_database_url, migrator_database_url, binding_key."
  type        = map(string)
  validation {
    condition     = alltrue([for k in ["database_url", "relay_database_url", "migrator_database_url", "binding_key"] : contains(keys(var.secret_names), k)])
    error_message = "secret_names must name database_url, relay_database_url, migrator_database_url and binding_key."
  }
}

variable "database_cidr" {
  description = "Private IP/CIDR of the database (Cloud SQL private IP) for the egress NetworkPolicy."
  type        = string
}

variable "identity_provider_cidrs" {
  type    = list(string)
  default = []
}

variable "google_apis_cidr" {
  description = "restricted.googleapis.com VIP (matches gcp-sandbox-deploy firewall)."
  type        = string
  default     = "199.36.153.4/30"
}

variable "ingress" {
  type    = object({ enabled = bool, host = string, class_name = string, tls_secret_name = string })
  default = { enabled = false, host = "", class_name = "", tls_secret_name = "" }
  validation {
    condition     = !var.ingress.enabled || var.ingress.tls_secret_name != ""
    error_message = "TLS is mandatory when the ingress is enabled."
  }
}

locals {
  outbox_topic = var.outbox_tenant == "" ? "" : lookup(var.tenants[var.outbox_tenant], "topic", "")
  # projects/<p>/topics/<name> -> <name>
  outbox_queue = local.outbox_topic == "" ? "" : element(split("/", local.outbox_topic), length(split("/", local.outbox_topic)) - 1)
  values = {
    profile      = var.profile
    deploymentId = var.deployment_id
    isolation    = var.isolation
    siloTenant   = var.silo_tenant
    image        = { for k, v in var.images : k => { repository = v.repository, digest = v.digest } }
    config = {
      oidcIssuer    = var.oidc_issuer
      cloudRegion   = var.region
      telemetryMode = startswith(var.profile, "byoc-") ? "restricted" : ""
    }
    secrets = {
      existingSecret = var.runtime_secret_k8s_name
      externalSecret = {
        enabled        = true
        secretStoreRef = { kind = "ClusterSecretStore", name = var.secret_store }
        remoteRefs = {
          databaseUrl         = var.secret_names["database_url"]
          relayDatabaseUrl    = var.secret_names["relay_database_url"]
          migratorDatabaseUrl = var.secret_names["migrator_database_url"]
          bindingKey          = var.secret_names["binding_key"]
        }
      }
    }
    serviceAccount = {
      name        = "axiom"
      annotations = var.runtime_service_account == "" ? {} : { "iam.gke.io/gcp-service-account" = var.runtime_service_account }
    }
    worker = {
      outbox  = { enabled = local.outbox_queue != "", queue = local.outbox_queue, gcpProject = var.gcp_project }
      tenants = join(",", var.worker_tenants)
    }
    ingress = {
      enabled       = var.ingress.enabled
      host          = var.ingress.host
      className     = var.ingress.class_name
      tlsSecretName = var.ingress.tls_secret_name
    }
    networkPolicy = {
      database         = [{ cidr = var.database_cidr, port = 5432 }]
      identityProvider = [for c in var.identity_provider_cidrs : { cidr = c, port = 443 }]
      cloudApis        = [{ cidr = var.google_apis_cidr, port = 443 }]
    }
  }
}

output "helm_values_yaml" {
  description = "Values file for deployment/helm/axiom (no secret values)."
  value       = yamlencode(local.values)
}

output "outbox_queue" {
  value = local.outbox_queue
}
