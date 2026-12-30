# OpenTofu apply against EMULATORS ONLY

These root configurations are CI fixtures (Stage B job `tofu-apply-emulators`). Each one applies
the real per-tenant modules under `infrastructure/tofu/` to a local emulator, checks the result
through the emulator's API, then destroys it. Two customer tenants are provisioned side by side
to model BYOC (one GCP project / AWS account-style namespace / Azure resource group + storage
account per customer).

| dir | emulator | module applied | provider guard |
|---|---|---|---|
| `gcp/` | floci-gcp 0.16.0 on `127.0.0.1:4588` | `infrastructure/tofu/gcp-tenant-data` | every `*_custom_endpoint` points at loopback; fake access token |
| `aws/` | Floci AWS 2.7.0 on `127.0.0.1:4566` | `infrastructure/tofu/aws-tenant-storage` | every endpoint loopback; `test`/`test` keys; metadata + STS checks skipped |
| `azure/` | floci-az 0.20.0 with TLS on `localhost:4577` | resource group, storage account/container/queue, Key Vault, identity | `environment = "stack"`, `metadata_host = localhost:4577`; random client secret |

Each config refuses a non-loopback endpoint through a variable validation, so it cannot be
pointed at a real cloud by changing one variable. There is no backend: state stays in the CI
workspace and is discarded.

An emulator apply proves the module is syntactically and semantically accepted by the provider
and the emulator's API. It does NOT prove IAM, org policy, CMEK custody, network isolation or
quota behaviour (docs/EMULATOR_LIMITATIONS.md). Emulator-only toggles are listed in each file.
