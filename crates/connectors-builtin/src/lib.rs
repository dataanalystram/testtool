//! Built-in Axiom connectors (milestone M2, directive §8). Every connector is **read-only**:
//! it only issues `GET` requests or `POST` requests that the vendor documents as queries, and
//! its manifest declares `default_mode: read_only` with no supported write operation.
//!
//! Endpoints and response fields are taken only from official vendor documentation; each
//! module cites the pages it relies on. Vendor object and field names, including tenant custom
//! objects (`__c`, `__gc`, `2-…`), are preserved verbatim.
//!
//! | Connector | Module | Manifest |
//! |---|---|---|
//! | Generic REST / OpenAPI 3 | [`openapi`] | `connectors/manifests/openapi.yaml` |
//! | Skilljar (OpenAPI preset) | [`skilljar`] | `connectors/manifests/skilljar.yaml` |
//! | HubSpot CRM v3 | [`hubspot`] | `connectors/manifests/hubspot.yaml` |
//! | Salesforce REST | [`salesforce`] | `connectors/manifests/salesforce.yaml` |
//! | Gainsight | [`gainsight`] | `connectors/manifests/gainsight.yaml` |
//! | PostgreSQL source | [`postgres`] | `connectors/manifests/postgres.yaml` |
//! | CSV / JSON files | [`files`] | `connectors/manifests/files.yaml` |

pub mod common;
pub mod files;
pub mod gainsight;
pub mod hubspot;
pub mod manifests;
pub mod openapi;
pub mod postgres;
pub mod salesforce;
pub mod skilljar;
