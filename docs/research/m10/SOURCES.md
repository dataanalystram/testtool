# M10 data intelligence: official documentation studied (fetched 1 Jan 2027)

Every vendor behaviour M10 relies on is taken from the vendor's own documentation below. Fixtures
used by the M10 tests are SYNTHETIC: invented values in the documented shapes (see also
`fixtures/connectors/README.md`, which lists the response shapes the M2 connectors parse).

## Salesforce
| Topic | URL | What M10 uses |
|---|---|---|
| sObject Describe | https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_sobject_describe.htm | `GET /services/data/vXX.X/sobjects/{sObject}/describe/` returns fields, URLs and child relationships; supports `If-Modified-Since` (304 when no metadata changed). Discovery snapshots are built from this (via the M2 connector). |
| DescribeSObjectResult / Field | https://developer.salesforce.com/docs/atlas.en-us.api.meta/api/sforce_api_calls_describesobjects_describesobjectresult.htm | field `type` (`reference`, `picklist`, `currency`...), `referenceTo` (lookup targets), `custom` flag, `__c` suffix for custom objects/fields. Relationship discovery proposes lookups from `referenceTo`. |
| Get Deleted | https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_getdeleted.htm | `GET .../sobjects/{sObject}/deleted/?start=&end=`; `deletedRecords[{id, deletedDate}]`, `earliestDateAvailable`, `latestDateCovered`; at most 15 days back, 600,000 ids (`EXCEEDED_ID_LIMIT`). Tombstones -> deletion propagation (soft delete, lineage kept). Because the delete log is purged, reconciliation (count + checksum) is the backstop for deletes older than the window. |
| Change Data Capture | https://developer.salesforce.com/docs/atlas.en-us.change_data_capture.meta/change_data_capture/cdc_intro.htm | change events for create/update/delete/undelete; gap and overflow events exist, so a CDC consumer must still reconcile. M10 keeps a cursor/watermark model that CDC can feed later; CDC subscription itself is not implemented (no streaming client in this milestone). |
| Bulk API 2.0 query | https://developer.salesforce.com/docs/atlas.en-us.api_asynch.meta/api_asynch/queries.htm | `POST /services/data/vXX.X/jobs/query` (API 47.0+), results compressed, PK chunking; no `COUNT()`, no OFFSET/GROUP BY. Recorded as the large-volume path; M10 uses the M2 REST query connector (Bulk client not implemented). |

## HubSpot
| Topic | URL | What M10 uses |
|---|---|---|
| Custom object records | https://developers.hubspot.com/docs/api-reference/crm-schemas-v3/guide | custom objects addressed by `objectTypeId` such as `2-3465404`; records `{id, properties, createdAt, updatedAt, archived}`; `hs_object_id`, `hs_lastmodifieddate`; deleted records go to the recycle bin (restorable 90 days) and surface as `archived`. Object names like `2-3465404` are accepted by the identifier guard. |
| Properties / schemas | https://developers.hubspot.com/docs/api-reference/legacy/crm/properties/get-properties , https://developers.hubspot.com/docs/api-reference/legacy/crm/objects/schemas/get-schemas | property `name`, `type`, `fieldType`, custom (`hubspotDefined=false`); custom object schemas list. Parsed by the M2 HubSpot connector; M10 snapshots the result. |
| Associations v4 | https://developers.hubspot.com/docs/api-reference/crm-associations-v4/guide | associations between records of different objects and within one object; `associationCategory` `HUBSPOT_DEFINED`/`USER_DEFINED`, `associationTypeId` (e.g. 279 contact->company, 280 company->contact, 13/14 parent/child company); labels read from `/crm/associations/.../labels`. Relationship discovery turns described associations into PROPOSED relationships (never auto-approved). |

## Gainsight
| Topic | URL | What M10 uses |
|---|---|---|
| Company API | https://support.gainsight.com/docs/company-api-documentation | Company object in the MDA; `Gsid` (GSID type) is the record id; read `POST /v1/data/objects/query/Company` (max 5000 per call, offset paging); field types String, Number, Currency, Date, Dropdownlist (stored as GSIDs), Email; `ModifiedDate` epoch millis; lookups populate GSID fields (e.g. `Csm`, `Parentcompany`) -> relationship proposals; update keys limited to String/GSID/Number/Email (max 3). Custom fields carry `__gc` (see Data management APIs, https://support.gainsight.com/docs/data-management-apis-2, used by the M2 connector for describe). |
| Relationship API | https://support.gainsight.com/docs/relationship-api-documentation (404 on 1 Jan 2027) | Not fetched: the page has moved. Relationship objects are discovered through the same object describe as any other MDA object; no Relationship-specific behaviour is assumed. |

## PostgreSQL 18
| Topic | URL | What M10 uses |
|---|---|---|
| information_schema.columns | https://www.postgresql.org/docs/18/infoschema-columns.html | `table_schema`, `table_name`, `column_name`, `ordinal_position`, `is_nullable` (YES/NO), `data_type` (`USER-DEFINED` -> `udt_name`), identity/generated columns; only columns the role can access are shown. The M2 PostgreSQL connector describes tables from it; M10 snapshots. |
| pg_constraint | https://www.postgresql.org/docs/18/catalog-pg-constraint.html | `contype` `f` foreign key, `p` primary key; `conkey`/`confkey` column numbers, `confrelid` referenced table. FK columns become `references` in the describe and then relationship proposals. |

## Generic REST
| Topic | URL | What M10 uses |
|---|---|---|
| OpenAPI 3.1.0 | https://spec.openapis.org/oas/v3.1.0.html | document has `paths`/`components`; Schema Object (JSON Schema) `type`, `properties`, `required`, `$ref`; field names are case sensitive. The M2 OpenAPI connector resolves schemas to fields; M10 treats the result like any other describe. |

## What is not claimed
- No live vendor system was called. All discovery in tests runs against synthetic fixtures or an
  in-memory connector whose schemas follow the documented field names and types above.
- Salesforce CDC streaming, Bulk API 2.0 jobs and HubSpot association-record reads are documented
  here but not implemented in M10 (see docs/dataintel/M10.md, Limitations).
