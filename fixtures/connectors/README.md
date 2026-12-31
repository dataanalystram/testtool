# Connector fixtures (SYNTHETIC)

Every file here is a **synthetic fixture**: invented values arranged in the response *shape*
documented by the vendor. No file was captured from a live system, and no value refers to a
real organisation, person or account. Tests serve them from a local mock server (wiremock);
no test calls a vendor.

| Directory | Shape documented at |
|---|---|
| `hubspot/` | https://developers.hubspot.com/docs/api-reference/crm-objects-v3/basic/get-crm-v3-objects-objectType, https://developers.hubspot.com/docs/api-reference/legacy/crm/search-the-crm, https://developers.hubspot.com/docs/api-reference/legacy/crm/properties/get-properties, https://developers.hubspot.com/docs/api-reference/legacy/crm/objects/schemas/get-schemas |
| `salesforce/` | https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_query.htm, https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_describeGlobal.htm, https://developer.salesforce.com/docs/atlas.en-us.api.meta/api/sforce_api_calls_describesobjects_describesobjectresult.htm, https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_getdeleted.htm |
| `gainsight/` | https://support.gainsight.com/docs/company-api-documentation, https://support.gainsight.com/docs/data-management-apis-2 |
| `skilljar/` | https://api.skilljar.com/docs/schema.yml (a small synthetic OpenAPI document with the same envelope, security scheme and parameter names; not a copy of the vendor document) |
| `files/` | RFC 4180, RFC 8259, JSON Lines |
