# Local port map and isolation (owner: INT / INT2)

CI jobs run on isolated runners and need no offsets. Offsets apply when several workstreams run
the compose stack on one machine. `COMPOSE_PROJECT_NAME=axiom-<ws>`; test database
`axiom_<ws>_test`. Base ports: PostgreSQL 5432, Keycloak 8080, axiom-api 8081, web dev server 5173,
Floci AWS 4566, Floci GCP 4588, Floci Azure 4577, Azurite blob/queue 10000/10001.
Each host port = base + offset.

| Workstream | Branch prefix | Offset | PostgreSQL | Keycloak | axiom-api | Compose project | Test DB |
|---|---|---|---|---|---|---|---|
| A Security | hardening/* | +0 | 5432 | 8080 | 8081 | axiom-a | axiom_a_test |
| INT | integration/* | +50 | 5482 | 8130 | 8131 | axiom-int | axiom_int_test |
| B Cloud | cloud/* | +100 | 5532 | 8180 | 8181 | axiom-cloud | axiom_cloud_test |
| C Ontology | ontology/* | +200 | 5632 | 8280 | 8281 | axiom-ontology | axiom_ontology_test |
| D Connectors | connectors/* | +300 | 5732 | 8380 | 8381 | axiom-connectors | axiom_connectors_test |
| J Frontend | frontend/* | +900 | 6332 | 8980 | 8981 | axiom-frontend | axiom_frontend_test |
| **Phase 2** | | | | | | | |
| M10 Data intelligence | m10/* | +1000 | 6432 | 9080 | 9081 | axiom-m10 | axiom_m10_test |
| INT2 Integration | int2/* | +1050 | 6482 | 9130 | 9131 | axiom-int2 | axiom_int2_test |
| M11 Agentic infrastructure | m11/* | +1100 | 6532 | 9180 | 9181 | axiom-m11 | axiom_m11_test |
| M12 Implementation and migration | m12/* | +1200 | 6632 | 9280 | 9281 | axiom-m12 | axiom_m12_test |
| M13 Advanced ontology | m13/* | +1300 | 6732 | 9380 | 9381 | axiom-m13 | axiom_m13_test |
| M14 Frontend | m14/*, frontend/* | +1400 | 6832 | 9480 | 9481 | axiom-m14 | axiom_m14_test |
| M15 Performance | m15/* | +1500 | 6932 | 9580 | 9581 | axiom-m15 | axiom_m15_test |
| M16 Security and compliance | m16/* | +1600 | 7032 | 9680 | 9681 | axiom-m16 | axiom_m16_test |
| M17 Pilot scenarios | m17/* | +1700 | 7132 | 9780 | 9781 | axiom-m17 | axiom_m17_test |

Emulator ports follow the same offset (e.g. M11 Floci AWS = 4566 + 1100 = 5666). Local model
servers for M11 (Ollama default 11434, llama.cpp server default 8080 inside its container) are
bound to 127.0.0.1 only and published at 11434 + offset / 8090 + offset.

Rules: never bind a dev service to 0.0.0.0; never share a test database between workstreams; a
test that needs PostgreSQL/Keycloak/Floci fails (does not skip) when `AXIOM_REQUIRE_INTEGRATION=1`.
