# M14 UI inventory

Every interactive control on each real route of `apps/web`, and whether a test drives it. Generated from
the tree that combines PR #32 (`build/m14-feed-tags-api` at `ea8562d`) with PR #31
(`build/m14-frontend-a` at `f01afd3`); both merge cleanly into each other.

## How it was built

- Controls: TypeScript AST scan of each route's source files (`button`, `Button`, `select`, `input`,
  `textarea`, `a`, `Link`, `NavLink`, `TagList`, `MentionInput`, `ObjectPicker`, `DataTable`), with
  the file and line.
- Coverage: a control counts as **e2e** when its test id, accessible name or label is referenced in
  `apps/web/e2e/*.spec.ts` (the suite runs against the production build, real Keycloak and the real
  `axiom-api`); **unit** when referenced in a Vitest file under `apps/web/src` or `packages/ui/src`.
  Three composite controls the string match cannot see through were checked by reading the specs
  (Home `TagList` remove, Home note `MentionInput`, graph focus `ObjectPicker`).
- Class: **real+tested** = driven by the real-API e2e suite; **partial** = real route, but the control
  itself is not driven end to end (unit-only or no test reference). No route in this list is a mock;
  mock-session screens are counted separately and hold no controls of their own.
- Limits: a string match can miss a control driven by role + position, or count one whose name
  appears in a spec for another reason. Treat "no test reference" as a list to review, not proof of
  no coverage.

## Summary

| Route | Controls | e2e on real API (real+tested) | Unit only | No test reference |
|---|---|---|---|---|
| `/ (Home)` | 30 | 13 | 1 | 16 |
| `/outcomes` | 2 | 2 | 0 | 0 |
| `/ontology/studio` | 8 | 6 | 0 | 2 |
| `/ontology/graph` | 13 | 7 | 0 | 6 |
| `/ontology/entities` | 8 | 3 | 0 | 5 |
| `/ontology/path` | 3 | 0 | 0 | 3 |
| `/ontology/evidence/:id` | 0 | 0 | 0 | 0 |
| `/data/catalog` | 10 | 6 | 0 | 4 |
| `/data/glossary` | 3 | 3 | 0 | 0 |
| `/data/lineage` | 6 | 3 | 0 | 3 |
| `/data/access-requests` | 6 | 2 | 0 | 4 |
| `/intelligence/financial` | 7 | 2 | 0 | 5 |
| `/intelligence/risk` | 1 | 0 | 0 | 1 |
| `/agents` | 1 | 1 | 0 | 0 |
| `/automation/approvals` | 11 | 5 | 0 | 6 |
| `/platform/admin (session card only)` | 0 | 0 | 0 | 0 |
| `Shell (every route)` | 16 | 9 | 2 | 5 |
| **Total** | **125** | **62** | **3** | **60** |

Totals: **125 controls**, **62 real+tested**, **63 partial** (3 unit-only, 60 with no test reference).

## Per route

### `/ (Home)` (30 controls: 13 real+tested, 17 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| (unnamed) | `button` | `triage/HomePage.tsx:259` | no | no | partial |
| feed-tag-filter | `select` | `triage/HomePage.tsx:279` | no | no | partial |
| Done | `button` | `triage/HomePage.tsx:335` | yes | no | real+tested |
| Remind | `button` | `triage/HomePage.tsx:338` | yes | no | real+tested |
| Agent | `button` | `triage/HomePage.tsx:341` | yes | yes | real+tested |
| More | `button` | `triage/HomePage.tsx:344` | no | no | partial |
| Back to feed | `Button` | `triage/FeedDetail.tsx:84` | no | no | partial |
| Done E | `Button` | `triage/FeedDetail.tsx:103` | yes | no | real+tested |
| Remind H | `Button` | `triage/FeedDetail.tsx:106` | yes | no | real+tested |
| Agent A | `Button` | `triage/FeedDetail.tsx:109` | yes | yes | real+tested |
| (unnamed) | `TagList` | `triage/FeedDetail.tsx:155` | yes | yes | real+tested |
| tag-input | `input` | `triage/FeedDetail.tsx:160` | yes | yes | real+tested |
| Add | `Button` | `triage/FeedDetail.tsx:175` | no | no | partial |
| note-visibility-select | `select` | `triage/FeedDetail.tsx:209` | yes | yes | real+tested |
| Add a note | `MentionInput` | `triage/FeedDetail.tsx:215` | yes | yes | real+tested |
| : | `button` | `triage/FeedList.tsx:64` | no | no | partial |
| Mark done | `button` | `triage/FeedList.tsx:93` | no | yes | partial |
| Remind me later | `button` | `triage/FeedList.tsx:97` | no | no | partial |
| More actions | `button` | `triage/FeedList.tsx:101` | no | no | partial |
| mention-input | `input` | `triage/MentionInput.tsx:85` | yes | yes | real+tested |
| (unnamed) | `Button` | `triage/MentionInput.tsx:103` | no | no | partial |
| Close agent panel | `Button` | `triage/AgentPanel.tsx:32` | no | no | partial |
| Approvals | `Link` | `triage/AgentPanel.tsx:39` | yes | yes | real+tested |
| , , v | `button` | `triage/AgentPanel.tsx:46` | no | no | partial |
| Open in Approvals to edit parameters | `Link` | `triage/AgentPanel.tsx:56` | no | no | partial |
| Close agent panel | `Button` | `triage/AgentPanel.tsx:80` | no | no | partial |
| (unnamed) | `textarea` | `triage/AgentPanel.tsx:98` | no | no | partial |
| Approve | `Button` | `triage/AgentPanel.tsx:113` | yes | yes | real+tested |
| Request changes | `Button` | `triage/AgentPanel.tsx:116` | no | no | partial |
| Reject | `Button` | `triage/AgentPanel.tsx:119` | no | no | partial |

### `/outcomes` (2 controls: 2 real+tested, 0 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| contract-approve | `Button` | `outcomes/OutcomesView.tsx:223` | yes | no | real+tested |
| outcome-row | `button` | `outcomes/OutcomesView.tsx:271` | yes | no | real+tested |

### `/ontology/studio` (8 controls: 6 real+tested, 2 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| (unnamed) | `button` | `ontology/StudioView.tsx:64` | no | no | partial |
| draft-start | `Button` | `ontology/StudioView.tsx:216` | yes | no | real+tested |
| draft-json | `textarea` | `ontology/StudioView.tsx:225` | yes | no | real+tested |
| draft-save | `Button` | `ontology/StudioView.tsx:227` | yes | no | real+tested |
| publish-start | `Button` | `ontology/StudioView.tsx:265` | yes | no | real+tested |
| publish-confirm | `Button` | `ontology/StudioView.tsx:271` | yes | no | real+tested |
| Cancel | `Button` | `ontology/StudioView.tsx:274` | no | no | partial |
| seed-demo | `Button` | `ontology/StudioView.tsx:306` | yes | no | real+tested |

### `/ontology/graph` (13 controls: 7 real+tested, 6 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| Focus object | `ObjectPicker` | `ontology/GraphExplorer.tsx:122` | yes | no | real+tested |
| One hop up and down Upstream only (links into this object) D | `select` | `ontology/GraphExplorer.tsx:127` | no | no | partial |
| expand-all | `Button` | `ontology/GraphExplorer.tsx:133` | yes | no | real+tested |
| edge-label-mode | `Button` | `ontology/GraphExplorer.tsx:136` | yes | no | real+tested |
| expand-node | `Button` | `ontology/GraphExplorer.tsx:183` | yes | no | real+tested |
| Open in explorer | `Link` | `ontology/GraphExplorer.tsx:186` | no | no | partial |
| Refocus here | `Button` | `ontology/GraphExplorer.tsx:190` | no | no | partial |
| node-row | `button` | `ontology/GraphExplorer.tsx:231` | yes | no | real+tested |
| (unnamed) | `Button` | `ontology/GraphExplorer.tsx:242` | no | no | partial |
| edge-row | `button` | `ontology/GraphExplorer.tsx:260` | yes | no | real+tested |
| … | `Link` | `ontology/GraphExplorer.tsx:322` | no | no | partial |
| (unnamed) | `input` | `ontology/ObjectPicker.tsx:30` | no | no | partial |
| * | `button` | `ontology/ObjectPicker.tsx:35` | yes | yes | real+tested |

### `/ontology/entities` (8 controls: 3 real+tested, 5 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| (unnamed) | `button` | `ontology/ExplorerView.tsx:79` | no | no | partial |
| {expr} | `button` | `ontology/ExplorerView.tsx:82` | no | no | partial |
| explorer-search | `input` | `ontology/ExplorerView.tsx:100` | yes | no | real+tested |
| Type: | `Button` | `ontology/ExplorerView.tsx:105` | yes | no | real+tested |
| Property: . | `Button` | `ontology/ExplorerView.tsx:110` | no | no | partial |
| Clear type filter: | `Button` | `ontology/ExplorerView.tsx:147` | no | no | partial |
| result-row | `button` | `ontology/ExplorerView.tsx:169` | yes | no | real+tested |
| ← Back to results | `Button` | `ontology/ExplorerView.tsx:189` | no | no | partial |

### `/ontology/path` (3 controls: 0 real+tested, 3 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| From | `ObjectPicker` | `ontology/PathView.tsx:48` | no | no | partial |
| To | `ObjectPicker` | `ontology/PathView.tsx:49` | no | no | partial |
| (unnamed) | `Link` | `ontology/PathView.tsx:60` | no | no | partial |

### `/ontology/evidence/:id` (0 controls: 0 real+tested, 0 partial)

Read-only view (no interactive controls of its own).


### `/data/catalog` (10 controls: 6 real+tested, 4 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| catalog-search | `input` | `catalog/CatalogView.tsx:48` | yes | no | real+tested |
| catalog-type | `select` | `catalog/CatalogView.tsx:54` | no | no | partial |
| (unnamed) | `input` | `catalog/CatalogView.tsx:63` | no | no | partial |
| asset-row | `button` | `catalog/CatalogView.tsx:81` | yes | no | real+tested |
| asset-term | `Link` | `catalog/CatalogView.tsx:150` | yes | no | real+tested |
| open-lineage | `Link` | `catalog/CatalogView.tsx:168` | no | no | partial |
| My access requests | `Link` | `catalog/CatalogView.tsx:171` | no | no | partial |
| request-reason | `textarea` | `catalog/CatalogView.tsx:185` | yes | no | real+tested |
| request-access | `Button` | `catalog/CatalogView.tsx:187` | yes | no | real+tested |
| access requests | `Link` | `catalog/CatalogView.tsx:194` | yes | no | real+tested |

### `/data/glossary` (3 controls: 3 real+tested, 0 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| Data Catalog | `Link` | `catalog/GlossaryView.tsx:31` | yes | yes | real+tested |
| glossary-term | `button` | `catalog/GlossaryView.tsx:56` | yes | no | real+tested |
| term-asset | `Link` | `catalog/GlossaryView.tsx:95` | yes | no | real+tested |

### `/data/lineage` (6 controls: 3 real+tested, 3 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| lineage-expand-all | `Button` | `catalog/LineageView.tsx:118` | yes | no | real+tested |
| lineage-expand-node | `Button` | `catalog/LineageView.tsx:192` | no | no | partial |
| Open in catalog | `Link` | `catalog/LineageView.tsx:195` | no | no | partial |
| lineage-node-row | `button` | `catalog/LineageView.tsx:217` | yes | no | real+tested |
| (unnamed) | `Button` | `catalog/LineageView.tsx:228` | no | no | partial |
| lineage-edge-row | `button` | `catalog/LineageView.tsx:246` | yes | no | real+tested |

### `/data/access-requests` (6 controls: 2 real+tested, 4 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| All Pending Approved Denied Cancelled | `select` | `catalog/AccessRequestsView.tsx:40` | no | no | partial |
| Find an asset to request | `Link` | `catalog/AccessRequestsView.tsx:47` | no | no | partial |
| request-asset | `Link` | `catalog/AccessRequestsView.tsx:63` | no | no | partial |
| request-cancel | `Button` | `catalog/AccessRequestsView.tsx:87` | yes | no | real+tested |
| Approve | `Button` | `catalog/AccessRequestsView.tsx:92` | yes | yes | real+tested |
| Deny | `Button` | `catalog/AccessRequestsView.tsx:95` | no | no | partial |

### `/intelligence/financial` (7 controls: 2 real+tested, 5 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| (unnamed) | `input` | `ontology/ExposureView.tsx:68` | no | no | partial |
| exposure-customer | `Link` | `ontology/ExposureView.tsx:93` | yes | no | real+tested |
| Explore | `Link` | `ontology/ExposureView.tsx:108` | yes | no | real+tested |
| (unnamed) | `Link` | `ontology/ExposureView.tsx:129` | no | no | partial |
| (unnamed) | `Link` | `ontology/ExposureView.tsx:159` | no | no | partial |
| Show path | `Link` | `ontology/ExposureView.tsx:176` | no | no | partial |
| (unnamed) | `Link` | `ontology/ExposureView.tsx:193` | no | no | partial |

### `/intelligence/risk` (1 controls: 0 real+tested, 1 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| renewal-customer | `button` | `intelligence/IntelligenceViews.tsx:389` | no | no | partial |

### `/agents` (1 controls: 1 real+tested, 0 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| agent-row | `button` | `agents/AgentsViews.tsx:80` | yes | no | real+tested |

### `/automation/approvals` (11 controls: 5 real+tested, 6 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| draft-filter | `select` | `agents/AgentsViews.tsx:166` | yes | no | real+tested |
| draft-row | `button` | `agents/AgentsViews.tsx:192` | yes | no | real+tested |
| Back to drafts | `Button` | `agents/AgentsViews.tsx:213` | no | no | partial |
| Agents, kill switches and runs | `Link` | `agents/AgentsViews.tsx:226` | no | no | partial |
| draft-params | `textarea` | `agents/DraftReview.tsx:192` | yes | no | real+tested |
| draft-save | `Button` | `agents/DraftReview.tsx:199` | yes | no | real+tested |
| draft-cancel | `Button` | `agents/DraftReview.tsx:202` | no | no | partial |
| draft-comment | `input` | `agents/DraftReview.tsx:225` | no | no | partial |
| draft-approve | `Button` | `agents/DraftReview.tsx:227` | yes | yes | real+tested |
| draft-request-changes | `Button` | `agents/DraftReview.tsx:230` | no | no | partial |
| draft-reject | `Button` | `agents/DraftReview.tsx:233` | no | no | partial |

### `/platform/admin (session card only)` (0 controls: 0 real+tested, 0 partial)

Read-only view (no interactive controls of its own).


### `Shell (every route)` (16 controls: 9 real+tested, 7 partial)

| Control | Element | Source | e2e (real API) | Unit | Class |
|---|---|---|---|---|---|
| Skip to content | `a` | `shell/AppShell.tsx:59` | no | no | partial |
| {expr} | `Button` | `shell/AppShell.tsx:64` | no | no | partial |
| Axiom | `Link` | `shell/AppShell.tsx:75` | no | yes | partial |
| open-palette | `Button` | `shell/AppShell.tsx:82` | yes | no | real+tested |
| theme-toggle | `Button` | `shell/AppShell.tsx:94` | yes | yes | real+tested |
| Home | `NavLink` | `shell/SideNav.tsx:16` | yes | yes | real+tested |
| , not available yet | `NavLink` | `shell/SideNav.tsx:27` | no | yes | partial |
| Home | `NavLink` | `shell/BottomBar.tsx:10` | yes | yes | real+tested |
| Search | `button` | `shell/BottomBar.tsx:14` | yes | yes | real+tested |
| Approvals | `NavLink` | `shell/BottomBar.tsx:18` | yes | yes | real+tested |
| Session | `NavLink` | `shell/BottomBar.tsx:22` | no | no | partial |
| (unnamed) | `input` | `shell/CommandPalette.tsx:78` | no | no | partial |
| tenant-switcher | `Button` | `shell/TenantSwitcher.tsx:33` | yes | yes | real+tested |
| user-menu | `Button` | `shell/UserMenu.tsx:18` | yes | no | real+tested |
| (unnamed) | `Link` | `shell/Breadcrumbs.tsx:24` | no | no | partial |
| sign-in | `Button` | `pages/LoginPage.tsx:16` | yes | yes | real+tested |

<!-- totals real+tested=62 partial=63 -->

