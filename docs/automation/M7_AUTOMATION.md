# M7 Automation (work in progress)

Governed workflow automation for Axiom. Definitions (`axiom.workflow/v1`), a durable
runtime on the existing PostgreSQL job queue and outbox, and `/api/v1/automation` routes.
Every step that changes data runs through the M5 governed executor; there is no new write path.

Status: skeleton. See the PR for progress.
