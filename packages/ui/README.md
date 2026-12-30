# @axiom/ui

Accessible primitives for the Axiom console. See `docs/adr/ADR-007-FRONTEND-COMPONENT-ARCHITECTURE.md` (draft).

- Radix primitives only where they do not inject inline `<style>` (CSP `style-src 'self'`): DropdownMenu is used non-modal.
- Modals use the native `<dialog>` element (`showModal`) for focus trapping, Escape and inert background without runtime style injection.
- Styling is plain CSS with custom properties (`styles.css`), light and dark themes via `data-theme` on `<html>`.
- No component renders fabricated data. `BackendPending` and `MockBanner` exist so screens state honestly what is and is not connected.
