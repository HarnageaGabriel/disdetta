# ADR 0004: Catalog as data with mandatory sources

Status: accepted (2026-10-14)

## Context
Every migration route and every value mapping needs its own justification, and Bitnami charts and target operators change between releases. Routes and mappings must be reviewable and checkable without reading Go code, and a mapping is only useful if it can be traced to public documentation.

## Decision
- Routes live as YAML data in `catalog/routes/<chart>.yaml`, one file per chart, embedded in the binary ([spec v0.3](../spec/v0.3-plan.md) section 1).
- Each file is validated twice: against [schemas/catalog-v1.json](../../schemas/catalog-v1.json) in tests, and by `ParseCatalog` in `internal/plan/catalog.go` at load time.
- Every route, mapping and checklist line carries `source.url`, which must start with `https://`. Mappings also require a `source.verified` date; a mapping without a verified source fails the parser.
- Each catalog file is keyed to a Bitnami chart version range through its top-level `appliesTo` (for example `>=16.0.0 <18.0.0`), so a route applies only to the majors it was checked against.
- Each chart carries a `maturity` label: `verified`, `partial` or `route-only`. Mapping kinds are `rename`, `constant`, `transform`, `manual`, `unmapped` and `handled`; transforms must name a registered pure function.

## Consequences
No mapping ships without a public source and a verification date, so a gap stays visible instead of being filled by guesswork. Catalog changes are data review, not code review. The trade-off is that the catalog drifts from upstream releases and needs periodic re-verification; version ranges and maturity labels make that drift explicit rather than silent.