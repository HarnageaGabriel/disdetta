# ADR 0008: Plan inputs and unmapped-key policy

Status: accepted (2026-10-14)

## Context
`plan` builds a target configuration from the values a user actually set, but those values are not in the chart. Every mapped key can be translated, yet some keys have no verified destination. Silently dropping or guessing those keys would hide migration work and produce a plan that looks complete when it is not.

## Decision
- Input values come from one of two sources ([spec v0.3](../spec/v0.3-plan.md) section 2): `--from-repo` reads the HelmRelease or Argo Application (values files given with `--values` add to it), and `--from-cluster` reads the release Secret, which requires the opt-in `--read-helm-secrets`. An unknown chart version outside every `appliesTo` range is an input error, never a guess.
- Output is `target.yaml`, an `unmapped` list and `checklist.md`, written to the output directory. Nothing is applied; stdout stays data.
- Every user-set key is either mapped into the generated values or listed in `unmapped` with its kind (`manual`, `unmapped`, `handled` for keys the target covers without a value, or `unknown` for keys absent from the catalog) and a reason. No inference fills a gap.
- Exit code 0 when every user-set key is mapped; exit code 4 when unmapped or manual keys remain (a CI signal, not an error); exit code 2 for a usage or input error.
- Secrets are never copied: keys under `auth.*` (except `auth.username` and `auth.database`) and keys whose path contains a denied word such as password, secret or token are never written to `target.yaml`. They appear in `unmapped` under a masked path; a catalogued key is listed as `manual` with a checklist item, an uncatalogued one as `unknown`.

## Consequences
A plan is visibly partial: the coverage line (`mapped N of M user-set keys`) and the unmapped list state what is left for a human. This keeps the tool honest and read-only, at the cost of more manual work for the user on keys without a verified mapping. Adding a mapping is a catalog change with a source, not a code change.