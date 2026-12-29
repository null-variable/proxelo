Use a `feat/<name>`, `fix/<name>`, or `chore/<name>` branch. Group related commits into one PR. Do not open a separate PR for each small change.

## Change

<!-- What problem does this solve? Describe the behavior before and after. -->

Related issue or PR:

## How to verify

<!-- Include commands and results. For console changes, add a screenshot or a short recording. -->

## Compatibility and rollout

<!-- Note configuration, API, snapshot, or Helm changes. Link any required API or proxy PRs and give the upgrade order. -->

## Before merging

<!-- Mark inapplicable development items N/A. The CI/CD requirement always applies. -->

- [ ] I added or updated tests for changed behavior.
- [ ] I reviewed any generated schema, golden snapshots, examples, and documentation affected by this change.
- [ ] All required CI/CD checks, including `validate`, passed on the latest PR commit.

Direct pushes to `main` are forbidden. Merge through this PR only.
