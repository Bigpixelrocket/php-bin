# Repository settings

The plan executor installs these settings with
`scripts/configure-github-autorelease` and verifies them with
`scripts/snapshot-github-admin-state`. Snapshots contain secret names, never
secret values.

Required repository state:

- Protect `main` with the `protect_main` repository ruleset: require a pull
  request (squash merges only, CODEOWNER review, review-thread resolution),
  require the status checks below on an up-to-date branch, require linear
  history, and block force pushes and branch deletion. Repository
  administrators are bypass actors in `pull_request` mode only: the solo
  owner can merge a pull request past a failing rule but can never push,
  force-push, or delete `main` directly. Classic branch protection (and its
  `enforce_admins` toggle) is retired; the configure script removes it.
- Require the `Script checks` status check. The configure command takes one
  `--required-check` per check and refuses to drop a check the ruleset
  already requires unless `--drop-required-check` names it.
- Require the base-controlled `Protected controls` status check. It passes
  automatically for unprotected generated paths and for owner-authored pull
  requests (a solo owner cannot approve their own PR, so an owner review
  requirement was unsatisfiable there); any other author touching a path in
  `autorelease/protected-paths.json` requires an exact-head `loadinglucian`
  approval.
  The sole deterministic exception is `autorelease-state/last-evidence.json`:
  a same-repository `github-actions[bot]` PR may pass only when it is a direct
  child of the current base, is tied to the still-running protected watcher,
  changes exactly that file, and the record has the reviewed healthy-capture
  shape. The exact file must also have a GitHub OIDC/Sigstore attestation from
  the protected watcher workflow, bound to its source commit and run-specific
  predicate. No other workflow or runtime job can mint that identity, invoke
  this exception, or edit that state.
- Create the `allow_protected_controls` Actions policy. GitHub blocks
  `pull_request_target` in public repositories by default, which stops
  `Protected controls` with a startup failure on every pull request that does
  not dispatch it. The policy covers only
  `.github/workflows/protected-controls.yml` and allows only
  `pull_request_target` and `workflow_dispatch`. Keep that trigger: under
  `pull_request` a pull request would run its own copy of the gate. The
  workflow stays safe under it because it checks out only the base commit,
  reads the pull request through the API, holds a read-only token, and uses no
  secrets.
- Bind the required checks to the GitHub Actions app, preventing another app
  from satisfying the same context name.
- Enable squash merge, auto-merge, update branch, and automatic head-branch
  deletion; disable merge commits and rebase merge.
- Keep the default Actions token read-only while enabling automation PR
  creation. Capture and classification jobs declare read scopes; only
  downstream jobs explicitly declare the write scopes they require.
- Enable the organization setting that permits Actions to create pull requests;
  runtime workflows do not submit approving reviews. Protected-control approval
  remains owner-only except for the deterministic evidence-state proof above.
- Because GitHub suppresses ordinary PR events created by `GITHUB_TOKEN`, each
  deterministic PR coordinator explicitly dispatches `ci.yml` and
  `protected-controls.yml` at the exact PR branch through
  `scripts/dispatch-pr-checks`. It waits for every status check the rules on
  `main` require (read from the branch rules API at run time, plus the checks
  the caller names), accepts only newly created successful validator runs for
  that head SHA, and only then publishes the Actions-owned check evidence plus
  PR-visible commit statuses with the exact validator URLs. A required check
  that fails or never runs stops the merge.
- Allow GitHub-owned Actions plus only `jdx/mise-action`, and require every
  Action reference to use a full commit SHA.
- Create the protected `php-autorelease-publish` environment, limited to
  protected branches, and disable administrator bypass.
- Enable GitHub Pages with the GitHub Actions source (`build_type: workflow`),
  never a branch. The watcher's `Publish branch status` job deploys
  `status.json` and `index.html` to
  `https://bigpixelrocket.github.io/php-bin/`. Pages creates the
  `github-pages` environment; pin it like the publish environment (protected
  branches only, no administrator bypass) by passing it as an `--environment`.
- Enable Dependabot security updates, provider-pattern secret scanning, and
  secret-scanning push protection. Request validity checks and non-provider
  patterns as well; GitHub may retain those two as disabled until the
  organization has GitHub Secret Protection.
- Enable GitHub immutable releases so future published tags and assets cannot
  be moved, replaced, or deleted.
- Set `AUTORELEASE_OWNER=loadinglucian`.
- Keep the `autorelease` and `attention-required` labels.

CODEOWNERS covers the classifier, admission, workflows, policy invariants,
authority controls, and release code. Deterministic event/state records and
admitted lifecycle paths are deliberately outside CODEOWNERS so their exact-SHA
PRs can merge. Runtime sealing rejects protected controls before a branch or PR
is created. Initial and later protected-control changes require an explicit
reviewed PR.

The normal verification commands are:

```bash
./scripts/snapshot-github-admin-state \
  --repo bigpixelrocket/php-bin \
  --output docs/admin-state/php-bin-after.json

./scripts/configure-github-autorelease \
  --repo bigpixelrocket/php-bin \
  --owner loadinglucian \
  --required-check "Script checks" \
  --environment php-autorelease-publish \
  --environment github-pages
```
