# Release process

Releases are published by the autorelease system, not by a person. There is no
tag-triggered release workflow: `autorelease-publish.yml` only runs through
`workflow_dispatch` with an admitted action key, exact merged commit, and the
watcher run holding the retained evidence and classified plan. Pushing a version tag by hand
therefore publishes nothing. See [`AUTORELEASE.md`](../AUTORELEASE.md) for the
full contract.

## What the automation does

1. The watcher runs every 12 hours, captures upstream evidence and, when it changes,
   classifies it with fixed rules into one evidence-bound plan that an
   independent admission check accepts or rejects. Every recorded release
   starts the watcher again, so the next due release starts as soon as the
   previous one is recorded instead of at the next scheduled run. A
   twice-daily upstream canary builds every unpublished php-src tag, including
   the next branch's pre-releases, on every platform, so a recipe break shows
   up before the release is announced.
2. For an ordinary stable patch or a rebuild the plan requires no edit and goes
   straight to the publish transaction. A new or retired PHP branch is first
   written deterministically (`support-policy.json`, plus the new branch's
   module list, discovered on every platform), sealed, validated in a clean
   checkout, built for real on every platform when the branch is new, and
   merged through exact-SHA admission.
3. The publish transaction builds every platform, each on its own native runner
   (macOS 26 arm64, Linux x86_64, Linux aarch64) in a separate job with a
   read-only token, verifies the exact module baseline and the platform's
   checks, packages the archive, and, on Linux, runs the distribution smoke
   test. The write-scoped release job checks those bytes against the digests
   each build reported, writes the one `SHA256SUMS` for all three archives, and
   creates the annotated tag and the draft with all four files. Read-only jobs
   install the draft bytes through a temporary release server on each
   platform, a write-scoped job then publishes the unchanged bytes, and
   read-only jobs verify every asset's attestation and fresh public installs
   through `mise-php` on each platform. A failure on any platform publishes
   nothing. The built binary never runs in a job that holds the write token.
4. It advances one legal state at a time, reuses an existing release's assets
   instead of the fresh build, and never overwrites, deletes, or retags a
   published release. The one exception to reuse is an unpublished draft an
   earlier attempt tagged at an older commit of main: the job deletes that
   draft and its tag and releases its own build of the admitted commit.

A first release on a new PHP branch additionally waits for exact-commit
`php_bin_ready` and `mise_ready` records.

## Changing the recipe by hand

A human changes what gets built, never how it gets released:

1. Update `expected-modules/<minor>.txt` only from a reviewed module baseline.
   It lists every module loaded by default: the static binary plus the
   default-on shared extensions.
2. Update the recipe: `stages/s4.txt` for modules compiled into the binary,
   `stages/s4-libs.txt` for the optional libraries that give those modules
   features (add the feature to `scripts/verify-features.php` too),
   `stages/s4-shared.txt` for shared extensions, their default state, and
   the stable release each new extension is pinned to. A pin hosted on GitHub
   also needs its archive's `sha256=` digest (see that file's header).
3. Run `scripts/build.sh <minor> s4` on macOS arm64, Linux x86_64, and Linux
   aarch64 (or dispatch the `Build PHP spike` workflow, which builds all three).
   The function and feature checks and the module gate must pass on each, with a
   macOS 26.0 deployment target on macOS and the glibc 2.17 checks on Linux, for
   the binary and every `.so`.
4. Package each build with `scripts/package.sh`, run
   `scripts/smoke-test-linux.sh` on each Linux archive, and install the macOS
   archive through `mise-php` from a local server to confirm `php --ini` and
   the default extensions.
5. Confirm `scripts/test.sh` and public-language checks pass.
6. Open a pull request with the build log and module diff.

After that merges, the watcher sees which maintained branches have a newest
version built from a different recipe and rebuilds all of them in one run, as
revisions such as `8.4.5-1`, each in its own concurrent publish run. Older
patch versions are never rebuilt: that would make CI time grow with every
published version, and anyone pinned to an older patch already lacks the
branch's later PHP fixes. A rebuild that fails leaves its siblings published;
it is retried by the next watcher run, which admits only the versions still
due. A change to one branch's `expected-modules/<branch>.txt` rebuilds only
that branch; a change to a shared recipe input rebuilds the newest version of
every maintained branch. Each release records the identity of the recipe it
was built from in its notes, and a branch's newest version is rebuilt when its
newest revision records a different identity or none. The watcher selects the
versions and revisions deterministically, the classifier confirms them as one
`recipe_rebuild` plan, and admission accepts only that exact set, so a revision
is never chosen by hand. See "Recipe rebuilds" in
[`AUTORELEASE.md`](../AUTORELEASE.md).

Never upload a locally built replacement over an existing release asset. A
changed recipe or artifact requires a new rebuild revision.
