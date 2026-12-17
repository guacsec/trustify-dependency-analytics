# Backend releases

The **Release** workflow publishes an unsigned annotated Git tag (`vX.Y.Z`) and
a GitHub Release with generated notes. It does not sign build artifacts,
publish to Maven Central, or deploy Trustify Dependency Analytics.

## One-time repository setup

- In **Settings → General → Pull Requests**, enable **Allow merge commits** and
  **Allow auto-merge**. Protect the default branch, `main`, with the normal PR
  approval and required `commitlint` and `Integration Tests` checks. Select
  **GitHub Actions** as the expected source for both checks, not **Any source**.
  Branch protection and rulesets must allow merge commits (no linear history or
  merge queue). A merge commit preserves the exact tested stable SHA and lands
  the next-snapshot bump; squash and rebase can discard or rewrite that SHA. The
  workflow always requests a merge commit. Keep both checks required, but leave
  **Require branches to be up to date before merging** off so unrelated merges
  to `main` don't force a rewrite of the release PR. An administrator must verify
  classic branch protection in Settings; the App has no administrator access.
  The workflow does not change these settings or bypass them.
- Install the [Trustify Release Bot](https://github.com/organizations/guacsec/settings/apps/trustify-release-bot)
  GitHub App on this repository only, with **Contents** and **Pull requests**
  read/write permissions and no bypass for branch or tag rules.
  Normal rules must permit the App to create `release/v*` branches and `v*` tags.
  Protect `v*` tags from updates and deletion, and retain the release branch
  until publication succeeds (exempt it from automatic deletion if enabled).
  Set the repository Actions variables `RELEASE_APP_CLIENT_ID` (the App's client
  ID) and `RELEASE_APP_BOT_LOGIN` (the App's bot login, `trustify-release-bot[bot]`).
- Create the `backend-release` Actions environment with **Selected branches and
  tags** allowing only the `main` branch (no tags). Store the App private key as
  its environment secret `RELEASE_APP_PRIVATE_KEY`, not as a repository secret.
  Do not add a second routine approval on that environment. Only the jobs that
  open the PR or publish the release get App write credentials; Maven never does.

## Start and monitor

With repository write access, open **Actions → Release → Run workflow**, select
`main`, and run it once. For example, `2.1.2-SNAPSHOT` becomes `2.1.2` followed by
`2.1.3-SNAPSHOT`. Leave `next_snapshot` blank for the next patch snapshot, or enter
a higher `X.Y.Z-SNAPSHOT` such as `2.2.0-SNAPSHOT`. The CLI uses the same workflow:

```sh
gh workflow run release.yml --ref main
# Or, instead, with an override:
gh workflow run release.yml --ref main -f next_snapshot=2.2.0-SNAPSHOT
```

The dispatch log reports the `release/vX.Y.Z` PR and its stable commit. Follow the
PR's checks and approve it through the normal review process. `Integration Tests`
builds both the usual PR checkout and the exact stable commit. Let GitHub
auto-merge with **Create a merge commit**; do not squash, rebase, or edit the
generated branch. No tag or release should exist while the PR is open.

After merge, follow the **Release** run for the push to `main`
(`gh run list --workflow release.yml --event push`, then `gh run watch RUN_ID`).
The workflow checks the merges added to `main` by that push and finds their
release PRs before starting publication. Each publish job uses the matching
merge SHA, even if the push includes later commits. Publication runs on `main`
so the `backend-release` environment does not need to allow PR refs. The job
reports the tag, stable SHA, and release URL. The tag points to the first PR
commit, not the next-snapshot commit or the tip of `main`.

## Recover safely

- If preparation or PR creation fails, fix the cause and re-run the **original
  dispatch**. It reuses a matching branch or open PR. If the PR is already merged,
  use its automatic run instead.
- If GitHub blocks auto-merge because the release branch is behind `main`, ask
  a repository administrator to review the up-to-date requirement. Do not use
  **Update branch** or rebase the generated PR; either can invalidate the
  two-commit release candidate.
- If release PR lookup exhausts its retries or publication fails, fix the cause
  and re-run the **original push-triggered run** (`gh run rerun RUN_ID --failed`).
  A matching tag is kept and a
  missing release is created; a matching published release is left alone. A
  different tag target or unexpected release is a conflict to investigate, not a
  reason to force-push, move a tag, or overwrite a release.
- If the PR merged but there is no **Release** run for the push that included it,
  or the publish job was skipped, ask a repository administrator to check whether
  GitHub delivered the push event and whether the PR, branch protection, bot
  login, and `backend-release` environment meet the requirements above. Do not
  dispatch a new release or tag manually to recover a merged release PR.
- If GitHub rejects the release branch or tag because the older commit contains
  workflow files that no longer exist in that form on a surviving branch, stop
  and ask a repository administrator to review the error and the App's
  permissions. A rerun uses the same commit and won't resolve that rejection
  on its own. Don't work around the error by tagging manually or dispatching a
  new release after the PR has merged.

Before first production use, rehearse in a non-production repository with the
same workflow, protections, and a test App. Verify that a failing stable build
blocks merge. With CI passing and auto-merge enabled, verify that the release PR
stays open until it receives the required approval. After approval, confirm that
GitHub creates a merge commit and that the resulting push run on `main` finds
the release PR by that merge SHA and can access `backend-release`. Check that
the lookup still finds the release if another commit follows it in the same push.
Verify that publication tags the exact stable SHA and leaves the next snapshot
on `main`. Advance `main` again before checkout and verify that checkout and
publication still use the original merge SHA. Close an unmerged PR and merge an
ordinary PR; neither should start the publish job. Include a workflow-file
change on `main` while the release PR is open: GitHub can reject a historical ref
if its workflow files no longer exist on a surviving branch.
Confirm the App can tag the stable SHA with its existing permissions; if not,
resolve that in the rehearsal before going live.
Simulate failure after the tag push and confirm the original run can finish the
release. Confirm that a conflicting tag stops publication and that a draft
release for the intended tag blocks the workflow even if the Git tag does not
exist yet.
