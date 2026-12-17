#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
bot=${RELEASE_APP_BOT_LOGIN:-}
next_snapshot_subject='build(release): start '

fail() { printf '%s\n' "$*" >&2; exit 1; }
api() { gh api -H 'X-GitHub-Api-Version: 2022-11-28' "$@"; }
version() { python3 "$scripts/release_versions.py" "$@"; }

require_app() {
  [[ "$bot" =~ ^[A-Za-z0-9-]+\[bot\]$ ]] || fail 'Configure RELEASE_APP_BOT_LOGIN for the release GitHub App.'
}

require_sha() {
  [[ "$1" =~ ^[a-f0-9]{40}$ ]] || fail 'Expected a full commit SHA.'
}

require_tag() {
  [[ "$1" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail 'Expected a stable vX.Y.Z release tag.'
}

# The variables in this filter belong to jq, not Bash.
# shellcheck disable=SC2016
release_pr_filter='
  .user.login == $bot and .head.repo.full_name == $repo and
  .base.repo.full_name == $repo and .base.ref == "main" and
  (.head.ref | startswith("release/v"))'

find_merged_pr() {
  local merge=$1 subject prs lookup_result delay
  # Only a merge of the generated next-snapshot commit is a release candidate.
  subject=$(git show -s --format=%s "$merge^2" 2>/dev/null) || return 0
  [[ "$subject" == "$next_snapshot_subject"* ]] || return 0
  require_app

  # Retry API failures and delayed associations only for release candidates.
  for delay in 0 2 4 8; do
    if (( delay )); then sleep "$delay"; fi
    if ! prs=$(api --paginate --slurp "repos/$repo/commits/$merge/pulls"); then
      continue
    fi
    lookup_result=$(jq -r --arg repo "$repo" --arg bot "$bot" --arg merge "$merge" "
      [.[][] | select(.merged_at != null and .merge_commit_sha == \$merge)]
      | if length == 0 then \"unindexed\"
        else map(select($release_pr_filter))
        | if length > 1 then error(\"Multiple release PRs match this merge\") else .[0].number // \"ordinary\" end
        end" <<< "$prs") || return 1
    case "$lookup_result" in
      ordinary) return 0 ;;
      unindexed) ;;
      *) printf '%s\n' "$lookup_result"; return 0 ;;
    esac
  done
  fail "Could not identify the merged PR for $merge. Re-run this Release run."
}

find_merged_releases() {
  local before=$1 after=$2 merges merge pr
  require_sha "$before"
  require_sha "$after"
  git merge-base --is-ancestor "$before" "$after" || fail 'Expected a fast-forward push to main.'
  merges=$(git rev-list --first-parent --merges --reverse "$before..$after")
  while IFS= read -r merge; do
    [[ -n "$merge" ]] || continue
    pr=$(find_merged_pr "$merge")
    if [[ -n "$pr" ]]; then
      jq -cn --arg merge "$merge" --argjson pr "$pr" '{merge: $merge, pr: $pr}'
    fi
  done <<< "$merges"
}

verify_candidate() (
  local head=$1 tag=$2 stable base base_snapshot next expected scratch
  local -a parents
  require_sha "$head"
  require_tag "$tag"
  read -r -a parents <<< "$(git rev-list --parents -n 1 "$head")"
  [[ ${#parents[@]} == 2 ]] || fail 'The next-snapshot commit must have one parent.'
  stable=${parents[1]}
  read -r -a parents <<< "$(git rev-list --parents -n 1 "$stable")"
  [[ ${#parents[@]} == 2 ]] || fail 'The stable release commit must have one parent.'
  base=${parents[1]}
  [[ $(git diff --no-ext-diff --name-only "$base" "$stable") == pom.xml &&
     $(git diff --no-ext-diff --name-only "$stable" "$head") == pom.xml ]] || fail 'Both release commits must change only pom.xml.'

  scratch=$(mktemp -d) || fail 'Could not create a directory for the candidate POMs.'
  trap 'rm -rf -- "$scratch"' EXIT
  git show "$base:pom.xml" > "$scratch/base.xml" || fail 'Could not read the base POM.'
  git show "$stable:pom.xml" > "$scratch/stable.xml" || fail 'Could not read the stable POM.'
  git show "$head:pom.xml" > "$scratch/next.xml" || fail 'Could not read the next-snapshot POM.'
  base_snapshot=$(version pom-version "$scratch/base.xml") || fail 'Invalid base POM.'
  next=$(version pom-version "$scratch/next.xml") || fail 'Invalid next-snapshot POM.'
  expected=$(version versions "$base_snapshot" "$next") || fail 'Invalid candidate versions.'
  [[ "${expected%%$'\n'*}" == "${tag#v}" ]] || fail 'The tag does not match the release version from the base POM.'
  version check-bump "$scratch/base.xml" "$scratch/stable.xml" "${tag#v}" || fail 'Invalid stable POM version change.'
  version check-bump "$scratch/stable.xml" "$scratch/next.xml" "$next" || fail 'Invalid next-snapshot POM version change.'
  printf '%s\n' "$stable"
)

test_candidate() (
  local stable scratch
  stable=$(verify_candidate "$1" "$2")
  scratch=$(mktemp -d)
  trap 'git worktree remove --force "$scratch"' EXIT
  git worktree add --detach "$scratch" "$stable"
  printf 'Verifying stable release commit %s\n' "$stable"
  (cd -- "$scratch" && ./mvnw -B verify) || fail "Stable release build failed for $stable."
)

lookup_release() {
  # Unlike REST's lookup by tag, this also finds a draft by its pending tag name.
  local response
  # The variables in the query belong to GraphQL, not Bash.
  # shellcheck disable=SC2016
  response=$(gh api graphql -f owner="${repo%/*}" -f name="${repo#*/}" -f tag="$1" -f query='
    query($owner: String!, $name: String!, $tag: String!) {
      repository(owner: $owner, name: $name) {
        release(tagName: $tag) {
          tag_name: tagName
          draft: isDraft
          prerelease: isPrerelease
          html_url: url
        }
      }
    }') || fail "Could not look up the GitHub Release for $1."
  jq -ce --arg tag "$1" '
    if (has("errors") and .errors != []) or (.data.repository | type) != "object" then
      error("Could not read the GitHub Release for " + $tag)
    else .data.repository
      | if has("release") and .release == null then {}
        elif .release.tag_name == $tag and (.release.draft | type) == "boolean" and
             (.release.prerelease | type) == "boolean" and (.release.html_url | type) == "string"
        then .release
        else error("Unexpected GitHub Release response for " + $tag) end
    end' <<< "$response"
}

remote_tag() {
  git ls-remote origin "refs/tags/$1" "refs/tags/$1^{}"
}

check_existing_release() {
  jq -e --arg tag "$1" '.tag_name == $tag and .draft == false and .prerelease == false' <<< "$2" > /dev/null ||
    fail "The GitHub Release for $1 is a draft, prerelease, or otherwise unexpected. Inspect it before retrying."
}

enable_auto_merge() {
  local number=$1 head=$2 details method
  details=$(gh pr view "$number" --repo "$repo" --json headRefOid,state,autoMergeRequest)
  jq -e --arg head "$head" '.state == "OPEN" and .headRefOid == $head' <<< "$details" > /dev/null ||
    fail "The release PR #$number is no longer open at the validated head."
  method=$(jq -r 'if .autoMergeRequest == null then "unset" else .autoMergeRequest.mergeMethod // "unknown" end' <<< "$details")
  case "$method" in
    unset) gh pr merge "$number" --repo "$repo" --auto --merge --match-head-commit "$head" ;;
    MERGE) printf 'Merge-commit auto-merge is already enabled for PR #%s.\n' "$number" ;;
    *) fail "PR #$number already has a different merge method or unknown auto-merge state." ;;
  esac
}

open_pr() (
  local base=$1 stable_version=$2 next_version=$3 stable_pom=$4 next_pom=$5
  local tag="v$stable_version" branch="release/v$stable_version" settings protection rules staged
  local prs pr count number refs release existing head stable new_pr
  require_app
  require_sha "$base"
  require_tag "$tag"
  settings=$(api "repos/$repo")
  jq -e '.default_branch == "main" and .allow_merge_commit and .allow_auto_merge' <<< "$settings" > /dev/null ||
    fail 'Set main as the default branch and enable Allow merge commits and Allow auto-merge.'
  protection=$(api "repos/$repo/branches/main")
  jq -e '.protected == true' <<< "$protection" > /dev/null || fail 'Protect main before releasing.'
  rules=$(api --paginate "repos/$repo/rules/branches/main" --slurp | jq 'add')
  jq -e 'all(.[]; .type != "required_linear_history" and .type != "merge_queue" and
    (.parameters.allowed_merge_methods // ["merge"] | index("merge") != null))' <<< "$rules" > /dev/null ||
    fail 'The release requires a merge commit; check the merge methods, linear-history and merge queue rules on main.'
  jq -en --argjson branch "$protection" --argjson rules "$rules" '
    ($branch.protection.required_status_checks.contexts // []) +
    [$rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context]
    | index("commitlint") != null and index("Integration Tests") != null' > /dev/null ||
    fail 'Require commitlint and Integration Tests on main before releasing.'

  staged=$(mktemp -d)
  trap 'rm -rf -- "$staged"' EXIT
  git show "$base:pom.xml" > "$staged/base.xml"
  [[ $(version versions "$(version pom-version "$staged/base.xml")" "$next_version") == "$stable_version"$'\n'"$next_version" ]] ||
    fail 'The requested versions do not match the dispatch POM.'
  version check-bump "$staged/base.xml" "$stable_pom" "$stable_version"
  version check-bump "$stable_pom" "$next_pom" "$next_version"

  prs=$(api --paginate --slurp -X GET "repos/$repo/pulls" -f state=all -f base=main -f head="${repo%/*}:$branch")
  pr=$(jq -ce --arg repo "$repo" --arg branch "$branch" '
    [.[][] | select(.head.repo.full_name == $repo and .head.ref == $branch and .base.ref == "main" and .base.repo.full_name == $repo)]' <<< "$prs")
  count=$(jq 'length' <<< "$pr")
  [[ "$count" -le 1 ]] || fail "Multiple same-repository PRs exist for $branch. Inspect them before retrying."
  number=''
  if [[ "$count" == 1 ]]; then
    pr=$(jq -c '.[0]' <<< "$pr")
    jq -e --arg bot "$bot" '.user.login == $bot' <<< "$pr" > /dev/null || fail "The existing PR is not owned by $bot."
    number=$(jq -r '.number' <<< "$pr")
    if [[ $(jq -r '.state' <<< "$pr") != open ]]; then
      if [[ $(jq -r '.merged_at // empty' <<< "$pr") ]]; then
        fail "Release PR #$number is already merged. If publication failed, re-run its automatic Release run."
      fi
      fail "Release PR #$number is closed. Inspect it before retrying."
    fi
  fi

  refs=$(remote_tag "$tag")
  [[ -z "$refs" ]] || fail "$tag already exists before merge. Inspect it before retrying."
  release=$(lookup_release "$tag")
  [[ "$release" == '{}' ]] || fail "The GitHub Release for $tag already exists before merge. Inspect it before retrying."
  existing=$(git ls-remote --refs origin "refs/heads/$branch")
  if [[ -n "$existing" ]]; then
    git fetch --no-tags origin "refs/heads/$branch"
    head=$(git rev-parse FETCH_HEAD)
    if [[ -n "$number" && $(jq -r '.head.sha' <<< "$pr") != "$head" ]]; then
      fail 'The existing PR head does not match the release branch.'
    fi
    stable=$(verify_candidate "$head" "$tag")
    [[ $(git rev-parse "$stable^") == "$base" &&
       $(git hash-object "$stable_pom") == "$(git rev-parse "$stable:pom.xml")" &&
       $(git hash-object "$next_pom") == "$(git rev-parse "$head:pom.xml")" ]] ||
      fail 'The existing commits do not match the release requested by this run. Re-run the original dispatch or inspect the branch.'
  else
    [[ -z "$number" ]] || fail 'Existing release PR has no release branch.'
    git switch --detach "$base"
    git config user.name "$bot"
    git config user.email 'release-bot@users.noreply.github.com'
    cp -- "$stable_pom" pom.xml
    git add -- pom.xml
    git -c commit.gpgsign=false commit -m "build(release): prepare $tag"
    cp -- "$next_pom" pom.xml
    git add -- pom.xml
    git -c commit.gpgsign=false commit -m "$next_snapshot_subject$next_version"
    head=$(git rev-parse HEAD)
    stable=$(verify_candidate "$head" "$tag")
    # An empty lease means create only: even a concurrent fast-forward is refused.
    git push --force-with-lease="refs/heads/$branch:" origin "$head:refs/heads/$branch"
  fi

  if [[ -z "$number" ]]; then
    new_pr=$(api "repos/$repo/pulls" -f base=main -f head="$branch" \
      -f title="build(release): prepare $tag" \
      -f body="Release commit: $stable. Next snapshot: $next_version. Publication starts automatically after this PR merges.")
    number=$(jq -er --arg bot "$bot" --arg head "$head" 'select(.user.login == $bot and .head.sha == $head) | .number' <<< "$new_pr")
  fi
  enable_auto_merge "$number" "$head"
  printf 'Release %s – PR #%s; stable commit %s.\n' "$tag" "$number" "$stable"
)

check_remote_tag() {
  local tag=$1 stable=$2 refs=$3 object contents
  grep -Fxq -- "$stable"$'\t'"refs/tags/$tag^{}" <<< "$refs" ||
    fail "Existing tag $tag is not annotated or does not point to $stable."
  object=$(awk -v ref="refs/tags/$tag" '$2 == ref { print $1 }' <<< "$refs")
  require_sha "$object"
  git fetch --no-tags origin "refs/tags/$tag"
  [[ $(git rev-parse FETCH_HEAD) == "$object" ]] || fail "Tag $tag changed during validation."
  contents=$(git cat-file tag "$object")
  [[ "$contents" == "object $stable"$'\n'"type commit"$'\n'"tag $tag"$'\n'* ]] ||
    fail "Tag $tag does not directly annotate $stable."
  [[ "${contents#*$'\n\n'}" == "Release $tag" ]] ||
    fail "Tag $tag is signed or does not have the expected release annotation."
}

publish() {
  local number=$1 merge=$2 pr head tag stable next refs release current
  local -a parents
  require_app
  [[ "$number" =~ ^[1-9][0-9]*$ ]] || fail 'Expected a PR number.'
  require_sha "$merge"
  pr=$(api "repos/$repo/pulls/$number")
  jq -e --arg repo "$repo" --arg bot "$bot" "select($release_pr_filter)" <<< "$pr" > /dev/null || fail 'This is not a release PR from the configured App.'
  jq -e --arg merge "$merge" '.merged and .merge_commit_sha == $merge and .commits == 2' <<< "$pr" > /dev/null ||
    fail 'The merge event does not match the merged two-commit release PR.'
  head=$(jq -r '.head.sha' <<< "$pr")
  tag=$(jq -r '.head.ref | ltrimstr("release/")' <<< "$pr")
  require_sha "$head"
  read -r -a parents <<< "$(git rev-list --parents -n 1 "$merge")"
  [[ ${#parents[@]} == 3 && ${parents[2]} == "$head" ]] || fail 'The merge does not preserve the release PR head.'
  stable=$(verify_candidate "$head" "$tag")
  git fetch --no-tags origin refs/heads/main
  if ! git merge-base --is-ancestor "$merge" FETCH_HEAD || ! git merge-base --is-ancestor "$stable" "$merge"; then
    fail 'The verified release commit and its merge must be reachable from main.'
  fi
  next=$(git show "$head:pom.xml" | version pom-version -)
  [[ $(git show "$merge:pom.xml" | version pom-version -) == "$next" ]] || fail 'The merge POM does not contain the expected next snapshot.'

  refs=$(remote_tag "$tag")
  release=$(lookup_release "$tag")
  if [[ -z "$refs" ]]; then
    [[ "$release" == '{}' ]] || fail "A GitHub Release for $tag exists without the expected tag. Inspect it before retrying."
    # Only push the new tag, never replace an existing remote ref.
    git -c tag.gpgSign=false -c user.name="$bot" -c user.email='release-bot@users.noreply.github.com' \
      tag -a "$tag" "$stable" -m "Release $tag"
    git push origin "refs/tags/$tag:refs/tags/$tag"
    refs=$(remote_tag "$tag")
  fi
  check_remote_tag "$tag" "$stable" "$refs"
  if [[ "$release" == '{}' ]]; then
    current=$(remote_tag "$tag")
    [[ "$current" == "$refs" ]] || fail "Tag $tag changed before release creation."
    gh release create "$tag" --repo "$repo" --verify-tag --generate-notes --title "Release $tag"
    release=$(lookup_release "$tag")
    current=$(remote_tag "$tag")
    [[ "$current" == "$refs" ]] || fail "Tag $tag changed during release creation."
  fi
  check_existing_release "$tag" "$release"
  printf 'Release %s (%s): %s\n' "$tag" "$stable" "$(jq -r '.html_url' <<< "$release")"
}

case "${1:-}" in
  find-merged-releases) find_merged_releases "$2" "$3" ;;
  verify-candidate) verify_candidate "$2" "$3" ;;
  test-candidate) test_candidate "$2" "$3" ;;
  open-pr) open_pr "$2" "$3" "$4" "$5" "$6" ;;
  publish) publish "$2" "$3" ;;
  *) fail 'Expected find-merged-releases, verify-candidate, test-candidate, open-pr, or publish.' ;;
esac
