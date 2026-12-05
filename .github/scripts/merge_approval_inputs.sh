#!/usr/bin/env bash
# Collects what merge_approval.py needs for one pull request, in the current
# directory: pr.json, reviews.json, files.json (changed paths, old and new
# names), permissions.json (the write access of each approver) and
# changes.json (the PR's changes as of each approved commit). Prints the
# login of the author of the PR's final commit. Used by merge-approval.yml.
# Ported unchanged from eeselapp/website's copy (itself from slack's, minus its merged-PR case: slack's
# Terraform apply job re-checks merged PRs, and nothing here does).
#
# Usage: merge_approval_inputs.sh <owner/repo> <pr-number>
# Needs GH_TOKEN. Any failed call exits non-zero, so the caller refuses.
set -euo pipefail

repo="$1"
pr="$2"

gh api "repos/$repo/pulls/$pr" > pr.json
gh api --paginate "repos/$repo/pulls/$pr/reviews" | jq -s 'add // []' > reviews.json

# Old and new names, so moving a file out of a protected path still counts.
gh api --paginate "repos/$repo/pulls/$pr/files" --jq '.[] | .filename, (.previous_filename // empty)' \
  | jq -R . | jq -s . > files.json
# GitHub's files API stops at 3,000 files. Past that we can't see everything,
# so mark the list incomplete and the PR is treated as restricted.
if [ "$(jq -r .changed_files pr.json)" -ge 3000 ]; then
  jq '. + ["<file list truncated>"]' files.json > files.tmp && mv files.tmp files.json
fi

# Permission of everyone who approved. A failed lookup is left out, which
# counts as no write access.
echo '{}' > permissions.json
for login in $(jq -r '.[] | select(.state == "APPROVED") | .user.login // empty' reviews.json | sort -u); do
  if perm=$(gh api "repos/$repo/collaborators/$login/permission" --jq '.role_name // .permission' 2>/dev/null); then
    jq --arg u "$login" --arg p "$perm" '. + {($u): $p}' permissions.json > permissions.tmp && mv permissions.tmp permissions.json
  fi
done

# The PR's changes as of each commit someone approved, and as of the final one,
# so an approval can carry over a merge from main or a rebase that left them
# identical (merge_approval.py, changes_key). Also the same for the chain of
# merges under the final commit (first parent, up to 5 deep), so a merge that
# only brought main in, such as a click on "Update branch", doesn't make
# whoever clicked it the author of the PR (merge_approval.py, content_author).
# The compare base is the PR's base branch (main) as it is now. GitHub diffs
# each commit against its merge base with that, which leaves only the PR's
# changes. Any failed lookup leaves that commit out, which
# never loosens the rule: its approvals don't carry over, and the chain stops.
head=$(jq -r .head.sha pr.json)
older=$(jq -r --arg h "$head" '.[] | select(.state == "APPROVED" and .commit_id != $h) | .commit_id // empty' reviews.json | sort -u)
echo '{}' > changes.json

# Adds one commit to changes.json: its author, parents and the PR's changes as of it.
add_changes() {
  local sha="$1" info
  # Through a file, not an argument: a big diff is past Linux's 128KB per-argument limit.
  if gh api "repos/$repo/compare/$base...$sha" \
        --jq '[.files[]? | {filename, previous_filename, status, sha, changes, patch}]' > compare.json 2>/dev/null &&
     info=$(gh api "repos/$repo/commits/$sha" --jq '{author: (.author.login // ""), parents: [.parents[].sha]}' 2>/dev/null); then
    jq --arg s "$sha" --argjson i "$info" --slurpfile f compare.json '. + {($s): ($i + {files: $f[0]})}' \
      changes.json > changes.tmp && mv changes.tmp changes.json
  fi
}

head_parents=$(gh api "repos/$repo/commits/$head" --jq '.parents | length' 2>/dev/null || echo 0)
if [ -n "$older" ] || [ "$head_parents" -gt 1 ]; then
  base=$(gh api "repos/$repo/git/ref/heads/$(jq -r .base.ref pr.json)" --jq .object.sha 2>/dev/null || true)
  if [ -n "$base" ]; then
    for sha in $head $older; do
      add_changes "$sha"
    done
    sha=$head
    for _ in 1 2 3 4 5; do
      [ "$(jq -r --arg s "$sha" '.[$s].parents // [] | length' changes.json)" -gt 1 ] || break
      sha=$(jq -r --arg s "$sha" '.[$s].parents[0]' changes.json)
      [ "$(jq -r --arg s "$sha" 'has($s)' changes.json)" = true ] || add_changes "$sha"
    done
  fi
fi

gh api "repos/$repo/commits/$head" --jq '.author.login // ""'
