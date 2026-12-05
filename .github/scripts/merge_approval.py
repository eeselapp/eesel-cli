"""The merge-approval rule for pull requests into main.

Ported from eeselapp/eesel-plugins' .github/scripts/merge_approval.py (main, 5 Dec 2026), which came from
eeselapp/website's and eeselapp/slack's. Two tiers:

    founder   the founder paths (FOUNDER_PATHS)   approved by a founder, unless a founder wrote it
    normal    everything else                     approved by anyone else with write access, or by eesel-guardian

A PR takes the strictest tier of anything it touches (a renamed file counts under both names). The founder paths
run code on people's machines outside a release (`install`, piped into a shell straight from main by the README's
curl line), steer Claude Code in this repo (.claude/), or hold this rule (.github/).

A founder's own change merges without an approval, on any path: "founder authors" means the PR's author is a founder
and so is the author of its latest change (content_author), so a founder can't wave through code someone else pushed
last. On a founder path GitHub has to name that author; on a normal path an unnamed one is taken as the founder's,
as on slack. Founders also bypass the ruleset as admins.

What counts (the same as website and slack):
- An approval counts when it is the reviewer's latest review, the reviewer has write access, and they are neither
  the PR's author nor the author of the commit they approved (looking past merges that changed nothing, so
  clicking "Update branch" doesn't make you the author: content_author). It has to be on the PR's final commit, or
  on an older commit whose changes are exactly the final one's (changes_key): merging main in or rebasing doesn't
  undo an approval, any edit to the PR's own changes does.
- eesel-guardian[bot] counts as "anyone else", never as a founder, and never on a change to what steers it.
  Any other app's approval never counts: eesel Engineer sessions hold eesel-engineer[bot], so its approval counting
  would let a session approve its own skill edit.

Used by .github/workflows/merge-approval.yml (a required check on main). Inputs are raw GitHub API responses
saved to files by merge_approval_inputs.sh. Anything missing or unexpected refuses. Stdlib only.
Tests: test_merge_approval.py.
"""

import argparse
import json
import sys
from pathlib import Path

# Least to most strict.
TIERS = ("normal", "founder")
# Paths whose change needs a founder. One ending in / covers everything under it; one without names that one file.
# A * stands for exactly one folder name.
FOUNDER_PATHS = (
    "install",  # the installer the README pipes into sh straight from main
    ".claude/",  # this repo's own settings and hooks, run by anyone working in it
    ".github/",  # the workflows, CODEOWNERS and this rule
)
# Added to the file list when GitHub's files API stopped short (3,000 files).
TRUNCATED = "<file list truncated>"
WRITE_PERMISSIONS = {"admin", "maintain", "write"}


def is_founder_path(path):
    """Whether `path` is under one of FOUNDER_PATHS."""
    parts = str(path).lstrip("/").split("/")
    for rule in FOUNDER_PATHS:
        prefix = rule.rstrip("/").split("/")
        fits = len(parts) > len(prefix) if rule.endswith("/") else len(parts) == len(prefix)
        if fits and all(r == "*" or r == p for r, p in zip(prefix, parts)):
            return True
    return False


def tier_of(paths):
    """The strictest tier among the paths, and which paths set it."""
    founder = sorted({p for p in paths if is_founder_path(p)})
    return ("founder", founder) if founder else ("normal", [])


# GitHub's compare API lists at most 300 files; past that we can't tell two commits apart.
COMPARE_FILE_LIMIT = 300


def hunk_heading(line):
    """`@@ -10,4 +12,5 @@ def foo():` -> `def foo():`: the enclosing function GitHub names, without the line numbers."""
    parts = line.split("@@", 2)
    return "@@" + (parts[2] if len(parts) == 3 else "")


def changes_key(entry):
    """The PR's changes as of one commit, in a form that stays the same across a merge from main or a rebase
    that leaves them alone. None when they can't be compared, which never carries an approval over.

    `entry` is one commit from changes.json: the files GitHub's compare API lists between main and that commit
    (so against their merge base: only the PR's own changes). A file counts as the same change when its path, old
    path, status and diff lines all match, line numbers aside: main adding code elsewhere in a file shifts them
    without changing what the PR does. The file's final contents are deliberately not compared, since main
    editing another part of the same file changes them too. The diff is what matters: anything else a merge slips
    into a PR file, including undoing main's edits to it, shows up there as extra lines.
    """
    files = (entry or {}).get("files")
    if not isinstance(files, list) or not files or len(files) >= COMPARE_FILE_LIMIT:
        return None
    key = []
    for f in files:
        patch = f.get("patch")
        if patch is None:
            # No diff (binary, or too big for GitHub to show): only a new or purely renamed file is comparable,
            # by its contents, since it has no old version a merge could quietly undo.
            if not (f.get("status") in ("added", "renamed") and not f.get("changes")):
                return None
            body = ("blob", f.get("sha"))
        else:
            body = tuple(hunk_heading(line) if line.startswith("@@") else line for line in patch.splitlines())
        key.append((f.get("filename"), f.get("previous_filename"), f.get("status"), body))
    return tuple(sorted(key, key=repr))


# How many merges under a commit content_author looks past. The inputs script fetches this many.
MERGE_CHAIN_LIMIT = 5


def content_author(sha, fallback, changes):
    """(login, sha) of whoever wrote the PR's changes as of `sha`: the author of `sha`, unless it is a merge whose
    PR changes are the same as its first parent's, in which case the same question is asked of that parent.

    So a merge that only brought main in, like a click on "Update branch", doesn't make whoever made it the author
    of code they didn't write. A merge that changes the PR's diff (a conflict resolution, anything slipped in) is its
    author's own change. A merge whose parent can't be compared stops the walk and answers `fallback`, the author
    of `sha` itself. A merge shown to change nothing is skipped even when GitHub can't name the author under it:
    the answer is then "" (unknown, as for any unnamed commit), never the merge's author.
    """
    changes = changes or {}
    cur = sha
    for _ in range(MERGE_CHAIN_LIMIT):
        entry = changes.get(cur) or {}
        parents = entry.get("parents") or []
        key = changes_key(entry)
        if len(parents) != 2 or key is None or key != changes_key(changes.get(parents[0])):
            break
        cur = parents[0]
    if cur == sha:
        return fallback, sha
    return (changes.get(cur) or {}).get("author") or "", cur


def complete_changes(pr, changes):
    """`changes`, or {} when its file list for the final commit isn't the PR's whole diff.

    Carry-over and content_author both decide "this merge changed nothing" by comparing file lists, so a list that
    is missing files could make a merge that did change something look like it didn't, and let its author approve
    their own code. {} means only approvals on the final commit count, and its author is whoever GitHub says.
    """
    head = (changes or {}).get((pr.get("head") or {}).get("sha") or "") or {}
    files, expected = head.get("files"), pr.get("changed_files")
    if not isinstance(files, list) or not isinstance(expected, int) or len(files) != expected:
        return {}
    return changes


# The one agent whose approval counts, and only as "anyone else", never as a founder: eesel's code reviewer, a
# GitHub App only the support box's listener holds the key of. A "[bot]" login can't be taken by a person or
# another App, so the login is its identity. GitHub reports no write access for an App, so the write-access rule
# doesn't apply to it. The same agent and rule as slack's.
AGENT_APPROVERS = frozenset({"eesel-guardian[bot]"})


def is_agent_own_path(path):
    """What steers eesel-guardian's reviews: any CLAUDE.md and any .claude/ folder. It never approves those.
    The root .claude/ is a founder path anyway; this also covers the nested ones."""
    p = str(path).lstrip("/")
    return p == "CLAUDE.md" or p.endswith("/CLAUDE.md") or "/.claude/" in "/" + p


def is_app(review):
    """Whether a review was left by a GitHub App or another bot account, not a person."""
    user = review.get("user") or {}
    return user.get("type") == "Bot" or str(user.get("login") or "").endswith("[bot]")


def review_approvals(pr, reviews, head_commit_author, permissions, changes=None):
    """(approvers, carried, notes) for the PR's final commit, per the module docstring.

    approvers: logins whose approval counts. carried: {login: sha} for those who approved an older commit whose
    changes are the same as the final one's. notes: [(login, why)] for approvals that look like they should count
    but don't, so the check's log can say why.
    """
    head = pr["head"]["sha"]
    author = pr["user"]["login"]
    changes = changes or {}
    head_key = changes_key(changes.get(head))
    latest = {}
    for review in reviews:
        user = (review.get("user") or {}).get("login")
        # A comment does not undo an approval; anything else replaces it.
        if not user or review.get("state") == "COMMENTED":
            continue
        latest[user] = review
    approvers, carried, notes = [], {}, []
    for user in sorted(latest):
        review = latest[user]
        if review.get("state") != "APPROVED":
            continue
        agent = is_app(review)
        if agent and user not in AGENT_APPROVERS:
            # Explicit, so it never rests on GitHub happening to report no write access for an App.
            notes.append((user, "is an app, and only eesel-guardian's review counts as an approval"))
            continue
        sha = review.get("commit_id") or ""
        if sha != head:
            if head_key is None or changes_key(changes.get(sha)) != head_key:
                why = "and the PR's changes are different now" if head_key and sha in changes else ""
                notes.append((user, f"approved an older commit ({sha[:7]}){' ' + why if why else ''}, so they need to approve again on {head[:7]}"))
                continue
            # The author of a commit that only brought main in added nothing to review, so what matters is who
            # wrote the commit that was approved. Not knowing who that was means not knowing it wasn't the approver.
            commit_author, wrote = content_author(sha, (changes.get(sha) or {}).get("author") or "", changes)
            if not commit_author:
                notes.append((user, f"approved an older commit ({sha[:7]}) whose author GitHub can't name, so they need to approve again on {head[:7]}"))
                continue
        else:
            commit_author, wrote = content_author(head, head_commit_author, changes)
        if user == author:
            notes.append((user, "opened this PR, so their approval doesn't count"))
        elif user == commit_author:
            if wrote != sha:
                which = f"latest change to this PR ({wrote[:7]})"
            else:
                which = "latest commit" if sha == head else "commit they approved"
            notes.append((user, f"wrote the {which}, so their approval doesn't count"))
        elif not agent and permissions.get(user) not in WRITE_PERMISSIONS:
            notes.append((user, "doesn't have write access to the repo"))
        else:
            approvers.append(user)
            if sha != head:
                carried[user] = sha
    return approvers, carried, notes


def evaluate(pr, reviews, files, head_commit_author, founders, permissions, expected_head=None, base_branch="main", changes=None):
    """Everything the decision needs, as a dict. `ok` and `reason` are the decision."""
    report = {"ok": False, "tier": None, "approvers": [], "reason": "", "why": [], "notes": [], "carried": {}}
    # A PR opened against another branch and retargeted is judged against main.
    if (pr.get("base") or {}).get("ref") != base_branch:
        return {**report, "reason": f"the PR targets {(pr.get('base') or {}).get('ref')!r}, not {base_branch}"}
    head = (pr.get("head") or {}).get("sha")
    author = (pr.get("user") or {}).get("login")
    if not head or not author:
        return {**report, "reason": "the PR data is incomplete"}
    # The check is attached to one commit; judge that commit, not a newer one.
    if expected_head and head != expected_head:
        return {**report, "reason": f"the PR moved on from {expected_head[:12]} to {head[:12]}; the newer run decides"}

    if not files or TRUNCATED in files:
        # We can't see everything it changes, so it gets the strictest tier.
        tier, why = "founder", ["the file list is empty or incomplete"]
    else:
        tier, why = tier_of(files)
    changes = complete_changes(pr, changes)
    # Who wrote the code being merged: a merge that only brought main in doesn't count (content_author). When GitHub
    # names nobody (a commit email not linked to an account, as on many of amoghs's commits), a founder's PR still
    # counts as theirs on a normal path, as on slack, but not on a founder path: an unnamed commit could be anyone's
    # who can push to the branch, and those paths run code on people's machines.
    wrote_last = content_author(head, head_commit_author, changes)[0]
    founder_authored = author in founders and (wrote_last in founders or (not wrote_last and tier == "normal"))
    approvers, carried, notes = review_approvals(pr, reviews, head_commit_author, permissions, changes)
    if files and any(is_agent_own_path(f) for f in files):
        for user in [u for u in approvers if u in AGENT_APPROVERS]:
            approvers.remove(user)
            notes.append((user, "can't approve a change to what steers its reviews (a CLAUDE.md or .claude/), so a person needs to approve it"))
    report.update(tier=tier, why=why, notes=notes, carried={u: c for u, c in carried.items() if u in approvers})

    if founder_authored:
        return {**report, "ok": True, "founder_authored": True}
    if tier == "normal":
        if approvers:
            return {**report, "ok": True, "approvers": approvers}
        return {**report, "reason": "needs an approval from someone else with write access, or from eesel-guardian"}
    founder_approvers = [u for u in approvers if u in founders]
    if founder_approvers:
        return {**report, "ok": True, "approvers": founder_approvers}
    for user in approvers:
        notes.append((user, "isn't a founder, and this change needs one"))
    where = f" ({', '.join(why[:5])}{', ...' if len(why) > 5 else ''})"
    return {**report, "reason": f"founder path{where}: needs an approval from a founder ({', '.join(sorted(founders))})"}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pr-json", required=True)
    ap.add_argument("--reviews-json", required=True, help="all review pages merged into one JSON array")
    ap.add_argument("--files-json", required=True, help="JSON array of changed paths, old and new names")
    ap.add_argument("--permissions-json", required=True, help='{"login": "admin|maintain|write|..."}')
    ap.add_argument("--head-commit-author", default="")
    ap.add_argument("--founders", required=True)
    ap.add_argument("--expected-head-sha", default="", help="the commit this check is attached to")
    ap.add_argument(
        "--changes-json",
        default="changes.json",
        help="the PR's changes as of each approved commit (merge_approval_inputs.sh); missing or unreadable means no approval carries over from an older commit",
    )
    args = ap.parse_args(argv)

    try:
        pr = json.loads(Path(args.pr_json).read_text())
        reviews = json.loads(Path(args.reviews_json).read_text())
        files = json.loads(Path(args.files_json).read_text())
        permissions = json.loads(Path(args.permissions_json).read_text())
        if not (isinstance(pr, dict) and isinstance(reviews, list) and isinstance(files, list) and isinstance(permissions, dict)):
            raise ValueError("unexpected JSON shape")
    except (OSError, ValueError) as exc:
        print(f"Not approved: could not read the inputs ({exc}).", file=sys.stderr)
        return 1
    founders = {f.strip() for f in args.founders.split(",") if f.strip()}
    if not founders:
        print("Not approved: no founders configured.", file=sys.stderr)
        return 1

    try:
        changes = json.loads(Path(args.changes_json).read_text())
        if not isinstance(changes, dict):
            changes = {}
    except (OSError, ValueError):
        # Without it, only approvals on the final commit count.
        changes = {}

    report = evaluate(pr, reviews, files, args.head_commit_author, founders, permissions, expected_head=args.expected_head_sha or None, changes=changes)
    for user, why in report["notes"]:
        print(f"@{user} {why}.", file=sys.stderr)
    if not report["ok"]:
        print(f"Not approved: {report['reason']}.", file=sys.stderr)
        return 1
    carried = "".join(f" (carried over from {c[:7]})" for c in report["carried"].values())
    print(f"{report['tier']} {','.join('@' + a for a in report['approvers']) or 'founder-authored'}{carried}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
