"""Tests for merge_approval.py. Run: python3 -m unittest discover -s .github/scripts -p 'test_*.py'

Ported from eeselapp/website's test_merge_approval.py via eeselapp/eesel-plugins', with eesel-cli's founder paths
and slack's founder-authored shortcut.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest

import merge_approval as ma

FOUNDERS = {"amoghs", "rob-err"}
HEAD = "a" * 40
OLD = "b" * 40
PERMS = {"amoghs": "admin", "rob-err": "admin", "ItsLame": "maintain", "dev2": "write", "reader": "read", "triager": "triage"}
GUARDIAN = "eesel-guardian[bot]"
ENGINEER = "eesel-engineer[bot]"

NORMAL = ["eesel"]
RESTRICTED = ["install"]


def pr(author="dev2", base="main"):
    return {"number": 12, "head": {"sha": HEAD}, "base": {"ref": base}, "user": {"login": author}}


def review(user, state="APPROVED", commit=HEAD):
    return {"user": {"login": user}, "state": state, "commit_id": commit}


def evaluate(files, author="dev2", reviews=(), head_author=None, perms=PERMS, **kw):
    p = pr(author, **{k: kw.pop(k) for k in ("base",) if k in kw})
    return ma.evaluate(p, list(reviews), files, author if head_author is None else head_author, FOUNDERS, perms, **kw)


def ok(*a, **kw):
    return evaluate(*a, **kw)["ok"]


class TierTest(unittest.TestCase):
    def tier(self, *paths):
        return ma.tier_of(list(paths))[0]

    def test_the_cli_and_docs_are_normal(self):
        self.assertEqual(self.tier("eesel", "test_eesel.py", "yolo/ENG-5025/notes.md", "README.md", "CONTEXT.md",
                                   "CLAUDE.md", ".gitignore"), "normal")

    def test_founder_paths(self):
        for path in ("install", ".claude/settings.json", ".claude/hooks/x.sh",
                     ".github/CODEOWNERS", ".github/scripts/merge_approval.py", ".github/workflows/merge-approval.yml"):
            self.assertEqual(self.tier(path), "founder", path)

    def test_only_where_they_are_named(self):
        # A file rule names that file only, and a lookalike name is not the path.
        for path in ("install.md", "docs/install", "install/x", "docs/.github/x", "docs/.claude/x", ".githubx/y"):
            self.assertEqual(self.tier(path), "normal", path)

    def test_a_folder_name_alone_is_not_a_file_under_it(self):
        self.assertFalse(ma.is_founder_path(".github"))
        self.assertTrue(ma.is_founder_path("/.github/CODEOWNERS"))
        self.assertTrue(ma.is_founder_path("/install"))

    def test_strictest_file_decides(self):
        tier, why = ma.tier_of(NORMAL + RESTRICTED)
        self.assertEqual((tier, why), ("founder", RESTRICTED))

    def test_a_rename_out_of_a_founder_path_counts(self):
        # files.json lists old and new names, so moving the installer elsewhere is still a founder change.
        self.assertEqual(self.tier("install", "scripts/install"), "founder")


class NormalTierTest(unittest.TestCase):
    def test_needs_an_approval(self):
        self.assertFalse(ok(NORMAL))

    def test_a_founders_own_change_merges_without_one(self):
        self.assertTrue(ok(NORMAL, author="rob-err"))
        r = evaluate(NORMAL, author="amoghs")
        self.assertEqual((r["ok"], r.get("founder_authored")), (True, True))
        # GitHub can't name the author of many of amoghs's commits (eesel-plugins #114, #116): still his, as on slack.
        self.assertTrue(ok(NORMAL, author="amoghs", head_author=""))

    def test_a_founders_pr_with_someone_elses_last_commit_needs_an_approval(self):
        self.assertFalse(ok(NORMAL, author="amoghs", head_author="dev2"))
        self.assertTrue(ok(NORMAL, author="amoghs", head_author="dev2", reviews=[review(GUARDIAN)]))

    def test_approved_by_a_colleague_passes(self):
        self.assertTrue(ok(NORMAL, reviews=[review("ItsLame")]))

    def test_approved_by_a_founder_passes(self):
        self.assertTrue(ok(NORMAL, reviews=[review("amoghs")]))


class FounderTierTest(unittest.TestCase):
    def test_approved_by_a_founder_passes(self):
        self.assertTrue(ok(RESTRICTED, reviews=[review("amoghs")]))

    def test_approved_by_a_colleague_is_not_enough(self):
        r = evaluate(RESTRICTED, reviews=[review("ItsLame")])
        self.assertFalse(r["ok"])
        self.assertIn("needs an approval from a founder", r["reason"])
        self.assertIn(("ItsLame", "isn't a founder, and this change needs one"), r["notes"])

    def test_a_founders_own_change_merges_without_one(self):
        self.assertTrue(ok(RESTRICTED, author="rob-err"))
        self.assertTrue(ok(RESTRICTED, author="rob-err", head_author="amoghs"))  # the other founder pushed last

    def test_a_founders_pr_with_someone_elses_last_commit_needs_a_founder(self):
        # A founder can't wave through code someone else pushed last, nor code GitHub can't name an author for.
        self.assertFalse(ok(RESTRICTED, author="rob-err", head_author="dev2"))
        self.assertFalse(ok(RESTRICTED, author="rob-err", head_author=""))
        self.assertFalse(ok(RESTRICTED, author="rob-err", head_author="dev2", reviews=[review("dev2"), review("ItsLame")]))
        self.assertTrue(ok(RESTRICTED, author="rob-err", head_author="dev2", reviews=[review("amoghs")]))

    def test_a_founder_who_pushed_to_someone_elses_pr_does_not_make_it_theirs(self):
        self.assertFalse(ok(RESTRICTED, author="dev2", head_author="rob-err"))

    def test_one_founder_file_makes_the_whole_pr_founder_tier(self):
        self.assertFalse(ok(NORMAL + [".github/CODEOWNERS"], reviews=[review("dev2")], author="ItsLame"))

    def test_founder_who_wrote_the_last_commit_cannot_approve_it(self):
        self.assertFalse(ok(RESTRICTED, reviews=[review("amoghs")], head_author="amoghs"))


class GuardianTest(unittest.TestCase):
    def test_approves_a_normal_change(self):
        # eesel-engineer's and a person's skill edits merge on the guardian's approval.
        self.assertTrue(ok(NORMAL, author=ENGINEER, reviews=[review(GUARDIAN)]))
        self.assertTrue(ok(NORMAL, author="dev2", reviews=[review(GUARDIAN)]))

    def test_needs_no_write_access(self):
        # GitHub reports no write access for an App, so the permission lookup can't be what lets it count.
        self.assertTrue(ok(NORMAL, author=ENGINEER, reviews=[review(GUARDIAN)], perms={}))

    def test_never_counts_on_a_founder_path(self):
        for path in ("install", ".claude/settings.json", ".github/CODEOWNERS", ".github/workflows/merge-approval.yml"):
            self.assertFalse(ok([path], author=ENGINEER, reviews=[review(GUARDIAN)]), path)
            self.assertFalse(ok([path], author="dev2", reviews=[review(GUARDIAN)]), path)

    def test_never_approves_what_steers_it(self):
        for path in ("CLAUDE.md", "yolo/CLAUDE.md", "yolo/.claude/settings.json", ".claude/CLAUDE.md"):
            self.assertTrue(ma.is_agent_own_path(path), path)
            r = evaluate([path], author="dev2", reviews=[review(GUARDIAN)])
            self.assertFalse(r["ok"], path)
        r = evaluate(["CLAUDE.md"], author="dev2", reviews=[review(GUARDIAN)])
        self.assertIn((GUARDIAN, "can't approve a change to what steers its reviews (a CLAUDE.md or .claude/), so a person needs to approve it"), r["notes"])
        self.assertTrue(ok(["CLAUDE.md"], author="dev2", reviews=[review(GUARDIAN), review("ItsLame")]))
        self.assertFalse(ma.is_agent_own_path("docs/claude-md/x.md"))

    def test_follows_the_same_commit_rule_as_a_person(self):
        self.assertFalse(ok(NORMAL, author=ENGINEER, reviews=[review(GUARDIAN, commit=OLD)]))

    def test_any_other_apps_approval_never_counts_even_with_write_access(self):
        # eesel Engineer sessions hold eesel-engineer[bot]: its approval counting would let one approve its own edit.
        for bot in (ENGINEER, "dependabot[bot]", "coderabbitai[bot]"):
            self.assertFalse(ok(NORMAL, reviews=[review(bot)], perms={**PERMS, bot: "write"}), bot)
            self.assertFalse(ok(NORMAL, author=ENGINEER, reviews=[review(bot)], perms={**PERMS, bot: "admin"}), bot)
        typed = {"user": {"login": "some-app", "type": "Bot"}, "state": "APPROVED", "commit_id": HEAD}
        self.assertFalse(ok(NORMAL, reviews=[typed], perms={**PERMS, "some-app": "admin"}))
        notes = evaluate(NORMAL, reviews=[review(ENGINEER)])["notes"]
        self.assertEqual(notes, [(ENGINEER, "is an app, and only eesel-guardian's review counts as an approval")])

    def test_only_one_agent_is_trusted(self):
        self.assertEqual(ma.AGENT_APPROVERS, frozenset({GUARDIAN}))


class ApprovalValidityTest(unittest.TestCase):
    def test_approval_on_an_older_commit_does_not_count(self):
        self.assertFalse(ok(NORMAL, reviews=[review("ItsLame", commit=OLD)]))

    def test_no_write_access_does_not_count(self):
        for login in ("reader", "triager", "stranger"):
            self.assertFalse(ok(NORMAL, reviews=[review(login)]), login)

    def test_failed_permission_lookup_does_not_count(self):
        self.assertFalse(ok(NORMAL, reviews=[review("ItsLame")], perms={}))

    def test_later_changes_requested_withdraws_it(self):
        self.assertFalse(ok(NORMAL, reviews=[review("ItsLame"), review("ItsLame", "CHANGES_REQUESTED")]))

    def test_dismissed_approval_does_not_count(self):
        self.assertFalse(ok(NORMAL, reviews=[review(GUARDIAN), review(GUARDIAN, "DISMISSED")], author=ENGINEER))

    def test_comment_after_approval_keeps_it(self):
        self.assertTrue(ok(NORMAL, reviews=[review("ItsLame"), review("ItsLame", "COMMENTED")]))

    def test_re_approval_after_changes_requested_counts(self):
        self.assertTrue(ok(NORMAL, reviews=[review("ItsLame"), review("ItsLame", "CHANGES_REQUESTED"), review("ItsLame")]))

    def test_author_approval_does_not_count(self):
        self.assertFalse(ok(NORMAL, reviews=[review("dev2")]))

    def test_last_commit_author_approval_does_not_count(self):
        self.assertFalse(ok(NORMAL, reviews=[review("ItsLame")], head_author="ItsLame"))

    def test_review_without_user_is_ignored(self):
        self.assertFalse(ok(NORMAL, reviews=[{"user": None, "state": "APPROVED", "commit_id": HEAD}]))


class FailClosedTest(unittest.TestCase):
    def test_empty_file_list_is_founder_tier(self):
        r = evaluate([], reviews=[review("ItsLame")])
        self.assertEqual((r["ok"], r["tier"]), (False, "founder"))

    def test_truncated_file_list_is_founder_tier(self):
        r = evaluate(NORMAL + [ma.TRUNCATED], reviews=[review("ItsLame")])
        self.assertEqual((r["ok"], r["tier"]), (False, "founder"))

    def test_pr_not_targeting_main_refuses(self):
        self.assertFalse(ok(NORMAL, reviews=[review("ItsLame")], base="some-branch"))

    def test_check_for_an_older_commit_refuses(self):
        r = evaluate(NORMAL, reviews=[review("ItsLame")], expected_head=OLD)
        self.assertFalse(r["ok"])
        self.assertIn("moved on", r["reason"])

    def test_incomplete_pr_data_refuses(self):
        self.assertFalse(ma.evaluate({"base": {"ref": "main"}}, [], NORMAL, "", FOUNDERS, PERMS)["ok"])


PATCH = "@@ -10,3 +10,4 @@ ## Voice\n context\n-old line\n+new line\n+another line"


def file_change(name="eesel", patch=PATCH, sha="blob1", status="modified", changes=3, **kw):
    return {"filename": name, "previous_filename": kw.get("previous_filename"), "status": status, "sha": sha, "changes": changes, "patch": patch}


def changes(old_files, head_files=None, old_author="dev2", head_author="dev2"):
    """changes.json for an approval on OLD and a final commit HEAD."""
    return {OLD: {"author": old_author, "files": old_files}, HEAD: {"author": head_author, "files": old_files if head_files is None else head_files}}


def with_count(p, ch):
    """The PR as GitHub reports it: changed_files is the size of the final commit's diff."""
    head = (ch or {}).get(HEAD) or {}
    return {**p, "changed_files": len(head.get("files") or [])} if head else p


def carried(ch, files=NORMAL, author="dev2", reviews=None, head_author="dev2", perms=PERMS):
    reviews = [review("amoghs", commit=OLD)] if reviews is None else reviews
    return ma.evaluate(with_count(pr(author), ch), reviews, files, head_author, FOUNDERS, perms, changes=ch)


class CarryOverTest(unittest.TestCase):
    """An approval survives a merge from main or a rebase, and nothing that changes what the PR does."""

    def test_same_changes_carry_the_approval_over(self):
        r = carried(changes([file_change()]))
        self.assertTrue(r["ok"])
        self.assertEqual(r["carried"], {"amoghs": OLD})

    def test_guardians_approval_carries_over_too(self):
        self.assertTrue(carried(changes([file_change()]), author=ENGINEER, reviews=[review(GUARDIAN, commit=OLD)])["ok"])

    def test_main_moving_the_lines_still_carries(self):
        moved = PATCH.replace("-10,3 +10,4", "-42,3 +57,4")
        self.assertTrue(carried(changes([file_change()], [file_change(patch=moved)]))["ok"])

    def test_main_editing_elsewhere_in_the_same_file_still_carries(self):
        self.assertTrue(carried(changes([file_change(sha="blob1")], [file_change(sha="blob2")]))["ok"])

    def test_an_edit_to_the_diff_resets(self):
        edited = PATCH.replace("+another line", "+a different line")
        r = carried(changes([file_change()], [file_change(patch=edited)]))
        self.assertFalse(r["ok"])
        self.assertIn(("amoghs", f"approved an older commit ({OLD[:7]}) and the PR's changes are different now, so they need to approve again on {HEAD[:7]}"), r["notes"])

    def test_a_merge_that_undoes_mains_edit_resets(self):
        reverting = PATCH + "\n-main's new line\n+main's old line"
        self.assertFalse(carried(changes([file_change()], [file_change(patch=reverting)]))["ok"])

    def test_the_same_lines_under_another_function_reset(self):
        elsewhere = PATCH.replace("## Voice", "## Follow-ups")
        self.assertFalse(carried(changes([file_change()], [file_change(patch=elsewhere)]))["ok"])

    def test_an_extra_file_resets(self):
        self.assertFalse(carried(changes([file_change()], [file_change(), file_change("README.md")]))["ok"])

    def test_a_status_change_resets(self):
        self.assertFalse(carried(changes([file_change()], [file_change(status="renamed")]))["ok"])

    def test_no_changes_data_means_no_carry_over(self):
        self.assertFalse(carried(None)["ok"])
        self.assertFalse(carried({HEAD: {"author": "dev2", "files": [file_change()]}})["ok"])
        self.assertFalse(carried({OLD: {"author": "dev2", "files": [file_change()]}})["ok"])

    def test_a_modified_file_with_no_diff_is_not_comparable(self):
        self.assertFalse(carried(changes([file_change(patch=None, changes=0)]))["ok"])

    def test_a_new_binary_file_compares_by_contents(self):
        new = file_change(patch=None, status="added", changes=0, sha="png1")
        self.assertTrue(carried(changes([new]))["ok"])
        self.assertFalse(carried(changes([new], [file_change(patch=None, status="added", changes=0, sha="png2")]))["ok"])

    def test_a_file_list_github_truncated_is_not_comparable(self):
        many = [file_change(f"f{i}.md") for i in range(ma.COMPARE_FILE_LIMIT)]
        self.assertFalse(carried(changes(many))["ok"])

    def test_an_empty_diff_is_not_comparable(self):
        self.assertFalse(carried(changes([], []))["ok"])

    def test_approving_your_own_older_commit_does_not_count(self):
        r = carried(changes([file_change()], old_author="amoghs"))
        self.assertFalse(r["ok"])
        self.assertIn(("amoghs", "wrote the commit they approved, so their approval doesn't count"), r["notes"])

    def test_the_commit_author_github_cannot_name_means_no_carry_over(self):
        r = carried(changes([file_change()], old_author=""))
        self.assertFalse(r["ok"])
        self.assertIn("whose author GitHub can't name", r["notes"][0][1])

    def test_a_later_changes_requested_withdraws_a_carried_approval(self):
        reviews = [review("amoghs", commit=OLD), review("amoghs", "CHANGES_REQUESTED", commit=OLD)]
        self.assertFalse(carried(changes([file_change()]), reviews=reviews)["ok"])

    def test_carried_approval_still_needs_write_access_and_the_tier(self):
        self.assertFalse(carried(changes([file_change()]), perms={})["ok"])
        ch = changes([file_change(".github/x.yml")])
        self.assertFalse(carried(ch, files=[".github/x.yml"], reviews=[review("ItsLame", commit=OLD)])["ok"])
        self.assertTrue(carried(ch, files=[".github/x.yml"])["ok"])

    def test_a_file_list_shorter_than_the_pr_is_not_trusted(self):
        ch = changes([file_change()])
        short = {**pr(), "changed_files": 2}
        self.assertFalse(ma.evaluate(short, [review("amoghs", commit=OLD)], NORMAL, "dev2", FOUNDERS, PERMS, changes=ch)["ok"])

    def test_no_changed_files_count_means_no_carry_over(self):
        self.assertFalse(ma.evaluate(pr(), [review("amoghs", commit=OLD)], NORMAL, "dev2", FOUNDERS, PERMS, changes=changes([file_change()]))["ok"])


MID = "c" * 40
ROOT = "d" * 40


def chain(*commits):
    """changes.json for a chain of commits, newest first: (sha, author, parents, files)."""
    return {sha: {"author": who, "parents": parents, "files": files} for sha, who, parents, files in commits}


def update_branch(head_author="amoghs", content_author="dev2", head_files=None):
    """The final commit HEAD is a merge of main made by head_author on top of MID, written by content_author."""
    same = [file_change()]
    return chain((HEAD, head_author, [MID, "main-sha"], same if head_files is None else head_files), (MID, content_author, [ROOT], same))


def at_head(ch, author="dev2", files=NORMAL, head_author="amoghs", reviews=None):
    reviews = [review("amoghs")] if reviews is None else reviews
    return ma.evaluate(with_count(pr(author), ch), reviews, files, head_author, FOUNDERS, PERMS, changes=ch)


class UpdateBranchAuthorTest(unittest.TestCase):
    """Clicking "Update branch" doesn't make you the author of the PR."""

    def test_whoever_clicked_update_branch_can_still_approve(self):
        r = at_head(update_branch())
        self.assertTrue(r["ok"])
        self.assertEqual(r["approvers"], ["amoghs"])

    def test_a_merge_that_changes_the_diff_is_its_authors_own_change(self):
        edited = [file_change(patch=PATCH + "\n+slipped in")]
        r = at_head(update_branch(head_files=edited))
        self.assertFalse(r["ok"])
        self.assertIn(("amoghs", "wrote the latest commit, so their approval doesn't count"), r["notes"])

    def test_looks_past_several_merges(self):
        same = [file_change()]
        ch = chain((HEAD, "amoghs", [MID, "m1"], same), (MID, "ItsLame", [ROOT, "m2"], same), (ROOT, "dev2", [], same))
        self.assertTrue(at_head(ch)["ok"])

    def test_the_approver_who_wrote_the_code_under_the_merge_does_not_count(self):
        r = at_head(update_branch(head_author="dev2", content_author="amoghs"), head_author="dev2")
        self.assertFalse(r["ok"])
        self.assertIn(("amoghs", f"wrote the latest change to this PR ({MID[:7]}), so their approval doesn't count"), r["notes"])

    def test_unknown_parent_means_the_merge_author_counts(self):
        ch = chain((HEAD, "amoghs", [MID, "main-sha"], [file_change()]))
        self.assertFalse(at_head(ch)["ok"])

    def test_the_walk_stops_at_the_limit(self):
        same = [file_change()]
        shas = [HEAD] + [str(i) * 40 for i in range(1, ma.MERGE_CHAIN_LIMIT + 2)]
        commits = [(shas[i], "amoghs", [shas[i + 1], "m"], same) for i in range(len(shas) - 1)]
        commits.append((shas[-1], "dev2", [], same))
        self.assertFalse(at_head(chain(*commits))["ok"])

    def test_no_changes_data_keeps_the_old_rule(self):
        self.assertFalse(at_head(None)["ok"])

    def test_a_file_list_shorter_than_the_pr_stops_the_walk(self):
        r = ma.evaluate({**pr(), "changed_files": 5}, [review("amoghs")], NORMAL, "amoghs", FOUNDERS, PERMS, changes=update_branch())
        self.assertFalse(r["ok"])


class MainTest(unittest.TestCase):
    def run_main(self, files, author="dev2", reviews=(), founders="amoghs,rob-err", raw_pr=None, changes_json=None, head_author=None):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.join(d, "")
            for name, body in (("pr.json", raw_pr if raw_pr is not None else json.dumps(pr(author))),
                               ("reviews.json", json.dumps(list(reviews))), ("files.json", json.dumps(files)),
                               ("perms.json", json.dumps(PERMS))):
                with open(d + name, "w") as f:
                    f.write(body)
            if changes_json is not None:
                with open(d + "changes.json", "w") as f:
                    f.write(changes_json)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = ma.main([
                    "--pr-json", d + "pr.json", "--reviews-json", d + "reviews.json", "--files-json", d + "files.json",
                    "--permissions-json", d + "perms.json", "--head-commit-author", author if head_author is None else head_author,
                    "--founders", founders, "--changes-json", d + "changes.json",
                ])
            return code, out.getvalue().strip(), err.getvalue()

    def test_pass_prints_tier_and_approvers(self):
        self.assertEqual(self.run_main(NORMAL, author=ENGINEER, reviews=[review(GUARDIAN)])[:2], (0, f"normal @{GUARDIAN}"))
        self.assertEqual(self.run_main(RESTRICTED, reviews=[review("amoghs")])[:2], (0, "founder @amoghs"))
        self.assertEqual(self.run_main(RESTRICTED, author="rob-err")[:2], (0, "founder founder-authored"))

    def test_refusal_exits_nonzero_with_reason_and_notes(self):
        code, out, err = self.run_main(RESTRICTED, author=ENGINEER, reviews=[review(GUARDIAN)])
        self.assertEqual((code, out), (1, ""))
        self.assertIn(f"@{GUARDIAN} isn't a founder, and this change needs one.", err)
        self.assertIn("Not approved: founder path (install): needs an approval from a founder (amoghs, rob-err).", err)

    def test_malformed_pr_json_refuses(self):
        self.assertEqual(self.run_main(NORMAL, reviews=[review("ItsLame")], raw_pr="{nope")[0], 1)

    def test_changes_json_carries_an_approval_over(self):
        ch = json.dumps(changes([file_change()]))
        raw = json.dumps({**pr(), "changed_files": 1})
        code, out, _ = self.run_main(NORMAL, reviews=[review("amoghs", commit=OLD)], changes_json=ch, raw_pr=raw)
        self.assertEqual((code, out), (0, f"normal @amoghs (carried over from {OLD[:7]})"))

    def test_unreadable_changes_json_just_means_no_carry_over(self):
        for raw in ("{nope", "[]"):
            self.assertEqual(self.run_main(NORMAL, reviews=[review("amoghs", commit=OLD)], changes_json=raw)[0], 1)
        self.assertEqual(self.run_main(NORMAL, reviews=[review("amoghs")], changes_json="{nope")[0], 0)

    def test_no_founders_refuses(self):
        self.assertEqual(self.run_main(NORMAL, reviews=[review("ItsLame")], founders=" , ")[0], 1)


if __name__ == "__main__":
    unittest.main()
