#!/usr/bin/env python3
"""Unit tests for scripts/ci/check-pr-gates.py and tests/lib/check-regressions.py.

    python3 -m unittest discover -s scripts/ci -p 'test_check_pr_gates.py'
"""
import importlib.util
import os
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

_gates_spec = importlib.util.spec_from_file_location("check_pr_gates", HERE / "check-pr-gates.py")
gates = importlib.util.module_from_spec(_gates_spec)
_gates_spec.loader.exec_module(gates)

_reg_spec = importlib.util.spec_from_file_location("check_regressions", REPO / "tests/lib/check-regressions.py")
reg = importlib.util.module_from_spec(_reg_spec)
_reg_spec.loader.exec_module(reg)


class SilentSkipGateTests(unittest.TestCase):
    def test_flags_let_else_early_return_in_unit_test(self):
        src = """
        #[cfg(test)]
        mod tests {
            #[test]
            fn grows_when_configured() {
                let Ok(dev) = std::env::var("KIRI_TEST_EXT4_DEV") else {
                    return;
                };
                assert!(!dev.is_empty());
            }
        }
        """
        errs = gates.scan_rust_file(src, "crates/kiri-init/src/linux/disk.rs")
        self.assertEqual(len(errs), 1)
        self.assertIn("KIRI_TEST_EXT4_DEV", errs[0])
        self.assertIn("grows_when_configured", errs[0])

    def test_flags_const_alias_and_helper_wrapped_skip(self):
        src = """
        #[cfg(test)]
        mod tests {
            const OPT_IN: &str = "KIRI_TEST_NEED_LOOP";
            fn loop_dev() -> Option<String> {
                std::env::var(OPT_IN).ok()
            }
            #[test]
            fn mounts_loop() {
                let Some(d) = loop_dev() else { return };
                assert!(!d.is_empty());
            }
        }
        """
        errs = gates.scan_rust_file(src, "crates/kiri/src/loop_test.rs")
        self.assertEqual(len(errs), 1)
        self.assertIn("KIRI_TEST_NEED_LOOP", errs[0])

    def test_allows_child_process_reentry_in_same_file(self):
        src = """
        #[cfg(test)]
        mod tests {
            const CHILD: &str = "KIRI_TEST_UMASK_CHILD";
            #[test]
            fn runs_isolated_child() {
                if std::env::var_os(CHILD).is_some() {
                    return;
                }
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .env(CHILD, "1")
                    .status()
                    .unwrap();
                assert!(status.success());
            }
        }
        """
        self.assertEqual(gates.scan_rust_file(src, "crates/kiri/src/umask.rs"), [])

    def test_allows_split_parent_and_child_tests_in_same_file(self):
        src = """
        #[cfg(test)]
        mod kill_points {
            const CHILD: &str = "KIRI_TEST_STORE_CHILD";
            fn in_child() {
                let _ = std::process::Command::new("exe").env(CHILD, "/tmp/x").status();
            }
            #[test]
            fn child_entry() {
                let Some(_root) = std::env::var_os(CHILD) else { return };
            }
            #[test]
            fn parent_driver() {
                if std::env::var_os(CHILD).is_some() { return; }
                in_child();
            }
        }
        """
        self.assertEqual(gates.scan_rust_file(src, "crates/kiri-image/src/store.rs"), [])

    def test_ignored_test_allowed_and_cannot_excuse_unignored_skip(self):
        src = """
        #[cfg(test)]
        mod tests {
            #[test]
            #[ignore = "manual stress test"]
            fn manual_only() {
                let Some(_) = std::env::var_os("KIRI_TEST_MANUAL") else { return };
                let _ = std::process::Command::new("exe").env("KIRI_TEST_SNEAKY", "1");
            }
            #[test]
            fn unignored_sneaky_skip() {
                let Some(_) = std::env::var_os("KIRI_TEST_SNEAKY") else { return };
            }
        }
        """
        errs = gates.scan_rust_file(src, "crates/kiri/src/sneaky.rs")
        self.assertEqual(len(errs), 1)
        self.assertIn("KIRI_TEST_SNEAKY", errs[0])

    def test_comments_and_plain_strings_do_not_trigger(self):
        src = """
        #[cfg(test)]
        mod tests {
            // std::env::var("KIRI_TEST_COMMENT") else { return; }
            /* std::env::var("KIRI_TEST_BLOCK") */
            #[test]
            fn plain_assertion() {
                let msg = "KIRI_TEST_LITERAL_ONLY";
                if msg.is_empty() {
                    return;
                }
                assert_eq!(msg.len(), 22);
            }
        }
        """
        self.assertEqual(gates.scan_rust_file(src, "crates/kiri/src/clean.rs"), [])


class ClosingIssuesGateTests(unittest.TestCase):
    def test_extracts_github_closing_keywords_only(self):
        text = (
            "Fixes #101, closes: #202 and RESOLVED #303.\n"
            "Also (fix #404). External: Fixes docker/cli#999, prefix #888, unfixed #777.\n"
            "<!-- Fixes #666 in template comment -->"
        )
        self.assertEqual(gates.extract_closing_issues(text), ["#101", "#202", "#303", "#404"])

    def test_enforces_regressions_tsv_coverage_and_skip_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tests").mkdir()
            (root / "crates/demo/src").mkdir(parents=True)
            (root / "tests/regressions.tsv").write_text(
                "# header\ncrates/demo/src/lib.rs::guards_101\t#101\twhat broke\n",
                encoding="utf-8",
            )
            (root / "crates/demo/src/lib.rs").write_text(
                "#[test]\nfn guards_101() { assert_eq!(1, 1); }\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=root, check=True)
            subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "Initial commit"], cwd=root, check=True)

            (root / "crates/demo/src/lib.rs").write_text(
                "#[test]\nfn guards_101() { assert_eq!(2, 2); }\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "Engine: fix #101 and closes #202"], cwd=root, check=True)

            # Missing #202 in commit message and #303 in PR body -> fails.
            rc = gates.main(
                [
                    "--repo",
                    str(root),
                    "--base",
                    "HEAD^1",
                    "--head",
                    "HEAD",
                    "--pr-title",
                    "Engine: repair",
                    "--pr-body",
                    "Resolves #303",
                ]
            )
            self.assertEqual(rc, 1)

            # With --skip-issue-check (no-regression-needed label) -> passes.
            rc_skip = gates.main(
                [
                    "--repo",
                    str(root),
                    "--base",
                    "HEAD^1",
                    "--head",
                    "HEAD",
                    "--pr-body",
                    "Resolves #303",
                    "--skip-issue-check",
                ]
            )
            self.assertEqual(rc_skip, 0)

            # Once #202 and #303 are recorded in tests/regressions.tsv -> passes without skip flag.
            (root / "tests/regressions.tsv").write_text(
                "# header\n"
                "crates/demo/src/lib.rs::guards_101\t#101\tfirst\n"
                "crates/demo/src/lib.rs::guards_202\t#202\tsecond\n"
                "crates/demo/src/lib.rs::guards_303\t#303\tthird\n",
                encoding="utf-8",
            )
            rc_ok = gates.main(
                [
                    "--repo",
                    str(root),
                    "--base",
                    "HEAD^1",
                    "--head",
                    "HEAD",
                    "--pr-body",
                    "Resolves #303",
                ]
            )
            self.assertEqual(rc_ok, 0)

    def test_rejects_ai_coauthor_and_session_trailers_even_with_skip_issue_check(self):
        bad_msgs = [
            "Fix bug\n\nCo-authored-by: Claude Opus 5.5 <noreply@anthropic.com>\n",
            "Fix bug\n\nCo-authored-by: Claude <noreply@anthropic.com>\n",
            "Fix bug\n\nClaude-Session: https://claude.ai/code/session_123\n",
            "Fix bug\n\nCo-authored-by: Codex <noreply@openai.com>\n",
            "Fix bug\n\nCo-authored-by: GitHub Copilot <copilot@github.com>\n",
            "Fix bug\n\nCo-authored-by: Gemini 4 Neon <gemini@google.com>\n",
            "Fix bug\n\nGenerated with [Claude Code](https://claude.ai/code)\n",
        ]
        for msg in bad_msgs:
            errs = gates.check_ai_commit_trailers([msg])
            self.assertEqual(len(errs), 1, f"expected rejection for {msg!r}, got {errs}")

        # Human co-authors (including a human named Jean-Claude) remain allowed.
        good_msgs = [
            "Fix bug\n\nCo-authored-by: Jane Doe <jane@example.com>\n",
            "Fix bug\n\nCo-authored-by: Jean-Claude Dupont <jc@example.com>\n",
            "Fix bug\n\nMentions Claude in normal prose without a trailer.\n",
        ]
        self.assertEqual(gates.check_ai_commit_trailers(good_msgs), [])


class CheckRegressionsTableTests(unittest.TestCase):
    def test_real_repository_regressions_table_is_clean(self):
        rows, errors = reg.check_table(REPO)
        self.assertGreater(rows, 400)
        self.assertEqual(errors, [])

    def test_rejects_unexecuted_and_bare_paths_and_accepts_valid_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for d in ("tests/ui", "scripts", "crates/kiri/src", "guest/kernel/patches"):
                (root / d).mkdir(parents=True)
            (root / "scripts/ui-test.py").write_text("# runner\n", encoding="utf-8")
            (root / "tests/e2e.sh").write_text('#!/bin/bash\nt valid-shell-check "ok"\n', encoding="utf-8")
            (root / "tests/disk-grow.py").write_text("print('standalone')\n", encoding="utf-8")
            (root / "tests/ui/fixture.js").write_text("// helper\n", encoding="utf-8")
            (root / "tests/ui/good.js").write_text('report(["PASS ok"]);\n', encoding="utf-8")
            (root / "tests/ui/noreport.js").write_text("console.log('nothing');\n", encoding="utf-8")
            (root / "guest/kernel/patches/0001-fix.patch").write_text("diff --git a/x b/x\n", encoding="utf-8")
            (root / "crates/kiri/src/lib.rs").write_text(
                """
                // #[test]
                // fn commented_out() {}
                #[test]
                fn real_unit_test() {}
                #[test]
                #[ignore = "manual"]
                fn ignored_unit_test() {}
                """,
                encoding="utf-8",
            )
            table = root / "tests/regressions.tsv"
            table.write_text(
                "\n".join(
                    [
                        "valid-shell-check\t#1\tshell check",
                        "tests/ui/good.js\t#2\tui check",
                        "crates/kiri/src/lib.rs::real_unit_test\t#3\trust check",
                        "guest/kernel/patches/0001-fix.patch\t#4\tkernel patch",
                        "crates/kiri/src/lib.rs\t#5\tbare rust file",
                        "tests/disk-grow.py\t#6\tstandalone python script",
                        "crates/kiri/src/lib.rs::missing_fn\t#7\tmissing fn",
                        "crates/kiri/src/lib.rs::ignored_unit_test\t#8\tignored fn",
                        "crates/kiri/src/lib.rs::commented_out\t#9\tcommented fn",
                        "tests/ui/fixture.js\t#10\tfixture not a test",
                        "tests/ui/noreport.js\t#11\tui without report",
                        "valid-shell-check\t#12\tduplicate check",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rows, errors = reg.check_table(root, table)
            self.assertEqual(rows, 12)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 8, joined)
            self.assertIn("bare Rust file crates/kiri/src/lib.rs is not allowed", joined)
            self.assertIn("tests/disk-grow.py is not an executed CI check", joined)
            self.assertIn("no #[test] fn missing_fn", joined)
            self.assertIn("ignored_unit_test in crates/kiri/src/lib.rs is marked #[ignore]", joined)
            self.assertIn("no #[test] fn commented_out", joined)
            self.assertIn("tests/ui/fixture.js is not discovered by scripts/ui-test.py", joined)
            self.assertIn("tests/ui/noreport.js never calls report()", joined)
            self.assertIn("valid-shell-check is listed twice", joined)

    def test_directory_tables_duplicates_and_changed_mode(self):
        def git(root, *args):
            return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True)

        def init_repo(root):
            git(root, "init", "-q")
            git(root, "config", "user.email", "ci@example.com")
            git(root, "config", "user.name", "CI")
            git(root, "config", "commit.gpgsign", "false")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for d in ("tests/regressions", "tests/ui", "scripts", "crates/kiri/src", "guest/kernel/patches"):
                (root / d).mkdir(parents=True)
            (root / "scripts/ui-test.py").write_text("# runner\n", encoding="utf-8")
            (root / "tests/e2e.sh").write_text('#!/bin/bash\nt sh-one "ok"\n', encoding="utf-8")
            (root / "tests/ui/page.js").write_text('report(["PASS ok"]);\n', encoding="utf-8")
            (root / "guest/kernel/patches/0001-a.patch").write_text("diff\n", encoding="utf-8")
            (root / "crates/kiri/src/a.rs").write_text("#[test]\nfn test_a() {}\n", encoding="utf-8")
            (root / "crates/kiri/src/b.rs").write_text("#[test]\nfn test_b() {}\n", encoding="utf-8")
            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/a.rs::test_a\t#10\ta broke\n"
                "crates/kiri/src/b.rs::test_b\t#11\tb broke\n",
                encoding="utf-8",
            )
            (root / "tests/regressions/suites.tsv").write_text(
                "sh-one\t#12\tshell broke\n"
                "tests/ui/page.js\t#13\tui broke\n"
                "guest/kernel/patches/0001-a.patch\t#14\tkernel broke\n",
                encoding="utf-8",
            )
            init_repo(root)
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Base")

            # Full scan passes, --list-prefix finds entries, and --require-prefix enforces presence.
            rows, errors = reg.check_table(root)
            self.assertEqual(rows, 5)
            self.assertEqual(errors, [])
            prefixed, perrs = reg.list_checks_with_prefix("crates/kiri/src/", root)
            self.assertEqual(perrs, [])
            self.assertEqual(prefixed, ["crates/kiri/src/a.rs::test_a", "crates/kiri/src/b.rs::test_b"])
            self.assertEqual(
                reg.main(["--repo", str(root), "--require-prefix", "crates/kiri/src/a.rs::"]),
                0,
            )
            self.assertEqual(
                reg.main(["--repo", str(root), "--require-prefix", "crates/kiri/src/missing.rs::"]),
                1,
            )

            # Invalid git ref (1-commit repo has no HEAD^1) falls back to full scan and catches broken rows.
            (root / "crates/kiri/src/b.rs").write_text("// deleted test_b\n", encoding="utf-8")
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)
            (root / "crates/kiri/src/b.rs").write_text("#[test]\nfn test_b() {}\n", encoding="utf-8")

            # Closing issues gate reads tests/regressions/*.tsv too.
            self.assertEqual(
                gates.check_closing_issues(root, commit_messages=["Fix #10 and closes #13"]),
                [],
            )
            missing_errs = gates.check_closing_issues(root, commit_messages=["Fix #999"])
            self.assertEqual(len(missing_errs), 1)
            self.assertIn("tests/regressions/", missing_errs[0])

            # Adding a new row targeting an UNTOUCHED Rust file must still be verified in --changed mode.
            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/a.rs::test_a\t#10\ta broke\n"
                "crates/kiri/src/b.rs::test_b\t#11\tb broke\n"
                "crates/kiri/src/b.rs::nonexistent_on_untouched_b\t#15\tbad new row\n",
                encoding="utf-8",
            )
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Add bad row for untouched b.rs")
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)

            # Fix the new row by adding test_a2 in a.rs + registering it: only touched/new rows verified.
            (root / "crates/kiri/src/a.rs").write_text(
                "#[test]\nfn test_a() {}\n#[test]\nfn test_a2() {}\n",
                encoding="utf-8",
            )
            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/a.rs::test_a\t#10\ta broke\n"
                "crates/kiri/src/a.rs::test_a2\t#15\ta2 broke\n"
                "crates/kiri/src/b.rs::test_b\t#11\tb broke\n",
                encoding="utf-8",
            )
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Add valid test_a2")

            changed = reg.git_changed_files(root, "HEAD^1", "HEAD")
            base_lines = reg.git_base_lines(root, "HEAD^1", ["tests/regressions/core.tsv"])
            rows, checked, errors = reg.check_table(
                root,
                changed_files=changed,
                base_lines_by_table=base_lines,
                return_checked=True,
            )
            self.assertEqual(errors, [])
            self.assertEqual(rows, 6)
            self.assertEqual(checked, 2)

            # Target-side regressions WITHOUT touching any .tsv are caught for Rust, shell, UI, and kernel patches.
            (root / "crates/kiri/src/b.rs").write_text("#[test]\nfn renamed_b() {}\n", encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Rename test_b")
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)
            (root / "crates/kiri/src/b.rs").write_text("#[test]\nfn test_b() {}\n", encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Restore test_b")

            (root / "tests/e2e.sh").write_text('#!/bin/bash\nt other-check "ok"\n', encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Remove sh-one")
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)
            (root / "tests/e2e.sh").write_text('#!/bin/bash\nt sh-one "ok"\n', encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Restore sh-one")

            (root / "tests/ui/page.js").write_text("console.log('no report');\n", encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Drop report() from UI test")
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)
            (root / "tests/ui/page.js").write_text('report(["PASS ok"]);\n', encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Restore UI test")

            (root / "guest/kernel/patches/0001-a.patch").unlink()
            git(root, "add", "-A")
            git(root, "commit", "-q", "-m", "Delete kernel patch")
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)
            (root / "guest/kernel/patches/0001-a.patch").write_text("diff\n", encoding="utf-8")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Restore kernel patch")

            # FULL_SCAN_TRIGGERS (e.g. scripts/ui-test.py changed) forces a full scan.
            (root / "crates/kiri/src/b.rs").write_text("// broken without git change in b.rs\n", encoding="utf-8")
            _, checked_trigger, errs_trigger = reg.check_table(
                root,
                changed_files={"scripts/ui-test.py"},
                return_checked=True,
            )
            self.assertEqual(checked_trigger, 6)
            self.assertTrue(any("no #[test] fn test_b" in e for e in errs_trigger), errs_trigger)
            (root / "crates/kiri/src/b.rs").write_text("#[test]\nfn test_b() {}\n", encoding="utf-8")

            # Non-canonical Rust path and cross-file duplicates are rejected in --changed mode.
            (root / "tests/regressions/suites.tsv").write_text(
                "sh-one\t#12\tshell broke\n"
                "tests/ui/page.js\t#13\tui broke\n"
                "guest/kernel/patches/0001-a.patch\t#14\tkernel broke\n"
                "crates/kiri//src/a.rs::test_a\t#16\tnon-canonical path\n"
                "crates/kiri/src/a.rs::test_a\t#17\tduplicate across files\n",
                encoding="utf-8",
            )
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "Bad path and duplicate")
            changed = reg.git_changed_files(root, "HEAD^1", "HEAD")
            base_lines = reg.git_base_lines(root, "HEAD^1", ["tests/regressions/suites.tsv"])
            _, errors = reg.check_table(root, changed_files=changed, base_lines_by_table=base_lines)
            self.assertTrue(any("Rust check must be" in e for e in errors), errors)
            self.assertTrue(any("listed twice" in e for e in errors), errors)

            # Restore clean suites.tsv, then check layout rejections: non-.tsv, hidden .tsv, empty, symlinks, dual layout.
            (root / "tests/regressions/suites.tsv").write_text(
                "sh-one\t#12\tshell broke\n"
                "tests/ui/page.js\t#13\tui broke\n"
                "guest/kernel/patches/0001-a.patch\t#14\tkernel broke\n",
                encoding="utf-8",
            )
            (root / "tests/regressions/notes.txt").write_text("oops\n", encoding="utf-8")
            _, errors = reg.check_table(root)
            self.assertTrue(any("only non-hidden *.tsv files are allowed" in e for e in errors), errors)
            self.assertEqual(reg.main(["--repo", str(root), "--list-prefix", "crates/"]), 1)
            (root / "tests/regressions/notes.txt").unlink()

            (root / "tests/regressions/.hidden.tsv").write_text("sh-one\t#99\thidden\n", encoding="utf-8")
            _, errors = reg.check_table(root)
            self.assertTrue(any("only non-hidden *.tsv files are allowed" in e for e in errors), errors)
            self.assertEqual(gates.regressions_issues(root / "tests/regressions"), {"#10", "#11", "#12", "#13", "#14", "#15"})
            (root / "tests/regressions/.hidden.tsv").unlink()

            (root / "tests/regressions/link.tsv").symlink_to(root / "tests/regressions/core.tsv")
            _, errors = reg.check_table(root)
            self.assertTrue(any("symlinked entry" in e for e in errors), errors)
            (root / "tests/regressions/link.tsv").unlink()

            # Symlinked Rust file and symlinked parent directory are rejected even in --changed mode when untouched.
            (root / "crates/kiri/src/real.rs").write_text("#[test]\nfn sym_fn() {}\n", encoding="utf-8")
            (root / "crates/kiri/src/sym.rs").symlink_to(root / "crates/kiri/src/real.rs")
            (root / "crates/kiri/src/realdir").mkdir()
            (root / "crates/kiri/src/realdir/sub.rs").write_text("#[test]\nfn sub_fn() {}\n", encoding="utf-8")
            (root / "crates/kiri/src/symdir").symlink_to(root / "crates/kiri/src/realdir")
            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/a.rs::test_a\t#10\ta broke\n"
                "crates/kiri/src/sym.rs::sym_fn\t#18\tsymlink file\n"
                "crates/kiri/src/symdir/sub.rs::sub_fn\t#19\tsymlink parent\n",
                encoding="utf-8",
            )
            _, errors = reg.check_table(root, changed_files=set())
            self.assertEqual(sum("symlinked Rust path" in e for e in errors), 2, errors)
            (root / "crates/kiri/src/sym.rs").unlink()
            (root / "crates/kiri/src/real.rs").unlink()
            (root / "crates/kiri/src/symdir").unlink()
            (root / "crates/kiri/src/realdir/sub.rs").unlink()
            (root / "crates/kiri/src/realdir").rmdir()

            # Symlinked shell suite is rejected and hidden .hidden.sh cannot satisfy shell checks.
            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/a.rs::test_a\t#10\ta broke\n",
                encoding="utf-8",
            )
            (root / "tests/sym.sh").symlink_to(root / "tests/e2e.sh")
            _, errors = reg.check_table(root)
            self.assertTrue(any("symlinked shell suite" in e for e in errors), errors)
            (root / "tests/sym.sh").unlink()

            (root / "tests/.hidden.sh").write_text('#!/bin/bash\nt hidden-only "ok"\n', encoding="utf-8")
            (root / "tests/regressions/suites.tsv").write_text(
                "sh-one\t#12\tshell broke\n"
                "hidden-only\t#20\thidden shell\n"
                "tests/ui/page.js\t#13\tui broke\n"
                "guest/kernel/patches/0001-a.patch\t#14\tkernel broke\n",
                encoding="utf-8",
            )
            _, errors = reg.check_table(root)
            self.assertTrue(any("no check named hidden-only" in e for e in errors), errors)
            (root / "tests/.hidden.sh").unlink()
            (root / "tests/regressions/suites.tsv").write_text(
                "sh-one\t#12\tshell broke\n"
                "tests/ui/page.js\t#13\tui broke\n"
                "guest/kernel/patches/0001-a.patch\t#14\tkernel broke\n",
                encoding="utf-8",
            )

            # Symlinked scripts/ parent for ui-test.py is rejected.
            real_scripts = root / "real-scripts"
            (root / "scripts").rename(real_scripts)
            (root / "scripts").symlink_to(real_scripts)
            _, errors = reg.check_table(root)
            self.assertTrue(any("not discovered by scripts/ui-test.py" in e for e in errors), errors)
            (root / "scripts").unlink()
            real_scripts.rename(root / "scripts")

            # A comment-only TSV alongside a populated TSV is rejected.
            (root / "tests/regressions/empty.tsv").write_text("# comment only\n", encoding="utf-8")
            _, errors = reg.check_table(root)
            self.assertTrue(any("empty.tsv: regressions table has no entries" in e for e in errors), errors)
            (root / "tests/regressions/empty.tsv").unlink()

            # Dual layout (including a broken symlink) is rejected by both checker and PR issue gate.
            (root / "tests/regressions.tsv").symlink_to(root / "tests/does-not-exist.tsv")
            _, errors = reg.check_table(root)
            self.assertTrue(any("both exist" in e for e in errors), errors)
            self.assertEqual(len(gates.check_closing_issues(root, commit_messages=["Fix #10"])), 1)
            (root / "tests/regressions.tsv").unlink()

            # Symlinked tests/ parent is rejected by both checker and PR issue gate.
            real_tests = root / "real-tests"
            (root / "tests").rename(real_tests)
            (root / "tests").symlink_to(real_tests)
            _, errors = reg.check_table(root)
            self.assertTrue(any("symlinked tests directory" in e for e in errors), errors)
            self.assertEqual(len(gates.check_closing_issues(root, commit_messages=["Fix #10"])), 1)
            (root / "tests").unlink()
            real_tests.rename(root / "tests")

            # Symlinked regressions directory is rejected.
            real_reg = root / "tests/real-reg"
            (root / "tests/regressions").rename(real_reg)
            (root / "tests/regressions").symlink_to(real_reg)
            _, errors = reg.check_table(root)
            self.assertTrue(any("symlinked regressions directory" in e for e in errors), errors)
            self.assertEqual(len(gates.check_closing_issues(root, commit_messages=["Fix #10"])), 1)

    def test_migration_from_single_file_to_directory_verifies_all_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for d in ("tests", "crates/kiri/src"):
                (root / d).mkdir(parents=True)
            (root / "crates/kiri/src/lib.rs").write_text("#[test]\nfn good_fn() {}\n", encoding="utf-8")
            (root / "tests/regressions.tsv").write_text(
                "crates/kiri/src/lib.rs::good_fn\t#1\tok\n",
                encoding="utf-8",
            )
            for cmd in (
                ["git", "init", "-q"],
                ["git", "config", "user.email", "ci@example.com"],
                ["git", "config", "user.name", "CI"],
                ["git", "config", "commit.gpgsign", "false"],
                ["git", "add", "."],
                ["git", "commit", "-q", "-m", "Legacy table"],
            ):
                subprocess.run(cmd, cwd=root, check=True)

            (root / "tests/regressions.tsv").unlink()
            (root / "tests/regressions").mkdir()
            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/lib.rs::good_fn\t#1\tok\n"
                "crates/kiri/src/lib.rs::missing_fn\t#2\tbad\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "Migrate to dir"], cwd=root, check=True)
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD^1", "HEAD"]), 1)

            (root / "tests/regressions/core.tsv").write_text(
                "crates/kiri/src/lib.rs::good_fn\t#1\tok\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "Fix migrated dir"], cwd=root, check=True)
            changed = reg.git_changed_files(root, "HEAD~2", "HEAD")
            base_lines = reg.git_base_lines(root, "HEAD~2", ["tests/regressions/core.tsv"])
            rows, checked, errors = reg.check_table(
                root,
                changed_files=changed,
                base_lines_by_table=base_lines,
                return_checked=True,
            )
            self.assertEqual((rows, checked, errors), (1, 1, []))
            self.assertEqual(reg.main(["--repo", str(root), "--changed", "HEAD~2", "HEAD"]), 0)

    def test_regressions_sh_reads_both_single_file_and_directory(self):
        script = REPO / "tests/lib/regressions.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tests/lib").mkdir(parents=True)
            (root / "tests/lib/regressions.sh").write_text(script.read_text(encoding="utf-8"), encoding="utf-8")
            (root / "tests/regressions.tsv").write_text("legacy-chk\t#42\tlegacy broke\n", encoding="utf-8")
            runner = root / "tests/dummy.sh"
            runner.write_text('#!/bin/sh\nset -eu\n. "$(dirname "$0")/lib/regressions.sh"\nkiri_guard "$1"\n', encoding="utf-8")
            out_legacy = subprocess.run(["sh", str(runner), "legacy-chk"], capture_output=True, text=True, check=True)
            self.assertIn("guards: #42  legacy broke", out_legacy.stdout)

            (root / "tests/regressions.tsv").unlink()
            (root / "tests/regressions").mkdir()
            # Empty directory does not fail under set -eu.
            out_empty = subprocess.run(["sh", str(runner), "dir-chk"], capture_output=True, text=True, check=True)
            self.assertEqual(out_empty.stdout, "")

            # Multiple .tsv files and a directory named *.tsv are handled cleanly.
            (root / "tests/regressions/fake.tsv").mkdir()
            (root / "tests/regressions/a.tsv").write_text("dir-chk\t#99\tdir broke\n", encoding="utf-8")
            (root / "tests/regressions/b.tsv").write_text("other-chk\t#100\tother broke\n", encoding="utf-8")
            out_dir = subprocess.run(["sh", str(runner), "other-chk"], capture_output=True, text=True, check=True)
            self.assertIn("guards: #100  other broke", out_dir.stdout)

            # Overridden KIRI_REGRESSIONS skips root lookup (marker proves dirname is never invoked).
            bad_bin = root / "bad-bin"
            bad_bin.mkdir()
            dirname_marker = root / "dirname-called"
            bad_dirname = bad_bin / "dirname"
            bad_dirname.write_text(f'#!/bin/sh\necho called > "{dirname_marker}"\nexit 99\n', encoding="utf-8")
            bad_dirname.chmod(0o755)
            env = dict(
                os.environ,
                KIRI_REGRESSIONS=str(root / "tests/regressions/a.tsv"),
                PATH=f"{bad_bin}:{os.environ.get('PATH', '')}",
            )
            out_env = subprocess.run(
                ["sh", "-eu", "-c", f'. "{root}/tests/lib/regressions.sh"; kiri_guard dir-chk', "-sh"],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            self.assertFalse(dirname_marker.exists())
            self.assertIn("guards: #99  dir broke", out_env.stdout)


if __name__ == "__main__":
    unittest.main()
