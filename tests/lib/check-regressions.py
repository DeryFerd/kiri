#!/usr/bin/env python3
"""The regressions table (tests/regressions/*.tsv or tests/regressions.tsv)
must name only checks that CI or the suites actually execute. Each non-comment
line has three tab-separated columns: check name, issue or pull request (#N),
and one line describing what broke.

Allowed check names:
  - NAME (no `/` or `::`): a named check in `tests/*.sh` (`t`, `code`, `check`,
    or `selected`).
  - `tests/ui/<file>.js`: a page test discovered and run by `scripts/ui-test.py`
    (not `fixture.js`, and calling `report(`).
  - `<crates|xtask>/.../<file>.rs::<test_fn>`: a Rust `#[test]` function in that
    file, not marked `#[ignore]`.
  - `guest/kernel/patches/<file>.patch`: a guest kernel patch checked by the
    kernel build.

Reads the repository files only (no engine, no network); prints any problem and
exits 1 if anything is wrong.

    python3 tests/lib/check-regressions.py
    python3 tests/lib/check-regressions.py --changed HEAD^1 HEAD
    python3 tests/lib/check-regressions.py --list-prefix crates/kiri/src/ui/compose.rs::
"""
import argparse
import os
import pathlib
import re
import subprocess
import sys

TESTS = pathlib.Path(__file__).resolve().parent.parent
REPO = TESTS.parent
TABLE = TESTS / "regressions.tsv"
TABLE_DIR = TESTS / "regressions"

IDENT = re.compile(r"[^\W\d]\w*")
RAW_STR = re.compile(r'(?:b|c)?r(#*)"')
NUMBER = re.compile(r"\d[\w]*(?:\.\d[\w]*)?")
SHELL_RUN = re.compile(r'(?:^|[\s;(&|])(?:t|code|check|selected)\s+"?([a-z0-9][a-z0-9_-]*)"?\s')
UI_PATH = re.compile(r"tests/ui/([A-Za-z0-9._-]+\.js)")
PATCH_PATH = re.compile(r"guest/kernel/patches/[A-Za-z0-9._-]+\.patch")
RUST_FN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FULL_SCAN_TRIGGERS = frozenset({"tests/lib/check-regressions.py", "scripts/ui-test.py"})


def _rel_posix(path, repo):
    if path.is_relative_to(repo):
        return pathlib.Path(os.path.relpath(path, repo)).as_posix()
    return str(path)


def _has_symlink_component(repo, rel_posix):
    cur = pathlib.Path(repo)
    for part in pathlib.PurePosixPath(rel_posix).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def defined_shell_checks(tests_dir, repo=None):
    names = set()
    symlinks = []
    tests_dir = pathlib.Path(tests_dir)
    if tests_dir.is_symlink():
        return names, [f"{_rel_posix(tests_dir, repo) if repo else tests_dir}: symlinked tests directory is not allowed"]
    for p in sorted(tests_dir.glob("*.sh")):
        if p.is_symlink():
            symlinks.append(f"{_rel_posix(p, repo) if repo else p}: symlinked shell suite is not allowed")
            continue
        if p.name.startswith(".") or not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("#"):
                continue
            names.update(m.group(1) for m in SHELL_RUN.finditer(line + " "))
    return names, symlinks


def discovered_ui_tests(repo):
    repo = pathlib.Path(repo)
    ui_dir = repo / "tests/ui"
    if _has_symlink_component(repo, "tests/ui") or not ui_dir.is_dir():
        return set()
    runner = repo / "scripts/ui-test.py"
    if _has_symlink_component(repo, "scripts/ui-test.py") or not runner.is_file():
        return set()
    return {
        f"tests/ui/{entry.name}"
        for entry in sorted(ui_dir.iterdir())
        if not entry.is_symlink() and entry.is_file() and entry.name.endswith(".js") and entry.name != "fixture.js"
    }


def tokenize_rust(src):
    toks = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, j = 0, i
            while j < n:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            if depth != 0:
                raise ValueError("unclosed block comment")
            i = j
        elif (m := RAW_STR.match(src, i)) is not None:
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            if j < 0:
                raise ValueError("unclosed raw string")
            toks.append(("str", src[i : j + len(close)]))
            i = j + len(close)
        elif c == '"' or (c in "bc" and src.startswith('"', i + 1)):
            j = i + (1 if c == '"' else 2)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                raise ValueError("unclosed string")
            toks.append(("str", src[i : j + 1]))
            i = j + 1
        elif c == "'" or (c == "b" and src.startswith("'", i + 1)):
            q = i if c == "'" else i + 1
            if src.startswith("\\", q + 1):
                j = src.find("'", q + 3)
                if j < 0 or "\n" in src[q:j]:
                    raise ValueError("unclosed char literal")
                toks.append(("char", src[i : j + 1]))
                i = j + 1
            elif q + 2 < n and src[q + 2] == "'" and src[q + 1] != "\n":
                toks.append(("char", src[i : q + 3]))
                i = q + 3
            elif c == "'" and (m := IDENT.match(src, q + 1)) is not None:
                toks.append(("life", src[i : m.end()]))
                i = m.end()
            else:
                toks.append(("punct", c))
                i += 1
        elif c == "r" and src.startswith("#", i + 1) and (m := IDENT.match(src, i + 2)) is not None:
            toks.append(("ident", src[i + 2 : m.end()]))
            i = m.end()
        elif (m := IDENT.match(src, i)) is not None:
            toks.append(("ident", m.group()))
            i = m.end()
        elif c.isdigit():
            m = NUMBER.match(src, i)
            toks.append(("num", m.group()))
            i = m.end()
        else:
            toks.append(("punct", c))
            i += 1
    return toks


def match_brackets(toks):
    opens, closes = "([{", ")]}"
    pairs, stack = {}, []
    for idx, (kind, text) in enumerate(toks):
        if kind != "punct":
            continue
        if text in opens:
            stack.append(idx)
        elif text in closes:
            if not stack or opens.index(toks[stack[-1]][1]) != closes.index(text):
                raise ValueError(f"unbalanced {text!r}")
            o = stack.pop()
            pairs[o], pairs[idx] = idx, o
    if stack:
        raise ValueError(f"unclosed {toks[stack[-1]][1]!r}")
    return pairs


def _attr_is_test(tokens):
    names = [t for k, t in tokens if k == "ident"]
    if not names:
        return False
    if tokens[0] == ("ident", "test") and len(tokens) == 1:
        return True
    if tokens[-1] == ("ident", "test") and all(
        t in ((("punct", "::")),) or k == "ident" for k, t in tokens[:-1]
    ):
        return True
    if tokens[0] == ("ident", "cfg_attr") and ("ident", "test") in tokens[1:]:
        return True
    return False


def _attr_is_ignore(tokens):
    if not tokens:
        return False
    if tokens[0] == ("ident", "ignore"):
        return True
    if tokens[0] == ("ident", "cfg_attr") and ("ident", "ignore") in tokens[1:]:
        return True
    return False


def rust_tests_in_file(path):
    """Returns dict of fn_name -> is_ignored for every #[test] fn in `path`."""
    toks = tokenize_rust(path.read_text(encoding="utf-8"))
    pairs = match_brackets(toks)
    found = {}
    i, n = 0, len(toks)
    while i < n:
        attrs = []
        while (
            i + 1 < n
            and toks[i] == ("punct", "#")
            and toks[i + 1] == ("punct", "[")
            and (i + 1) in pairs
        ):
            close = pairs[i + 1]
            attrs.append(toks[i + 2 : close])
            i = close + 1
        if attrs and i < n:
            j = i
            if j < n and toks[j] == ("ident", "pub"):
                j += 1
                if j < n and toks[j] == ("punct", "(") and j in pairs:
                    j = pairs[j] + 1
            while j < n and toks[j][0] == "ident" and toks[j][1] in ("async", "unsafe", "const", "extern"):
                j += 1
                if j < n and toks[j][0] == "str":
                    j += 1
            if j + 1 < n and toks[j] == ("ident", "fn") and toks[j + 1][0] == "ident":
                fn_name = toks[j + 1][1]
                if any(_attr_is_test(a) for a in attrs):
                    ignored = any(_attr_is_ignore(a) for a in attrs)
                    found[fn_name] = found.get(fn_name, False) or ignored
                i = j + 2
                continue
        i += 1
    return found


def discover_tables(repo=REPO, table_path=None):
    repo = pathlib.Path(repo)
    if table_path is not None:
        target = pathlib.Path(table_path)
        rel_target = _rel_posix(target, repo)
        if target.is_symlink() or (
            target.is_relative_to(repo) and _has_symlink_component(repo, rel_target)
        ):
            return [], [f"{rel_target}: symlinked regressions table or directory is not allowed"]
        if target.is_dir():
            files = []
            errors = []
            for entry in sorted(target.iterdir()):
                rel = _rel_posix(entry, repo)
                if entry.is_symlink():
                    errors.append(f"{rel}: symlinked entry in regressions directory is not allowed")
                elif entry.is_file() and entry.name.endswith(".tsv") and not entry.name.startswith("."):
                    files.append(entry)
                else:
                    errors.append(
                        f"{rel}: unexpected entry in regressions directory (only non-hidden *.tsv files are allowed)"
                    )
            if not files and not errors:
                errors.append(f"{rel_target}: no *.tsv files found")
            return files, errors
        if target.is_file():
            return [target], []
        return [], [f"{rel_target}: regressions table not found"]

    reg_dir = repo / "tests/regressions"
    legacy = repo / "tests/regressions.tsv"
    if (repo / "tests").is_symlink():
        return [], ["tests: symlinked tests directory is not allowed"]
    reg_present = reg_dir.exists() or reg_dir.is_symlink()
    legacy_present = legacy.exists() or legacy.is_symlink()
    if reg_present and legacy_present:
        return [], ["tests/regressions/ and tests/regressions.tsv both exist; keep only one"]
    if reg_dir.is_symlink():
        return [], ["tests/regressions: symlinked regressions directory is not allowed"]
    if legacy.is_symlink():
        return [], ["tests/regressions.tsv: symlinked regressions table is not allowed"]
    if reg_dir.is_dir():
        return discover_tables(repo, reg_dir)
    if legacy.is_file():
        return [legacy], []
    return [], ["no tests/regressions/*.tsv or tests/regressions.tsv found"]


def git_changed_files(repo, base, head):
    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only", "--no-renames", "-z", base, head],
        capture_output=True,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return {p for p in raw.split("\0") if p}


def git_base_lines(repo, base, rel_paths):
    out = {}
    for rel in rel_paths:
        proc = subprocess.run(
            ["git", "-C", str(repo), "cat-file", "blob", f"{base}:{rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            out[rel] = set(proc.stdout.splitlines())
        else:
            out[rel] = set()
    return out


def _is_top_level_test_shell(path):
    parts = pathlib.PurePosixPath(path).parts
    return len(parts) == 2 and parts[0] == "tests" and parts[1].endswith(".sh")


def list_checks_with_prefix(prefix, repo=REPO, table_path=None):
    tables, errors = discover_tables(repo, table_path)
    if errors:
        return [], errors
    found = []
    seen = set()
    for table in tables:
        for line in table.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) == 3 and re.fullmatch(r"#[0-9]+", cols[1]) and cols[2].strip():
                name = cols[0]
                if name.startswith(prefix) and name not in seen:
                    seen.add(name)
                    found.append(name)
    found.sort()
    return found, []


def check_table(
    repo=REPO,
    table_path=None,
    changed_files=None,
    base_lines_by_table=None,
    return_checked=False,
    require_prefixes=(),
):
    repo = pathlib.Path(repo)
    tables, disc_errors = discover_tables(repo, table_path)
    if disc_errors:
        return (0, 0, disc_errors) if return_checked else (0, disc_errors)

    full_scan = changed_files is None
    if not full_scan and (FULL_SCAN_TRIGGERS & changed_files):
        full_scan = True
    shell_files_changed = full_scan or any(_is_top_level_test_shell(p) for p in changed_files)

    shell_checks = None
    ui_tests = None
    rust_cache = {}
    errors = []
    seen = {}
    rows = 0
    checked = 0

    for table in tables:
        rel_table = _rel_posix(table, repo)
        table_changed = (not full_scan) and (rel_table in changed_files)
        base_lines = None
        if table_changed and base_lines_by_table is not None:
            base_lines = base_lines_by_table.get(rel_table)
        table_rows = 0

        for n, line in enumerate(table.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            rows += 1
            table_rows += 1
            cols = line.split("\t")
            where = f"{rel_table}:{n}"
            if len(cols) != 3 or not re.fullmatch(r"#[0-9]+", cols[1]) or not cols[2].strip():
                errors.append(f"{where}: want NAME<tab>#N<tab>what broke, got {line!r}")
                continue
            name = cols[0]
            if name in seen:
                errors.append(f"{where}: {name} is listed twice (first at {seen[name]})")
            else:
                seen[name] = where

            row_changed = table_changed and (base_lines is None or line not in base_lines)

            if "::" in name:
                parts = name.split("::")
                if len(parts) != 2:
                    errors.append(f"{where}: want <rust_file.rs>::<test_fn>, got {name!r}")
                    continue
                rs_rel, fn_name = parts
                norm = pathlib.PurePosixPath(rs_rel)
                if (
                    ".." in norm.parts
                    or rs_rel != norm.as_posix()
                    or not rs_rel.endswith(".rs")
                    or not rs_rel.startswith(("crates/", "xtask/"))
                    or not RUST_FN.fullmatch(fn_name)
                ):
                    errors.append(
                        f"{where}: Rust check must be <crates|xtask>/.../<file>.rs::<test_fn>, got {name!r}"
                    )
                    continue
                if _has_symlink_component(repo, rs_rel):
                    errors.append(f"{where}: symlinked Rust path {rs_rel} is not allowed")
                    continue
                if not (full_scan or row_changed or rs_rel in changed_files):
                    continue
                checked += 1
                rs_path = repo / rs_rel
                if not rs_path.is_file():
                    errors.append(f"{where}: no Rust file {rs_rel}")
                    continue
                if rs_rel not in rust_cache:
                    try:
                        rust_cache[rs_rel] = rust_tests_in_file(rs_path)
                    except ValueError as exc:
                        errors.append(f"{where}: cannot scan {rs_rel}: {exc}")
                        rust_cache[rs_rel] = None
                        continue
                tests = rust_cache[rs_rel]
                if tests is None:
                    continue
                if fn_name not in tests:
                    errors.append(f"{where}: no #[test] fn {fn_name} in {rs_rel}")
                elif tests[fn_name]:
                    errors.append(f"{where}: #[test] fn {fn_name} in {rs_rel} is marked #[ignore]")
            elif "/" in name:
                if UI_PATH.fullmatch(name):
                    if _has_symlink_component(repo, name):
                        errors.append(f"{where}: symlinked UI test path {name} is not allowed")
                        continue
                    if not (full_scan or row_changed or name in changed_files):
                        continue
                    checked += 1
                    if ui_tests is None:
                        ui_tests = discovered_ui_tests(repo)
                    ui_file = repo / name
                    if not ui_file.is_file():
                        errors.append(f"{where}: no UI test file {name}")
                    elif name not in ui_tests:
                        errors.append(f"{where}: {name} is not discovered by scripts/ui-test.py")
                    elif "report(" not in ui_file.read_text(encoding="utf-8"):
                        errors.append(f"{where}: UI test {name} never calls report()")
                elif PATCH_PATH.fullmatch(name):
                    if _has_symlink_component(repo, name):
                        errors.append(f"{where}: symlinked kernel patch path {name} is not allowed")
                        continue
                    if not (full_scan or row_changed or name in changed_files):
                        continue
                    checked += 1
                    if not (repo / name).is_file():
                        errors.append(f"{where}: no kernel patch {name}")
                elif name.endswith(".rs"):
                    errors.append(
                        f"{where}: bare Rust file {name} is not allowed; name a concrete #[test] as {name}::<test_fn>"
                    )
                else:
                    errors.append(
                        f"{where}: {name} is not an executed CI check (use a tests/*.sh check name, "
                        "tests/ui/<file>.js, <rust_file.rs>::<test_fn>, or guest/kernel/patches/<file>.patch)"
                    )
            else:
                if not (full_scan or row_changed or shell_files_changed):
                    continue
                checked += 1
                if shell_checks is None:
                    shell_checks, shell_errs = defined_shell_checks(repo / "tests", repo)
                    errors.extend(shell_errs)
                if name not in shell_checks:
                    errors.append(f"{where}: no check named {name} in tests/*.sh")

        if table_rows == 0:
            errors.append(f"{rel_table}: regressions table has no entries")

    if rows == 0 and not any(e.endswith(": regressions table has no entries") for e in errors):
        errors.append("regressions table has no entries")
    for prefix in require_prefixes:
        if not any(name.startswith(prefix) for name in seen):
            errors.append(f"regressions table must list at least one check starting with {prefix}")

    return (rows, checked, errors) if return_checked else (rows, errors)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=REPO)
    parser.add_argument(
        "--changed",
        nargs=2,
        metavar=("BASE", "HEAD"),
        help="Validate syntax/duplicates across all tables and target existence for changed rows and files",
    )
    parser.add_argument(
        "--list-prefix",
        metavar="PREFIX",
        help="Print registered check names starting with PREFIX, one per line",
    )
    parser.add_argument(
        "--require-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="Fail unless at least one registered check starts with PREFIX (repeatable)",
    )
    args = parser.parse_args(argv)

    if args.list_prefix is not None:
        names, errors = list_checks_with_prefix(args.list_prefix, args.repo)
        for err in errors:
            print(err, file=sys.stderr)
        if errors:
            return 1
        for name in names:
            print(name)
        return 0

    changed_files = None
    base_lines_by_table = None
    if args.changed is not None:
        base, head = args.changed
        changed_files = git_changed_files(args.repo, base, head)
        if changed_files is not None and not (FULL_SCAN_TRIGGERS & changed_files):
            tables, _ = discover_tables(args.repo)
            touched_tables = [
                _rel_posix(t, args.repo)
                for t in tables
                if _rel_posix(t, args.repo) in changed_files
            ]
            if touched_tables:
                base_lines_by_table = git_base_lines(args.repo, base, touched_tables)

    rows, checked, errors = check_table(
        args.repo,
        changed_files=changed_files,
        base_lines_by_table=base_lines_by_table,
        return_checked=True,
        require_prefixes=args.require_prefix,
    )
    for err in errors:
        print(err)
    if changed_files is not None and not (FULL_SCAN_TRIGGERS & changed_files):
        print(
            f"{rows} regression checks listed ({checked} verified for changed files), "
            f"{len(errors)} problem(s)"
        )
    else:
        print(f"{rows} regression checks listed, {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
