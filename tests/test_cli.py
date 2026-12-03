import json
import os
import shutil
import subprocess

import pytest

from pii_core import cli, fingerprint, synthetic


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def run(capsys, *args):
    code = cli.main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_clean_file_passes(repo, capsys):
    (repo / "seed.sql").write_text("INSERT INTO users VALUES ('alice', 'order 1234');\n")
    code, out, err = run(capsys, ".")
    assert code == 0
    assert "0 blocking" in err


def test_real_looking_aadhaar_blocks_and_output_is_redacted(repo, capsys, valid_aadhaar):
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "users.csv").write_text(f"name,aadhaar\nA,{valid_aadhaar}\n")
    code, out, err = run(capsys, ".")
    assert code == 1
    assert "fixtures/users.csv:2: aadhaar" in out
    assert f"XXXX XXXX {valid_aadhaar[-4:]}" in out
    assert valid_aadhaar not in out + err


def test_bad_checksum_does_not_block(repo, capsys, bad_aadhaar):
    (repo / "t.txt").write_text(f"invoice {bad_aadhaar}\n")
    code, out, err = run(capsys, "t.txt", "--show-rejected")
    assert code == 0
    assert "verhoeff-fail" in out


def test_inline_marker_suppresses(repo, capsys, valid_aadhaar):
    (repo / "t.py").write_text(f'AADHAAR = "{valid_aadhaar}"  # pii-scan:allow synthetic\n')
    code, _, err = run(capsys, "t.py")
    assert code == 0 and "1 allowlisted" in err


def test_allowlist_fingerprint_and_path(repo, capsys, valid_aadhaar, rng):
    pan = synthetic.pan(rng)
    (repo / "a.txt").write_text(f"{valid_aadhaar}\n")
    (repo / "vendor").mkdir()
    (repo / "vendor" / "b.txt").write_text(f"{pan}\n")

    code, fp_out, _ = run(capsys, "--fingerprint", valid_aadhaar)
    assert code == 0 and fp_out.startswith("sha256:")
    (repo / ".pii-allowlist").write_text(fp_out.split()[0] + "\npath:vendor/*\n")

    code, _, err = run(capsys, ".")
    assert code == 0, err


def test_allowlist_rejects_garbage(repo, capsys):
    (repo / ".pii-allowlist").write_text("1234\n")
    (repo / "a.txt").write_text("x\n")
    with pytest.raises(SystemExit) as e:
        cli.main(["."])
    assert e.value.code == 2
    assert ".pii-allowlist:1: expected" in capsys.readouterr().err


def test_fail_on_filters_kinds(repo, capsys, rng):
    (repo / "a.txt").write_text(f"pan {synthetic.pan(rng)}\n")
    assert run(capsys, "a.txt", "--fail-on", "aadhaar")[0] == 0
    assert run(capsys, "a.txt", "--fail-on", "pan")[0] == 1


def test_binary_skipped(repo, capsys, valid_aadhaar):
    (repo / "a.bin").write_bytes(b"\x00\x01" + valid_aadhaar.encode())
    assert run(capsys, ".")[0] == 0


def test_skip_dirs(repo, capsys, valid_aadhaar):
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "x.txt").write_text(valid_aadhaar)
    assert run(capsys, ".")[0] == 0


def test_json_output(repo, capsys, valid_aadhaar):
    (repo / "a.txt").write_text(f"{valid_aadhaar}\n")
    code, out, _ = run(capsys, "a.txt", "--format", "json")
    data = json.loads(out)
    assert code == 1
    assert data["blocked"][0]["kind"] == "aadhaar"
    assert valid_aadhaar not in out


def test_json_report_has_no_fingerprints(repo, capsys, rng, bad_aadhaar):
    # An unsalted sha256 of a 10-digit mobile is brute-forced in seconds, so a
    # fingerprint in an archived report gives the number back. Rejected
    # candidates can be real numbers too (no phone word, a typo'd Aadhaar).
    mobile = synthetic.mobile(rng)
    (repo / "notes.txt").write_text(f"Customer mobile: +91 {mobile}\ninvoice {bad_aadhaar}\n")
    code, out, _ = run(capsys, "notes.txt", "--format", "json")
    data = json.loads(out)
    assert code == 1
    assert [e["kind"] for e in data["blocked"]] == ["mobile"]
    assert [e["kind"] for e in data["rejected"]] == ["aadhaar"]
    for entry in data["blocked"] + data["rejected"]:
        assert "fingerprint" not in entry
    for value in (mobile, bad_aadhaar):
        assert value not in out
        assert fingerprint(value) not in out


def test_fingerprint_flag_still_allowlists_without_json_fingerprints(repo, capsys, rng):
    # Allowlisting gets the hash from --fingerprint, never from a report.
    mobile = synthetic.mobile(rng)
    (repo / "notes.txt").write_text(f"Customer mobile: +91 {mobile}\n")
    code, fp_out, _ = run(capsys, "--fingerprint", mobile)
    assert code == 0
    assert fp_out == f"sha256:{fingerprint(mobile)}  # mobile +91 XXXXXX{mobile[-4:]}\n"
    (repo / ".pii-allowlist").write_text(fp_out)
    code, out, _ = run(capsys, "notes.txt", "--format", "json")
    data = json.loads(out)
    assert code == 0
    assert data["blocked"] == [] and data["allowlisted"] == 1


def test_no_args_is_usage_error(repo, capsys):
    assert run(capsys)[0] == 2


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


@pytest.fixture
def git(repo):
    """Run git in the test repo with no user/system config. Returns stdout."""
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
    }

    def g(*args, stdin: bytes | None = None) -> bytes:
        return subprocess.run(["git", *args], check=True, capture_output=True, env=env, input=stdin).stdout

    g("init", "-q")
    return g


def stage_blob(git, path: bytes, content: bytes, mode: str = "100644") -> None:
    """Put `content` in the index at `path` without touching the working tree."""
    oid = git("hash-object", "-w", "--stdin", stdin=content).strip()
    git("update-index", "--add", "--cacheinfo", b"%s,%s,%s" % (mode.encode(), oid, path))


@needs_git
def test_staged_reads_index_not_worktree(repo, capsys, valid_aadhaar):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    g = lambda *a: subprocess.run(["git", *a], check=True, capture_output=True, env=env)  # noqa: E731
    g("init", "-q")
    (repo / "seed.csv").write_text(f"aadhaar\n{valid_aadhaar}\n")
    g("add", "seed.csv")
    (repo / "seed.csv").write_text("aadhaar\nremoved-in-worktree\n")  # unstaged fix
    assert run(capsys, "--staged")[0] == 1  # still blocked: the index has PII

    g("add", "seed.csv")
    assert run(capsys, "--staged")[0] == 0
    assert run(capsys, "--all")[0] == 0


@needs_git
def test_staged_skips_submodules(repo, capsys, git):
    # A gitlink entry, as `git submodule add` creates. Its commit isn't in this
    # repo, so there is nothing to read; it used to crash the hook.
    git("update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",vendor/lib")
    stage_blob(git, b"README.md", b"hello\n")
    code, _, err = run(capsys, "--staged")
    assert code == 0, err
    assert "1 file(s) scanned" in err


@needs_git
def test_staged_file_named_like_a_revision(repo, capsys, git, valid_aadhaar):
    # `git show :1:x` would mean "stage 1 of x"; blobs must be read by id.
    stage_blob(git, b"1:x", f"aadhaar {valid_aadhaar}\n".encode())
    stage_blob(git, b"x", b"clean\n")
    code, out, err = run(capsys, "--staged")
    assert code == 1, err
    assert out.startswith("1:x:1: aadhaar")


@needs_git
def test_staged_rename_scans_the_new_path(repo, capsys, git, valid_aadhaar):
    body = "".join(f"line {i}\n" for i in range(40))
    (repo / "old.txt").write_text(body)
    git("add", "old.txt")
    git("commit", "-qm", "base")
    git("mv", "old.txt", "new.txt")
    (repo / "new.txt").write_text(body + f"aadhaar {valid_aadhaar}\n")
    git("add", "new.txt")
    assert b"R" in git("diff", "--cached", "--name-status")
    code, out, _ = run(capsys, "--staged")
    assert code == 1
    assert out.startswith("new.txt:41: aadhaar")


@needs_git
def test_staged_type_change_is_scanned(repo, capsys, git, valid_aadhaar):
    # A symlink replaced by a regular file shows up as a type change (T), not
    # a modification (M). It used to be skipped, so PII could get through.
    stage_blob(git, b"config", b"config.example", mode="120000")
    git("commit", "-qm", "symlink")
    stage_blob(git, b"config", f"aadhaar {valid_aadhaar}\n".encode())
    assert git("diff", "--cached", "--name-status").startswith(b"T")
    code, out, _ = run(capsys, "--staged")
    assert code == 1
    assert out.startswith("config:1: aadhaar")


@needs_git
def test_file_name_that_is_not_utf8(repo, capsys, git, valid_aadhaar):
    # Linux allows any bytes in a file name. Printing one used to raise
    # UnicodeEncodeError, so the hook crashed instead of reporting.
    stage_blob(git, b"bad\xff.txt", f"aadhaar {valid_aadhaar}\n".encode())
    code, out, _ = run(capsys, "--staged")
    assert code == 1
    assert out.startswith("bad\\xff.txt:1: aadhaar")
    code, out, _ = run(capsys, "--staged", "--format", "json")
    assert json.loads(out)["blocked"][0]["path"] == "bad\\xff.txt"


@pytest.mark.parametrize("value", ["0", "-1", "ten"])
def test_max_bytes_must_be_positive(repo, capsys, value):
    # 0 used to scan nothing and -1 dropped each file's last byte, while
    # still reporting the files as scanned and exiting 0.
    (repo / "a.txt").write_text("x\n")
    with pytest.raises(SystemExit) as e:
        cli.main(["a.txt", "--max-bytes", value])
    assert e.value.code == 2


def test_max_bytes_truncates_and_warns(repo, capsys, valid_aadhaar):
    (repo / "a.txt").write_text("x" * 100 + f" {valid_aadhaar}\n")
    code, _, err = run(capsys, "a.txt", "--max-bytes", "50")
    assert code == 0
    assert "a.txt larger than limit" in err
    code, out, _ = run(capsys, "a.txt", "--max-bytes", "50", "--format", "json")
    assert json.loads(out)["truncated"] == ["a.txt"]


@pytest.mark.parametrize(
    "csv_text",
    [
        # marker on the PII's line, with a quoted note that continues below
        'name,aadhaar,note\nA,{a},"pii-scan:allow reviewed\nsecond line"\n',
        # a form feed earlier in the file
        "name,aadhaar,note\nx\x0cy,1,z\nA,{a},pii-scan:allow\n",
    ],
)
def test_allow_marker_matches_the_reported_line(repo, capsys, valid_aadhaar, csv_text):
    (repo / "seed.csv").write_text(csv_text.format(a=valid_aadhaar), newline="")
    code, _, err = run(capsys, "seed.csv")
    assert code == 0, err
    assert "1 allowlisted" in err


def test_allowlist_saved_with_a_byte_order_mark(repo, capsys, valid_aadhaar):
    (repo / "vendor").mkdir()
    (repo / "vendor" / "a.txt").write_text(f"{valid_aadhaar}\n")
    (repo / ".pii-allowlist").write_bytes(b"\xef\xbb\xbfpath:vendor/*\n")
    code, _, err = run(capsys, ".")
    assert code == 0, err


@needs_git
def test_staged_outside_a_git_repo_is_exit_2(repo, capsys, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(repo.parent))
    with pytest.raises(SystemExit) as e:
        cli.main(["--staged"])
    assert e.value.code == 2
    assert "not a git repository" in capsys.readouterr().err


def test_fingerprint_without_a_candidate_is_exit_2(repo, capsys):
    code, out, err = run(capsys, "--fingerprint", "hello")
    assert (code, out) == (2, "")
    assert "no Aadhaar/PAN/mobile/IFSC candidate" in err


def test_fail_on_ifsc_turns_ifsc_into_a_trigger(repo, capsys, rng):
    (repo / "a.txt").write_text(f"ifsc {synthetic.ifsc(rng)}\n")
    assert run(capsys, "a.txt")[0] == 0  # reported kind, but not a default trigger
    code, out, _ = run(capsys, "a.txt", "--fail-on", "ifsc")
    assert code == 1
    assert "a.txt:1: ifsc" in out


@pytest.mark.parametrize("value", ["aadhar", "", "pan,email"])
def test_fail_on_rejects_unknown_kinds(repo, capsys, value):
    (repo / "a.txt").write_text("x\n")
    with pytest.raises(SystemExit) as e:
        cli.main(["a.txt", "--fail-on", value])
    assert e.value.code == 2
    assert "kinds must be a subset of" in capsys.readouterr().err


def test_json_lists_skipped_and_truncated_files(repo, capsys, valid_aadhaar):
    (repo / "a.bin").write_bytes(b"\x00\x01" + valid_aadhaar.encode())
    (repo / "big.txt").write_text("x" * 64 + "\n")
    code, out, _ = run(capsys, "a.bin", "big.txt", "--format", "json", "--max-bytes", "16")
    data = json.loads(out)
    assert code == 0
    assert data["skipped_binary"] == ["a.bin"]
    assert data["truncated"] == ["big.txt"]
    assert data["files_scanned"] == 1
    assert data["blocked"] == data["rejected"] == []
    assert valid_aadhaar not in out


@needs_git
def test_all_from_a_subdirectory_scans_the_whole_repo(repo, capsys, git, valid_aadhaar, monkeypatch):
    # `git ls-files` only lists the current directory, so this used to scan
    # sub/ alone and pass.
    (repo / "sub").mkdir()
    (repo / "sub" / "x.txt").write_text("clean\n")
    (repo / "top.txt").write_text(f"id {valid_aadhaar}\n")
    git("add", ".")
    monkeypatch.chdir(repo / "sub")
    code, out, _ = run(capsys, "--all")
    assert code == 1
    assert [line.split(":")[0] for line in out.splitlines()] == ["top.txt"]


@needs_git
def test_staged_from_a_subdirectory_covers_the_whole_index(repo, capsys, git, valid_aadhaar, monkeypatch):
    # diff.relative=true limited `git diff --cached` to the current directory,
    # and the root .pii-allowlist wasn't found from a subdirectory.
    (repo / "sub").mkdir()
    (repo / "top.txt").write_text(f"id {valid_aadhaar}\n")
    (repo / "reviewed.txt").write_text(f"id {valid_aadhaar}\n")
    (repo / ".pii-allowlist").write_text("path:reviewed.txt\n")
    git("config", "diff.relative", "true")
    git("add", ".")
    monkeypatch.chdir(repo / "sub")
    code, out, _ = run(capsys, "--staged")
    assert code == 1
    assert [line.split(":")[0] for line in out.splitlines()] == ["top.txt"]


def _peak_mib(fn) -> float:
    import tracemalloc

    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1] / 2**20
    finally:
        tracemalloc.stop()


def test_max_bytes_bounds_what_is_read_from_disk(repo, capsys, valid_aadhaar):
    # The whole file used to be read and then cut to --max-bytes, so a
    # multi-gigabyte log or dump could exhaust memory in a pre-commit hook.
    with open(repo / "huge.log", "wb") as f:
        f.write(f"id {valid_aadhaar}\n".encode() + b"x" * 1000)
        f.truncate(64 * 2**20)  # sparse: cheap to create
    peak = _peak_mib(lambda: run(capsys, "huge.log", "--max-bytes", "1024"))
    assert peak < 8, f"{peak:.0f} MiB held to scan 1 KiB"


@needs_git
def test_max_bytes_bounds_what_is_read_from_the_index(repo, capsys, git, valid_aadhaar):
    stage_blob(git, b"dump.sql", f"id {valid_aadhaar}\n".encode() + b"x" * (16 * 2**20))
    result = {}
    peak = _peak_mib(lambda: result.update(r=run(capsys, "--staged", "--max-bytes", "1024")))
    code, out, err = result["r"]
    assert code == 1 and "dump.sql:1: aadhaar" in out
    assert "dump.sql larger than limit" in err
    assert peak < 4, f"{peak:.0f} MiB held to scan 1 KiB"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this platform")
def test_named_pipe_in_a_scanned_directory_does_not_hang(repo, valid_aadhaar):
    # Opening a FIFO blocks until something writes to it, so walking a
    # directory that held one used to hang the hook forever.
    import sys
    from pathlib import Path

    (repo / "d").mkdir()
    os.mkfifo(repo / "d" / "pipe")
    (repo / "d" / "users.txt").write_text(f"id {valid_aadhaar}\n")
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1])}
    for target in ("d", "d/pipe"):
        r = subprocess.run(
            [sys.executable, "-m", "pii_core.cli", target], capture_output=True, env=env, timeout=30
        )
        if target == "d":
            assert r.returncode == 1 and b"users.txt:1: aadhaar" in r.stdout
        else:
            assert r.returncode == 0 and b"d/pipe is not a regular file" in r.stderr


@pytest.mark.skipif(os.name == "nt", reason="Windows file names can't hold control characters")
def test_control_characters_in_file_names_are_escaped(repo, capsys, valid_aadhaar):
    # ESC [2K clears the line and CR returns to its start, so this name used
    # to wipe its own report line off the terminal; a newline split it in two.
    (repo / "d").mkdir()
    for name in ("hidden\x1b[2K\rok.txt", "a\nb.txt"):
        (repo / "d" / name).write_text(f"id {valid_aadhaar}\n")
    code, out, err = run(capsys, "d", "--max-bytes", "8")
    assert code == 0  # truncated to 8 bytes: only the warnings name the files
    assert "d/hidden\\x1b[2K\\x0dok.txt larger than limit" in err
    assert "d/a\\x0ab.txt larger than limit" in err

    code, out, _ = run(capsys, "d")
    assert code == 1
    assert out.splitlines() == [
        "d/a\\x0ab.txt:1: aadhaar  XXXX XXXX %s     [verhoeff-ok]" % valid_aadhaar[-4:],
        "d/hidden\\x1b[2K\\x0dok.txt:1: aadhaar  XXXX XXXX %s     [verhoeff-ok]" % valid_aadhaar[-4:],
    ]

    code, out, _ = run(capsys, "d", "--format", "json")
    assert [b["path"] for b in json.loads(out)["blocked"]] == ["d/a\nb.txt", "d/hidden\x1b[2K\rok.txt"]


def test_pre_commit_hook_passes_utf16_files_to_pii_scan():
    # pre-commit's `types: [text]` filter treats any file with a NUL byte in
    # its first KB as binary, so UTF-16 exports never reached pii-scan.
    from pathlib import Path

    hooks = (Path(__file__).parents[1] / ".pre-commit-hooks.yaml").read_text()
    types = [line.split(":", 1)[1].strip() for line in hooks.splitlines() if line.strip().startswith("types:")]
    assert types == ["[file]"]


def test_version_and_install_pins_agree():
    # The README and CI templates tell people to install a tagged release.
    # If they lag behind the package version, new users get old code.
    import re
    from pathlib import Path

    import pii_core

    root = Path(__file__).parents[1]
    pyproject = (root / "pyproject.toml").read_text()
    assert re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1) == pii_core.__version__
    files = ["README.md", ".pre-commit-hooks.yaml", "ci/git-hooks/pre-commit", "ci/github-actions-pii-gate.yml",
             "ci/bitbucket-pipelines.yml", "ci/Jenkinsfile.pii-gate"]
    pins = {f: re.findall(r"(?:pii-leak-prevention@|rev: )v(\d+\.\d+\.\d+)", (root / f).read_text()) for f in files}
    assert all(pins.values()), pins
    assert {v for vs in pins.values() for v in vs} == {pii_core.__version__}, pins
