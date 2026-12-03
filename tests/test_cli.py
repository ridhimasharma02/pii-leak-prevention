import json
import os
import shutil
import subprocess

import pytest

from pii_core import cli, synthetic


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
    with pytest.raises(SystemExit):
        cli.main(["."])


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


def test_no_args_is_usage_error(repo, capsys):
    assert run(capsys)[0] == 2


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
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
