"""The PoC sandbox: isolation flags and the differential contract."""
from __future__ import annotations

import pytest

from t3agent.tools import sandbox

needs_docker = pytest.mark.skipif(not sandbox.docker_available(), reason="docker or t3-sandbox image not available")


def test_rejects_unknown_language_and_huge_code():
    assert not sandbox.run_poc("x", language="ruby")["ok"]
    assert not sandbox.run_poc("x" * (sandbox.MAX_CODE + 1))["ok"]


@needs_docker
def test_exit_code_contract_and_no_network(tmp_path):
    (tmp_path / "lib.py").write_text("def accept(sig):\n    return sig == (0, 0) or sig[0] > 0\n")
    code = "import lib, socket\ntry:\n    socket.create_connection(('1.1.1.1', 53), timeout=2); net=True\nexcept OSError:\n    net=False\nprint('net', net)\nraise SystemExit(0 if lib.accept((0,0)) and not net else 1)\n"
    r = sandbox.run_poc(code, source_dir=tmp_path)
    assert r["ok"] and r["demonstrated"] and "net False" in r["stdout"]
    (tmp_path / "lib.py").write_text("def accept(sig):\n    return sig[0] > 0\n")
    assert not sandbox.run_poc(code, source_dir=tmp_path)["demonstrated"]


@needs_docker
def test_source_is_read_only(tmp_path):
    (tmp_path / "f.txt").write_text("x")
    r = sandbox.run_poc("open('/src/f.txt','w').write('y')", source_dir=tmp_path)
    assert r["exit_code"] != 0 and (tmp_path / "f.txt").read_text() == "x"
