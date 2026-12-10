"""Integration: the productsim fixture (started with lab/productsim/run.sh) passes `t3 targets check`.
Skipped when the fixture is not running."""
from __future__ import annotations

import socket

import pytest

from t3agent.targets.client import reset_state
from t3agent.targets.onboard import check_profile
from t3agent.targets.profile import get_target


def _up(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


@pytest.mark.parametrize("mode,port", [("secure", 8085), ("flawed", 8086)])
def test_productsim_profile_checks(monkeypatch, mode, port):
    if not _up(port):
        pytest.skip(f"productsim-{mode} not running (bash lab/productsim/run.sh start {mode})")
    monkeypatch.setenv("PRODUCTSIM_USER", "tester")
    monkeypatch.setenv("PRODUCTSIM_PASS", "t3-lab-password")  # the fixture's own default test account
    prof = get_target(f"productsim-{mode}")
    reset_state(prof.id)
    rows = {r["check"]: r for r in check_profile(prof)}
    assert not [r for r in rows.values() if r["status"] == "FAIL"], rows
    assert rows["JWT oracle"]["status"] == "OK" and rows["TLS"]["status"] == "OK"
    assert all(rows[f"sampler {s.id}"]["status"] in ("OK", "WARN") for s in prof.service.samplers)
