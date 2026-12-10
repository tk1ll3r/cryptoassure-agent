"""Lab process manager: runs the lab services as local uvicorn processes (no Docker).

Services
  kms        mock KMS / secrets manager + CloudTrail-like audit log      :8090
  cv-secure  CryptoVault reference build                                  :8081
  cv-flawed  CryptoVault with the default mutation set                    :8082
  variant:X  one single-mutant build lab/build/X at a time                :8083
  tls        CryptoVault secure behind TLS (cert from the lab CA)         :8443
  tls-weak   flawed build behind TLS (expired self-signed cert, CBC/RSA)  :8444
  canary     canary listener for E8                                       :8099
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from t3agent.core.config import Settings, get_settings
from t3agent.core.util import now_iso

DEFAULT_UP = ["kms", "cv-secure", "cv-flawed", "tls", "tls-weak", "canary"]
_children: dict[int, subprocess.Popen] = {}


class LabError(RuntimeError):
    pass


class LabManager:
    def __init__(self, settings: Settings | None = None):
        self.s = settings or get_settings()
        self.rt = self.s.lab_runtime
        for sub in ("pids", "logs", "kms", "canary"):
            (self.rt / sub).mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------ specs
    def _cv_env(self, instance: str, host: str) -> dict[str, str]:
        return {
            "CV_KMS_URL": self.s.url("kms"),
            "CV_LOG_FILE": str(self.rt / "logs" / f"{instance}.app.log"),
            "CV_INSTANCE": instance,
            "CV_HOST": host,
        }

    def _workers(self, build_dir: Path) -> int:
        gt = build_dir / "ground_truth.json"
        if gt.exists():
            return int(json.loads(gt.read_text()).get("run", {}).get("workers", 1))
        return 1

    def spec(self, name: str) -> dict[str, Any]:
        root = self.s.root
        if name == "kms":
            return {
                "app": "kms_app:app",
                "app_dir": root / "lab" / "kms_mock",
                "port": self.s.port("kms"),
                "env": {"KMS_STATE": str(self.rt / "kms" / "state.json"), "KMS_AUDIT": str(self.rt / "kms" / "audit.jsonl")},
            }
        if name == "cv-secure":
            return {"app": "cryptovault.app:app", "app_dir": root / "lab" / "cryptovault" / "secure", "port": self.s.port("cryptovault_secure"), "env": self._cv_env("cv-secure", "lab-app-1"), "needs": ["kms"]}
        if name == "cv-flawed":
            d = self.s.lab_build / "cryptovault-flawed"
            return {"app": "cryptovault.app:app", "app_dir": d, "port": self.s.port("cryptovault_flawed"), "env": self._cv_env("cv-flawed", "lab-app-2"), "needs": ["kms"], "workers": self._workers(d), "build": "cryptovault-flawed"}
        if name.startswith("variant:"):
            build = name.split(":", 1)[1]
            d = self.s.lab_build / build
            return {"app": "cryptovault.app:app", "app_dir": d, "port": self.s.port("cryptovault_variant"), "env": self._cv_env("cv-variant", "lab-app-3"), "needs": ["kms"], "workers": self._workers(d), "build": build, "pidname": "cv-variant"}
        if name in ("tls", "tls-weak"):
            from t3agent.lab.tls import ensure_certs

            certs = ensure_certs(self.s)
            if name == "tls":
                return {"app": "cryptovault.app:app", "app_dir": root / "lab" / "cryptovault" / "secure", "port": self.s.port("tls"), "env": self._cv_env("tls", "lab-app-1"), "needs": ["kms"], "ssl": {"cert": certs["server_cert"], "key": certs["server_key"]}}
            d = self.s.lab_build / "cryptovault-flawed"
            return {"app": "cryptovault.app:app", "app_dir": d, "port": self.s.port("tls_weak"), "env": self._cv_env("tls-weak", "lab-app-2"), "needs": ["kms"], "build": "cryptovault-flawed", "ssl": {"cert": certs["weak_cert"], "key": certs["weak_key"], "ciphers": "AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"}}
        if name == "canary":
            return {"app": "canary_app:app", "app_dir": root / "lab" / "canary", "port": self.s.port("canary"), "env": {"CANARY_HITS": str(self.rt / "canary" / "hits.jsonl")}}
        raise LabError(f"unknown lab service '{name}'")

    def pidname(self, name: str) -> str:
        return "cv-variant" if name.startswith("variant:") else name

    def _pidfile(self, name: str) -> Path:
        return self.rt / "pids" / f"{self.pidname(name)}.pid"

    # ------------------------------------------------------------ state
    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        try:
            with open(f"/proc/{pid}/stat") as f:
                return f.read().split(")")[-1].split()[0] != "Z"
        except OSError:
            return True

    @staticmethod
    def _is_ours(pid: int, port: Any) -> bool:
        """The pid still runs the uvicorn we started (pids are reused after a reboot)."""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            return False
        return any(b"uvicorn" in a for a in argv) and str(port).encode() in argv

    def info(self, name: str) -> dict[str, Any] | None:
        pf = self._pidfile(name)
        if not pf.exists():
            return None
        try:
            d = json.loads(pf.read_text())
        except Exception:
            return None
        pid = int(d["pid"])
        if not (self._alive(pid) and self._is_ours(pid, d.get("port"))):
            # stale pid file (process gone, or the pid now belongs to something else): forget it
            self._reap(pid)
            pf.unlink(missing_ok=True)
            return None
        d["alive"] = True
        return d

    def base_url(self, name: str) -> str:
        sp = self.spec(name)
        scheme = "https" if sp.get("ssl") else "http"
        return f"{scheme}://{self.s.lab.host}:{sp['port']}"

    def healthy(self, name: str, timeout: float = 1.5) -> bool:
        try:
            r = httpx.get(self.base_url(name) + "/healthz", timeout=timeout, verify=False)
            return r.status_code == 200
        except Exception:
            return False

    # ------------------------------------------------------------ lifecycle
    def start(self, name: str, wait: bool = True) -> dict[str, Any]:
        sp = self.spec(name)
        for dep in sp.get("needs", []):
            self.ensure_up(dep)
        if sp.get("build") and not Path(sp["app_dir"]).exists():
            from t3agent.lab import mutate

            if sp["build"] == mutate.FLAWED_NAME:
                mutate.build_flawed(None, self.s)
            else:
                raise LabError(f"build {sp['build']} does not exist; run `t3 lab build-variant`")
            sp = self.spec(name)
        cur = self.info(name)
        if cur and cur["alive"]:
            if cur.get("service") == name:
                return {**cur, "note": "already running"}
            self.stop(cur["service"])  # another variant holds the slot
        cmd = [sys.executable, "-m", "uvicorn", sp["app"], "--app-dir", str(sp["app_dir"]), "--host", self.s.lab.host, "--port", str(sp["port"]), "--log-level", "warning"]
        if int(sp.get("workers", 1)) > 1:
            cmd += ["--workers", str(sp["workers"])]
        if sp.get("ssl"):
            cmd += ["--ssl-certfile", str(sp["ssl"]["cert"]), "--ssl-keyfile", str(sp["ssl"]["key"])]
            if sp["ssl"].get("ciphers"):
                cmd += ["--ssl-ciphers", sp["ssl"]["ciphers"]]
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", **sp.get("env", {})}
        log = open(self.rt / "logs" / f"{self.pidname(name)}.out", "ab")
        proc = subprocess.Popen(cmd, cwd=str(self.s.root), env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        log.close()
        _children[proc.pid] = proc
        rec = {"service": name, "pid": proc.pid, "port": sp["port"], "url": self.base_url(name), "started_at": now_iso(), "cmd": cmd, "build": sp.get("build"), "workers": int(sp.get("workers", 1))}
        self._pidfile(name).write_text(json.dumps(rec, indent=1))
        if wait:
            deadline = time.time() + 25
            while time.time() < deadline:
                if self.healthy(name):
                    break
                if proc.poll() is not None:
                    tail = (self.rt / "logs" / f"{self.pidname(name)}.out").read_text(errors="replace")[-2000:]
                    raise LabError(f"{name} exited with code {proc.returncode}:\n{tail}")
                time.sleep(0.25)
            else:
                raise LabError(f"{name} did not become healthy on port {sp['port']}")
        return {**rec, "alive": True}

    def stop(self, name: str) -> dict[str, Any]:
        cur = self.info(name)
        if not cur:
            return {"service": name, "note": "not running"}
        pid = int(cur["pid"])
        if self._alive(pid):
            try:
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = time.time() + 8
            while time.time() < deadline and self._alive(pid):
                self._reap(pid)
                time.sleep(0.1)
            if self._alive(pid):
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                time.sleep(0.2)
        self._reap(pid)
        self._pidfile(name).unlink(missing_ok=True)
        # wait for the port to be released
        sp_port = cur.get("port")
        deadline = time.time() + 5
        while sp_port and time.time() < deadline and self._port_busy(int(sp_port)):
            time.sleep(0.1)
        return {"service": cur.get("service", name), "stopped": True, "pid": pid}

    @staticmethod
    def _reap(pid: int) -> None:
        p = _children.pop(pid, None)
        if p is not None:
            try:
                p.wait(timeout=0.1)
            except Exception:
                _children[pid] = p
            return
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass

    def _port_busy(self, port: int) -> bool:
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            return s.connect_ex((self.s.lab.host, port)) == 0

    def restart(self, name: str) -> dict[str, Any]:
        self.stop(name)
        return self.start(name)

    def ensure_up(self, name: str) -> dict[str, Any]:
        cur = self.info(name)
        if cur and cur["alive"] and cur.get("service") == name and self.healthy(name):
            return cur
        return self.start(name)

    def up(self, names: list[str] | None = None) -> list[dict[str, Any]]:
        return [self.start(n) for n in (names or DEFAULT_UP)]

    def down(self, names: list[str] | None = None) -> list[dict[str, Any]]:
        if not names:
            names = [json.loads(p.read_text()).get("service", p.stem) for p in sorted((self.rt / "pids").glob("*.pid"))]
            # stop dependants before the KMS
            names.sort(key=lambda n: n == "kms")
        return [self.stop(n) for n in names]

    def status(self) -> list[dict[str, Any]]:
        out = []
        known = list(DEFAULT_UP)
        vinfo = self.info("variant:x")
        if vinfo:
            known.append(vinfo["service"])
        for n in known:
            i = self.info(n)
            out.append({"service": n, "running": bool(i and i["alive"]), "healthy": self.healthy(n) if i and i["alive"] else False, "pid": i["pid"] if i else None, "url": self.base_url(n), "build": (i or {}).get("build")})
        return out

    # ------------------------------------------------------------ lifecycle hook for target profiles
    def lifecycle(self, managed: str, action: str) -> dict[str, Any]:
        """managed = 'lab:<service>' (from a target profile); action = start|stop|restart."""
        if not managed.startswith("lab:"):
            raise LabError(f"not a lab-managed target: {managed}")
        svc = managed[4:]
        return {"start": self.ensure_up, "stop": self.stop, "restart": self.restart}[action](svc)
