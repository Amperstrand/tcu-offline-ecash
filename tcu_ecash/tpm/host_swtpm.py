# Vendored verbatim from Amperstrand/uefi-spike harness/host_swtpm.py @ a22a5307065d9f8ec117821702fb94a6bef4ac9f
# (same owner; MIT-licensed here so others can build on it). Do not edit here except
# through an explicit 'LOCAL CHANGE' note; the independent re-marshaler is the point.
# Original docstring follows.
"""Host-side bare swtpm: a VM-free TPM2 for tests/ and pipeline development.

Why (research 2026-11-21, docs/research/2026-11-21-attestation-ecosystem-review.md
section 2): tpm2-tools' own integration suite runs against `swtpm socket`
with NO QEMU and NO guest — tpm2-tools speaks `TPM2TOOLS_TCTI=swtpm:...`
straight to the simulator. That gives this repo a third test layer:

    tests/ (pure)  <  tests/ + HostSwtpm (VM-free TPM)  <  gated VM suites

so registrar-hop and quote choreographies are developed and pinned in
seconds without touching the VM slot (LESSONS #17).

Recipe (proven on this host, swtpm 0.10.2 + tpm2-tools 5.8):

    swtpm socket --tpm2 \
      --server type=unixio,path=D/tpm.sock \
      --ctrl  type=unixio,path=D/tpm.sock.ctrl \
      --tpmstate dir=D --flags not-need-init,startup-clear -d
    TPM2TOOLS_TCTI="swtpm:path=D/tpm.sock" tpm2_getcap properties-fixed

Notes:
- unix sockets, never TCP ports: no port collisions with the VM lanes
  (LESSONS #38 class).
- `startup-clear` sends TPM2_Startup ourselves; `not-need-init` skips the
  ctrl-channel INIT handshake tpm2-tools does not do.
- state lives DISK-BACKED under vm/tmp/ (gitignored): the /tmp tmpfs has
  usrquota that flakes under load (2026-11-21 EDQUOT on 2-byte writes).
- cleanup is PID-exact via --pid file=; NEVER pkill patterns (#39 class).
"""
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class HostSwtpm:
    """Context manager owning one swtpm process + its state dir.

    with HostSwtpm() as t:
        r = t.tpm("createek", "-G", "rsa", "-c", "ek.ctx", "-u", "ek.pub")
        assert r.returncode == 0, r.stderr
    """

    def __init__(self, root=None, state_dir=None):
        """state_dir: reuse an existing TPM state dir across instances —
        a second HostSwtpm over the same dir = a TPM reboot (resetCount
        increments). The caller owns the dir then (we never rmtree it)."""
        self.root = Path(root) if root else ROOT / "vm" / "tmp"
        self.dir = Path(state_dir) if state_dir else None
        self.own_dir = state_dir is None
        self.pid = None
        self.sock = None

    # -- lifecycle ----------------------------------------------------
    def __enter__(self):
        import shutil
        import tempfile
        if not shutil.which("swtpm"):
            raise FileNotFoundError("swtpm not installed (host capability)")
        self.root.mkdir(parents=True, exist_ok=True)
        if self.dir is None:
            self.dir = Path(tempfile.mkdtemp(prefix="host-swtpm-", dir=self.root))
        self.sock = self.dir / "tpm.sock"
        pidfile = self.dir / "swtpm.pid"
        subprocess.run(
            ["swtpm", "socket", "--tpm2",
             "--server", f"type=unixio,path={self.sock}",
             "--ctrl", f"type=unixio,path={self.sock}.ctrl",
             "--tpmstate", f"dir={self.dir}",
             "--flags", "not-need-init,startup-clear",
             "--pid", f"file={pidfile}", "-d"],
            check=True, capture_output=True)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.sock.exists():
                try:
                    self.pid = int(pidfile.read_text().strip())
                    break
                except (OSError, ValueError):
                    pass
            time.sleep(0.1)
        if self.pid is None:
            self._cleanup()
            raise RuntimeError("swtpm did not come up (no pid/socket)")
        return self

    def __exit__(self, *exc):
        self._cleanup()
        return False

    def _cleanup(self):
        if self.pid is not None:
            try:
                os.kill(self.pid, 15)
            except ProcessLookupError:
                pass
        if self.dir is not None and self.own_dir:
            import shutil
            shutil.rmtree(self.dir, ignore_errors=True)

    # -- use -----------------------------------------------------------
    @property
    def tcti(self):
        return f"swtpm:path={self.sock}"

    def tpm(self, *args, timeout=60, cwd="DEFAULT"):
        """Run a tpm2_* tool against this swtpm (args WITHOUT the binary's
        leading name is fine: tpm("getcap", "properties-fixed") or pass the
        full ("tpm2_getcap", ...)). cwd defaults to the swtpm state dir so
        artifacts and the tool's relative paths always agree."""
        argv = list(args)
        if not argv[0].startswith("tpm2"):
            argv[0] = "tpm2_" + argv[0]
        env = dict(os.environ, TPM2TOOLS_TCTI=self.tcti)
        if cwd == "DEFAULT":
            cwd = str(self.dir)
        return subprocess.run(argv, capture_output=True, text=True,
                               timeout=timeout, env=env, cwd=cwd)

    def ok(self, *args, **kw):
        """tpm() that raises AssertionError with full stderr on failure."""
        r = self.tpm(*args, **kw)
        assert r.returncode == 0, f"{r.args if hasattr(r, 'args') else ''}: {r.stderr[-500:]}"
        return r
