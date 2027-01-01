"""Zero-token qualification runner:  python3 -m tcu_ecash.qual

Every acceptance criterion of Amperstrand/amperstrand-ops#793 is a `case`.
A case ends in exactly one verdict:

  PASS     the positive control held AND its paired negative control(s) were rejected
  FAIL     an assertion failed, or a negative control was accepted (counterexample)
  BLOCKED  a capability the case needs is missing on this host (swtpm, tpm2-tools,
           the local mint, unprivileged network namespaces); the reason is recorded
  NOT_RUN  the case was deselected (--tier) or explicitly skipped

The runner is deterministic and makes no model calls. It writes a
machine-readable JSON record; it never writes proof secrets or private keys.
Cases live in tests/test_*.py and are plain `test_*` functions, so pytest can
collect the same files (pytest shows PASS/FAIL only; BLOCKED/NOT_RUN need this runner).
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import traceback
import urllib.request

VERDICTS = ("PASS", "FAIL", "BLOCKED", "NOT_RUN")
SCHEMA = "tcu-offline-ecash/qualification/v1"
CASES = []


class Blocked(Exception):
    """The case cannot run here; .args[0] says why."""


class Skipped(Exception):
    """Deselected on purpose; .args[0] says why."""


def case(ac, title, needs=(), tier="full", pairs=None):
    """Register a test function. `pairs` names the negative controls it is paired with."""
    def deco(fn):
        CASES.append({"ac": ac, "title": title, "fn": fn, "needs": tuple(needs),
                      "tier": tier, "pairs": list(pairs or []),
                      "module": fn.__module__.split(".")[-1], "name": fn.__name__})
        return fn
    return deco


# Legs this session did not attempt. They are part of the record so that a skipped
# test can never be mistaken for a passed one.
NOT_RUN = [
    {"ac": "NOTRUN-01", "title": "QEMU/OVMF/swtpm integrated qualification (real measured boot: PCR 7 Secure Boot, PCR 11 UKI)",
     "pairs": ["TPM-01"], "detail": "direct HostSwtpm only; OVMF_CODE.4m.fd, QEMU 11.1.3 and uefi-spike's qemu_backend/attest_uki rig exist on the host, "
                                   "but a guest boot + in-guest CLI run did not fit the window. Continuation: boot the uefi-spike UKI guest with "
                                   "`swtpm socket`, run `python3 -m tcu_ecash.cli payer-send` inside it; TpmDevice uses only tpm2-* commands."},
    {"ac": "NOTRUN-02", "title": "real local Bitcoin/CLN regtest funding of the mint",
     "pairs": ["OFF-01"], "detail": "the mint ran with Nutshell's FakeWallet backend; that is not Lightning settlement. Continuation: point a "
                                    "Nutshell mint at an existing lightning-playground regtest rig (bitcoind is installed on the host)."},
    {"ac": "NOTRUN-03", "title": "TPM event log verification against the reference measurements",
     "pairs": ["TPM-03"], "detail": "PCR values are compared with the enrolled reference; the TCG event log is not parsed or replayed. "
                                    "Continuation: reuse uefi-spike harness/eventlog.py alongside the quote."},
    {"ac": "NOTRUN-04", "title": "PRTA networking / Lightning Playground adapter",
     "pairs": ["OFF-01"], "detail": "not needed: the isolation evidence comes from an unprivileged network namespace; no new infrastructure was built."},
    {"ac": "NOTRUN-05", "title": "physical TPM run (discrete or firmware)",
     "pairs": ["TPM-07", "WAL-07"], "detail": "constraint of the work package (no physical TPM operations). swtpm 0.10.2 deviations are listed in "
                                               "docs/PROTOCOL-tcu-tpm2-exp-v1.md and must be measured on hardware before any security statement."},
]

# ------------------------------------------------------------------ capabilities
MINT_URL = os.environ.get("TCU_MINT_URL", "http://127.0.0.1:3338")


def _mint_version():
    try:
        with urllib.request.urlopen(MINT_URL + "/v1/info", timeout=3) as r:
            return json.loads(r.read()).get("version")
    except Exception as e:  # noqa: BLE001
        raise Blocked(f"mint {MINT_URL} unreachable ({type(e).__name__})") from None


def capability(need):
    """None if available, else the BLOCKED reason."""
    if need == "swtpm":
        miss = [t for t in ("swtpm", "tpm2") if not shutil.which(t)]
        if miss:
            return f"missing binaries: {miss}"
        return None
    if need == "mint":
        return None if _mint_version() else f"mint {MINT_URL} has no version"
    if need == "netns":
        if not shutil.which("unshare"):
            return "unshare not installed"
        r = subprocess.run(["unshare", "-Urn", "true"], capture_output=True)
        return None if r.returncode == 0 else f"unprivileged user+net namespaces refused: {r.stderr.decode()[:120]}"
    if need == "qemu":
        miss = [t for t in ("qemu-system-x86_64", "swtpm") if not shutil.which(t)]
        if miss:
            return f"missing binaries: {miss}"
        return None
    return f"unknown capability {need!r}"


def tool_versions():
    v = {}
    for t, argv in (("swtpm", ["swtpm", "--version"]), ("tpm2", ["tpm2", "--version"]),
                    ("qemu", ["qemu-system-x86_64", "--version"]),
                    ("unshare", ["unshare", "--version"])):
        if shutil.which(t):
            try:
                v[t] = subprocess.run(argv, capture_output=True, text=True, timeout=10).stdout.splitlines()[0].strip()
            except Exception as e:  # noqa: BLE001
                v[t] = f"error: {e}"
        else:
            v[t] = None
    try:
        from importlib.metadata import version
        v["cryptography"] = version("cryptography")
    except Exception:  # noqa: BLE001
        v["cryptography"] = None
    v["python"] = platform.python_version()
    return v


def git_head(root):
    def run(*a):
        try:
            return subprocess.run(["git", "-C", root, *a], capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:  # noqa: BLE001
            return None
    head = run("rev-parse", "HEAD") or None
    dirty = bool(run("status", "--porcelain"))
    return {"head": head, "dirty": dirty, "branch": run("rev-parse", "--abbrev-ref", "HEAD") or None}


SECRET_RE = re.compile(r"tcu-offline-ecash05:[0-9a-f]{64}")


def sanitize(obj):
    """Bearer secrets never reach the record: replace with their hash prefix."""
    if isinstance(obj, str):
        return SECRET_RE.sub(lambda m: "secret#sha256:" + hashlib.sha256(m.group(0).encode()).hexdigest()[:12], obj)
    if isinstance(obj, dict):
        return {str(k): sanitize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitize(v) for v in obj]
    return obj


def load_tests():
    import importlib
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tdir = os.path.join(root, "tests")
    if tdir not in sys.path:
        sys.path.insert(0, root)
        sys.path.insert(0, tdir)
    for f in sorted(os.listdir(tdir)):
        if f.startswith("test_") and f.endswith(".py"):
            importlib.import_module(f[:-3])
    return root


def run(select=None, tiers=("full",), out_dir=None, root=None):
    root = root or load_tests()
    caps = {}
    results = []
    for c in CASES:
        if select and not any(s in c["ac"] or s in c["name"] for s in select):
            continue
        if c["tier"] not in tiers:
            results.append({k: c[k] for k in ("ac", "title", "pairs")} | {"verdict": "NOT_RUN", "detail": f"tier {c['tier']!r} not selected"})
            continue
        for need in c["needs"]:
            if need not in caps:
                caps[need] = capability(need)
            if caps[need]:
                results.append({k: c[k] for k in ("ac", "title", "pairs")} | {"verdict": "BLOCKED", "detail": caps[need]})
                break
        else:
            t0 = time.time()
            try:
                detail = c["fn"]()
                verdict, detail = "PASS", (detail if detail is not None else "ok")
            except Blocked as e:
                verdict, detail = "BLOCKED", str(e)
            except Skipped as e:
                verdict, detail = "NOT_RUN", str(e)
            except Exception as e:  # noqa: BLE001
                verdict = "FAIL"
                tb = traceback.extract_tb(e.__traceback__)
                where = f"{os.path.basename(tb[-1].filename)}:{tb[-1].lineno}" if tb else "?"
                detail = f"{type(e).__name__}: {str(e)[:300]} @ {where}"
            results.append({k: c[k] for k in ("ac", "title", "pairs")} | {"verdict": verdict, "seconds": round(time.time() - t0, 3), "detail": sanitize(detail)})
    results.extend(sanitize(dict(r, verdict="NOT_RUN")) for r in NOT_RUN)
    summary = {v: sum(1 for r in results if r["verdict"] == v) for v in VERDICTS}
    summary["total"] = len(results)
    record = {
        "schema": SCHEMA,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "lane": "TCU-OFFLINE-ECASH-05",
        "format": "tcu-tpm2-exp-v1",
        "git": git_head(root),
        "tools": tool_versions(),
        "mint": {"url": MINT_URL, "version": (caps.get("mint") is None and _mint_version()) if "mint" in caps else None},
        "capabilities": caps,
        "tiers": list(tiers),
        "summary": summary,
        "cases": results,
    }
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, "qualification.json")
        with open(path, "w") as f:
            json.dump(record, f, indent=1, sort_keys=True)
        record["_path"] = os.path.abspath(path)
    return record


def markdown(record):
    lines = [f"# TCU-OFFLINE-ECASH-05 qualification — `{record['format']}`", "",
             f"Generated {record['generated_at']} · head `{(record['git']['head'] or 'n/a')[:12]}`{' (dirty)' if record['git']['dirty'] else ''} · mint {record['mint']['version']}", "",
             "| Verdict | Count |", "|---|---|"]
    for v in VERDICTS:
        lines.append(f"| {v} | {record['summary'][v]} |")
    lines += ["", "| AC | Title | Verdict | Detail |", "|---|---|---|---|"]
    for r in record["cases"]:
        d = str(r["detail"]).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {r['ac']} | {r['title']} | **{r['verdict']}** | {d[:160]} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    # `python -m tcu_ecash.qual` runs this file as __main__; tests import
    # `tcu_ecash.qual` as a second module object, so always run the registry
    # of the canonical copy.
    import importlib
    mod = importlib.import_module("tcu_ecash.qual")
    if mod is not sys.modules[__name__]:
        return mod.main(argv)
    ap = argparse.ArgumentParser(prog="tcu_ecash.qual")
    ap.add_argument("--only", nargs="*", default=None, help="substring filters on AC id / test name")
    ap.add_argument("--tier", nargs="*", default=["full"], choices=["full", "extended", "integration"])
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evidence", "results"))
    ap.add_argument("--markdown", default=None, help="also write the summary table here")
    a = ap.parse_args(argv)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    rec = run(a.only, a.tier, os.path.join(a.out, stamp))
    md = markdown(rec)
    if a.markdown:
        with open(a.markdown, "w") as f:
            f.write(md)
    print(md)
    print(f"record: {rec.get('_path')}")
    return 0 if rec["summary"]["FAIL"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
