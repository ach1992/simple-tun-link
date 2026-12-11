#!/usr/bin/env python3
"""Real installed, noninteractive first-use acceptance in an authorized fresh VM.

This deliberately uses the release installer and candidate binary, not a Go
test executable, injected host adapters, or a simulated terminal. It prepares
only local prerequisites, never creates a Link or tests external peer traffic.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def run(*args, expected=0, capture=True):
    result = subprocess.run(
        args, text=True, stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None, check=False,
    )
    if result.returncode != expected:
        raise RuntimeError(
            f"{args[:3]}: expected {expected}, got {result.returncode}\n"
            f"{result.stdout or ''}\n{result.stderr or ''}"
        )
    return result.stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stl(*args, expected=0):
    return json.loads(run("/usr/local/bin/stl", *args, expected=expected))


def plan_args(backend, encapsulation, source=None):
    args = ["--backend", backend, "--encapsulation", encapsulation, "--runtime"]
    if source:
        args += ["--companion-source", source]
    return args + ["--json"]


def preview(args):
    result = stl("link", "prerequisites", *args)
    require(result["kernel_scope"] == "running", "wrong kernel scope")
    require(result["runtime_preparation"]["kind"], "shared preparation not discoverable")
    return result


def apply(args, token, expected=0):
    return stl("link", "prepare-prerequisites", *args, "--confirm", token, expected=expected)


def assert_ready(result):
    require(result["package_status"] == "verified", "packages not verified")
    require(result["kernel_artifact_status"] == "verified", "artifacts not verified")
    require(result["runtime_preparation"]["status"] == "ready", "shared resource not verified")
    require(result["runtime_status"] == "requires_backend_admission", "shared resource mistaken for Link admission")


def identity(path):
    return (path.stat().st_ino, sha(path))


def main():
    require(os.environ.get("STL_E2E_DISPOSABLE_GUEST") == "approved", "explicit disposable guest opt-in required")
    require(os.geteuid() == 0 and Path("/proc/1/comm").read_text().strip() == "systemd", "requires root VM with systemd")
    run("systemd-detect-virt", "--vm")
    require(len(sys.argv) == 3, "usage: selected-runtime-preparation-vm.py VERIFIED_BUNDLE EXPECTED_COMMIT")
    bundle = Path(sys.argv[1]).resolve()
    commit = sys.argv[2]
    require(f"commit={commit}" in (bundle / "BUILD-MANIFEST.txt").read_text().splitlines(), "wrong bundle identity")
    core = Path("/usr/local/bin/stl")
    record = Path("/usr/local/lib/simple-tun-link/install-record")
    private = Path("/var/lib/simple-tun-link/ipsec")
    wss = Path("/usr/local/libexec/stl/wstunnel")
    quic = Path("/usr/local/libexec/stl/hysteria")
    require(not any(p.exists() or p.is_symlink() for p in (core, record, private, wss, quic, Path("/usr/sbin/charon-systemd"))), "VM is not a clean first-use fixture")

    run("bash", str(bundle / "install.sh"), "install", "--bundle", str(bundle), "--backends", "native", capture=False)
    require(stl("version", "--json")["commit"] == commit, "installed wrong candidate")
    core_identity, record_identity = identity(core), identity(record)
    other_service = "systemd-journald.service"
    other_pid = run("systemctl", "show", "-p", "MainPID", "--value", other_service).strip()
    require(other_pid not in ("", "0"), "unrelated service fixture not running")

    static = stl("link", "capabilities", "--json")["modes"]
    advertised = {(m["backend"], m["encapsulation"]) for m in static if m.get("runtime_preparation_plan_command")}
    require(advertised == {("ipsec", "esp"), ("ipsec", "nat-t"), ("wireguard-wss", "udp"), ("wireguard-quic", "udp")}, "wrong shared preparation discovery")
    require(all("runtime_preparation" not in m for m in static), "static capabilities probed runtime")

    ipsec = plan_args("ipsec", "esp")
    initial = preview(ipsec)
    require(initial["runtime_preparation"]["status"] == "requires_packages", f"fresh IPsec state unexpected: {initial}")
    require(not private.exists() and not Path("/usr/sbin/charon-systemd").exists(), "preview mutated IPsec")
    denied = apply(ipsec, "0" * 64, expected=1)
    require(denied["error"]["reason_code"] == "prerequisite_plan_changed", "stale confirmation not diagnosed")
    require(not private.exists() and not Path("/usr/sbin/charon-systemd").exists(), "stale confirmation mutated IPsec")
    result = apply(ipsec, initial["confirmation_sha256"])
    assert_ready(result)
    require(result["runtime_preparation"]["boot_enablement"] == "verified", "fresh boot edge not verified")
    require(stl("doctor", "ipsec", "--json")["activation_allowed"] is True, "actual native service not admitted")
    pid = run("systemctl", "show", "-p", "MainPID", "--value", "simple-tun-link-ipsec.service").strip()
    require(pid not in ("", "0"), "private service PID missing")
    require(run("systemctl", "is-enabled", "simple-tun-link-ipsec.service").strip() == "enabled", "private service not enabled")
    natt = plan_args("ipsec", "nat-t")
    ready = preview(natt)
    require(ready["runtime_preparation"]["status"] == "ready", "NAT-T cannot reuse same IPsec service")
    assert_ready(apply(natt, ready["confirmation_sha256"]))
    require(run("systemctl", "show", "-p", "MainPID", "--value", "simple-tun-link-ipsec.service").strip() == pid, "IPsec reuse restarted service")
    print("INSTALLED_IPSEC_FRESH_AND_REUSE=PASS", flush=True)

    for backend, source, helper in (("wireguard-wss", "online", wss), ("wireguard-quic", "local", quic)):
        args = plan_args(backend, "udp", source)
        initial = preview(args)
        runtime = initial["runtime_preparation"]
        require(runtime["status"] == "needs_prepare" and not helper.exists(), "companion preview did not describe absent helper")
        alternate = "local" if source == "online" else "online"
        denied = apply(plan_args(backend, "udp", alternate), initial["confirmation_sha256"], expected=1)
        require(denied["error"]["reason_code"] == "prerequisite_plan_changed" and not helper.exists(), "changed source accepted")
        if source == "local":
            asset = Path(runtime["local_asset"])
            require(not asset.exists() and asset.parent == Path("/root/stl"), "local asset fixture not clean")
            missing = apply(args, initial["confirmation_sha256"], expected=1)
            require(missing["error"]["reason_code"] == "local_source_unavailable_or_unsafe" and not helper.exists(), "missing local asset not diagnosed")
            # Package effects may have succeeded. Refresh the actual plan.
            initial = preview(args)
            runtime = initial["runtime_preparation"]
            # Obtain only the advertised public pinned asset. The actual
            # installer must independently verify it and its ownership.
            asset.parent.mkdir(mode=0o700, exist_ok=True)
            run("curl", "-fLSs", "--proto", "=https", "--proto-redir", "=https",
                runtime["official_url"], "-o", str(asset))
            asset.chmod(0o600)
            require(sha(asset) == runtime["asset_sha256"], "transferred official asset digest mismatch")
        result = apply(args, initial["confirmation_sha256"])
        assert_ready(result)
        require(helper.is_file(), "verified helper absent")
        owned = Path("/usr/local/lib/simple-tun-link") / ("wss-companion-record" if helper == wss else "quic-companion-record")
        first = (identity(helper), identity(owned))
        reused = preview(plan_args(backend, "udp", alternate))
        assert_ready(apply(plan_args(backend, "udp", alternate), reused["confirmation_sha256"]))
        require(first == (identity(helper), identity(owned)), "repeated preparation replaced owned identity")
        print(f"INSTALLED_{backend.upper().replace('-', '_')}_{source.upper()}_AND_REUSE=PASS", flush=True)

    local = stl("link", "capabilities", "--local", "--json")["modes"]
    observed = [m for m in local if m.get("runtime_preparation_plan_command")]
    require(len(observed) == 4 and all(m["runtime_preparation"]["status"] == "ready" for m in observed), "local readiness discovery not verified")
    require(identity(core) == core_identity and identity(record) == record_identity, "Core installation changed")
    require(run("systemctl", "show", "-p", "MainPID", "--value", other_service).strip() == other_pid, "unrelated service restarted")
    require(run("systemctl", "show", "-p", "MainPID", "--value", "simple-tun-link-ipsec.service").strip() == pid, "companion acquisition restarted IPsec")
    require(not stl("link", "list", "--json")["links"], "preparation created a Link")
    print(f"INSTALLED_RUNTIME_PREPARATION_COMMIT={commit}", flush=True)
    print("INSTALLED_RUNTIME_PREPARATION=PASS", flush=True)


if __name__ == "__main__":
    main()
