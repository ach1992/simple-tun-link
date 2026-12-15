#!/usr/bin/env python3
"""Crash only the exact installed STL Remove after its durable XFRM journal.

Run on the explicitly approved independent VM, with an already committed
IPsec fixture and the original local daemon admitted. Trace only fsync;
never replace an installed executable, bypass the maintenance lock, alter
a journal or expose key material. The next step is explicit reconciliation.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import select
import signal
import subprocess
import tempfile
import time

ROOT = pathlib.Path("/var/lib/simple-tun-link")
STL = pathlib.Path("/usr/local/bin/stl")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def snapshot():
    return json.loads((ROOT / "state.json").read_text())


def run_json(*args):
    return json.loads(subprocess.check_output([str(STL), *args], text=True))


def sync_count(directory):
    pattern = re.compile(r"^fsync\(\d+</var/lib/simple-tun-link>\)\s+= 0\b")
    return sum(
        1 for path in directory.glob("fsync.*")
        for line in path.read_text(errors="replace").splitlines()
        if pattern.match(line)
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link_id")
    parser.add_argument("--phase", choices=("prepared", "issuing-terminate",
                        "issuing-unload-connection", "device-absent"), default="device-absent")
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--binary-sha256", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and os.environ.get("STL_E2E_DISPOSABLE_HOST") == "approved",
            "explicit root-owned disposable VM approval required")
    subprocess.run(["systemd-detect-virt", "--vm", "--quiet"], check=True)
    require(os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"),
            "requires native manager namespace")
    require(re.fullmatch(r"lnk_[0-9a-f]{32}", args.link_id), "invalid exact Link ID")
    require(re.fullmatch(r"[0-9a-f]{40}", args.source_sha) and
            re.fullmatch(r"[0-9a-f]{64}", args.binary_sha256), "invalid build identity")
    require(hashlib.sha256(STL.read_bytes()).hexdigest() == args.binary_sha256 and
            run_json("version", "--json")["commit"] == args.source_sha,
            "installed CLI does not match expected build")
    boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    before = snapshot()
    records = [r for r in before["links"] if r["desired"]["id"] == args.link_id]
    require(len(records) == 1 and records[0]["desired"]["backend"] == "ipsec",
            "exact committed IPsec Link required")
    link = records[0]["desired"]
    require(link["underlay"] == {"local": "192.0.2.1", "peer": "192.0.2.2"},
            "requires the isolated native documentation-address fixture")
    require(not any(j["intent"]["id"] == args.link_id
                    for j in before.get("ipsec_remove_operations", [])),
            "existing journal must be reconciled, not overwritten")
    row = next(r for r in run_json("link", "list", "--json")["links"] if r["id"] == args.link_id)
    iface = pathlib.Path("/sys/class/net") / row["throughput_interface"]
    index = int((iface / "ifindex").read_text())
    require(index > 0 and (iface / "ifalias").read_text().strip() == "stl:" + args.link_id,
            "original fixture XFRM interface required")
    require(run_json("doctor", "ipsec", "--json")["activation_allowed"],
            "original local IPsec daemon must be admitted")

    # A delay before each actual fsync gives the monitor time to observe the
    # published journal and its subsequent successful directory fsync. No
    # syscall return values or on-disk state are changed by the tracer.
    with tempfile.TemporaryDirectory(prefix="stl-ipsec-remove-fsync.") as work:
        directory = pathlib.Path(work)
        with (directory / "stdout").open("w") as out, (directory / "stderr").open("w") as err:
            tracer = subprocess.Popen(
                ["strace", "-ff", "-yy", "-e", "trace=fsync", "-e", "signal=none",
                 "-e", "inject=fsync:delay_enter=750ms",
                 "-o", str(directory / "fsync"), str(STL), "link", "remove",
                 args.link_id, "--confirm", args.link_id, "--json"],
                stdout=out, stderr=err, start_new_session=True,
            )
            pidfd = None
            try:
                baseline = None
                deadline = time.monotonic() + 150
                while tracer.poll() is None and time.monotonic() < deadline:
                    if pidfd is None:
                        children = pathlib.Path(f"/proc/{tracer.pid}/task/{tracer.pid}/children")
                        try:
                            for raw in children.read_text().split():
                                pid = int(raw)
                                if os.path.samefile(f"/proc/{pid}/exe", STL):
                                    fd = os.pidfd_open(pid)
                                    if os.path.samefile(f"/proc/{pid}/exe", STL):
                                        pidfd = fd
                                        break
                                    os.close(fd)
                        except FileNotFoundError:
                            pass
                    now = snapshot()
                    journals = [j for j in now.get("ipsec_remove_operations", [])
                                if j["intent"]["id"] == args.link_id]
                    if (len(journals) == 1 and journals[0]["phase"] == args.phase
                            and journals[0]["if_index"] == index):
                        count = sync_count(directory)
                        if baseline is None:
                            baseline = count
                        elif count > baseline:
                            require(pidfd is not None, "exact installed tracee unavailable")
                            require(iface.exists() == (args.phase != "device-absent"),
                                    "unexpected original interface presence")
                            if iface.exists():
                                require(int((iface / "ifindex").read_text()) == index and
                                        (iface / "ifalias").read_text().strip() == "stl:" + args.link_id,
                                        "original interface identity changed")
                            require(now["links"] == before["links"], "committed Link changed too early")
                            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                            break
                    time.sleep(0.01)
                else:
                    raise RuntimeError("no exact durable selected crash boundary observed")
                rc = tracer.wait(timeout=15)
                require(rc in (-signal.SIGKILL, 128 + signal.SIGKILL),
                        f"expected SIGKILL status, got {rc}")
                # strace propagates the tracee's terminating signal. Check
                # death independently through the original exact-process
                # pidfd, not optional trace text (signal/exit reporting
                # differs with strace filters and versions).
                poller = select.poll()
                poller.register(pidfd, select.POLLIN)
                require(bool(poller.poll(0)), "exact tracee is still alive")
                after = snapshot()
                require(after["links"] == before["links"], "committed Links changed")
                require(after.get("ipsec_removal_receipts") == before.get("ipsec_removal_receipts"),
                        "unexpected premature receipt")
                journals = [j for j in after.get("ipsec_remove_operations", [])
                            if j["intent"]["id"] == args.link_id]
                require(len(journals) == 1 and journals[0]["phase"] == args.phase
                        and journals[0]["if_index"] == index
                        and iface.exists() == (args.phase != "device-absent"),
                        "durable selected recovery proof missing")
                if args.phase != "device-absent":
                    require(journals[0].get("kernel_boot_id") == boot and
                            journals[0].get("kernel_boot_source") == "linux-initial-pid-unshadowed-procfs-v1",
                            "trusted journal generation missing")
                label = "NATIVE_IPSEC_REMOVE_CRASH_DURABLE_DEVICE_ABSENT" if args.phase == "device-absent" else "NATIVE_IPSEC_REMOVE_CRASH_DURABLE"
                print(f"{label}=PASS phase={args.phase} ifindex={index} signal=SIGKILL tracer_status={rc}")
            finally:
                if tracer.poll() is None:
                    # Only this newly created isolated tracer process group.
                    os.killpg(tracer.pid, signal.SIGKILL)
                    tracer.wait()
                if pidfd is not None:
                    os.close(pidfd)


if __name__ == "__main__":
    main()
