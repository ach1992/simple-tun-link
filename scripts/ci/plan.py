#!/usr/bin/env python3
"""Select validation from an exact effective Git tree comparison."""

import argparse
import hashlib
import io
import os
import json
import re
import subprocess
import sys

SUITES = frozenset(("cross_backend", "ipsec", "l2tpv3", "managed_wg",
                    "masque", "package"))

# Local validation and native qualification share the same plan. Unknown
# inputs are deliberately conservative; skipping a suite is not passing it.
LOCAL = frozenset(("core", "install", "requirements", "bootstrap", "mirror", "snapshot",
                   "spoof", "guard", "syntax", "docs", "routing"))
ALL = SUITES | LOCAL
# Local executable work uses one definition shared by selection and gate.
LOCAL_EXEC = frozenset(("core", "install", "requirements", "bootstrap", "mirror", "snapshot", "guard"))


def local_required(selected, eligible):
    return bool(LOCAL_EXEC.intersection(selected) or (eligible and "spoof" in selected))

# Narrow only audited package boundaries, not arbitrary descendants. New
# packages, non-Go inputs and shared Engine/State/configuration retain full
# qualification until their actual consumers are established.
AREAS = {
    **dict.fromkeys(("internal/backend/masque", "internal/carrier/masque",
                     "internal/masquehost"), ("masque",)),
    "internal/backend/gre": ("cross_backend", "masque"),
    "internal/backend/ipip": ("cross_backend",),
    "internal/backend/wireguard": ("cross_backend", "managed_wg", "package"),
    "internal/backend/l2tpv3": ("l2tpv3",),
    "internal/backend/ipsec": ("cross_backend", "ipsec", "package"),
    **dict.fromkeys(("internal/carrier/wss", "internal/carrier/quic",
                     "internal/quichelper", "internal/quicguard",
                     "internal/quicwgkey", "internal/quicwgorigin"),
                    ("managed_wg", "package")),
}
# Fixture ownership is exact; future non-Go inputs are not guessed from an
# extension or a directory prefix. This fixture is read by command_test.go.
TEST_DATA = {"internal/carrier/wss/testdata/restrictions-v11.yaml": "internal/carrier/wss",
             "internal/linux/testdata/wss_wg_ingress.nft": "internal/linux"}

# cmd/stl is a shared Go package, not a collection of isolated packages.
# Admit only inspected backend-specific entry points / fixtures here.
EXACT = {
    **dict.fromkeys((
        "cmd/stl/link_masque.go", "cmd/stl/link_masque_health.go",
        "cmd/stl/link_masque_reconcile.go", "cmd/stl/link_masque_retirement.go",
        "cmd/stl/link_masque_session.go", "cmd/stl/masque_helper.go",
        "cmd/stl/menu_create_masque.go", "cmd/stl/menu_import_masque.go",
        "cmd/stl/masque_managed_lifecycle_lab_test.go",
        "scripts/e2e/masque-managed-lifecycle.sh",
    ), ("masque",)),
    **dict.fromkeys((
        "scripts/e2e/gre-netns.sh", "scripts/e2e/wireguard-netns.sh",
        "scripts/e2e/throughput-bind-netns.sh",
        "scripts/e2e/cross-backend-docker.sh",
        "scripts/e2e/cross-backend.Dockerfile",
    ), ("cross_backend",)),
    **dict.fromkeys((
        "scripts/e2e/l2tpv3-netns.sh", "scripts/e2e/l2tpv3-tcp.py",
        "cmd/stl/l2tpv3_netns_test.go", "cmd/stl/local_host_crash_lab_test.go", "cmd/stl/local_receipt_lab_test.go",
        "scripts/e2e/native-local-crash.sh",
    ), ("l2tpv3",)),
    **dict.fromkeys((
        "scripts/e2e/wss-reconnect-systemd.sh",
        "scripts/e2e/quic-helper-systemd.sh",
        "scripts/e2e/quic-managed-wireguard.sh",
        "scripts/e2e/quic-managed-supervisor.py",
    ), ("managed_wg",)),
    # These are the inputs of the hosted native IPsec service workflow,
    # not product or cross-backend fixture code.
    **dict.fromkeys((
        "scripts/e2e/ipsec-direct-upholder-systemd.sh",
        "scripts/e2e/ipsec-foreign-process-marker.c",
        "scripts/e2e/ipsec-manager-preload-marker.c",
        "scripts/e2e/ipsec-installed-systemd.sh",
        "scripts/e2e/ipsec-lab-ubuntu-systemd-clean.Dockerfile",
        "scripts/e2e/ipsec-lab-ubuntu-systemd.Dockerfile",
        "scripts/e2e/ipsec-managed-existing-denied.exp",
        "scripts/e2e/ipsec-managed-existing-service.exp",
        "scripts/e2e/ipsec-managed-prepare-menu.exp",
        "scripts/e2e/ipsec-managed-prepare-systemd.sh",
        "scripts/e2e/ipsec-missing-vendor-systemd.sh",
        "scripts/e2e/ipsec-vici-probe/main.go",
        "scripts/e2e/ipsec-vici-probe/main_test.go",
    ), ("ipsec",)),
    "scripts/e2e/spoof-managed-local-queue.sh": ("spoof",),
    # Both the real package fixture and IPsec service fixture exercise
    # the canonical installer; the latter also drives the actual menu.
    **dict.fromkeys((
        "scripts/install.sh", "cmd/stl/canonical-installer.sh",
        "scripts/build-artifacts.sh",
        "cmd/stl/menu_presentation.go",
        "cmd/stl/menu_presentation_test.go",
    ), ("package", "ipsec")),
    **dict.fromkeys((
        "LICENSE", "THIRD-PARTY-NOTICES.txt",
        "scripts/local-install-entrypoint.sh",
        "scripts/quick-install.sh", "scripts/render-stable-bootstrap.sh",
        "scripts/prepare-mirror.sh", "scripts/e2e/package-prepare-docker.sh",
        "scripts/e2e/local-one-command-docker.sh",
        "scripts/e2e/quick-bootstrap-sudo-guest.sh",
        "scripts/e2e/installed-mirror-update-guest.sh",
        "scripts/e2e/installed-mirror-fixture.py",
        "scripts/e2e/terminal-offline-update.py",
        "scripts/e2e/snapshot-install-smoke.sh",
    ), ("package",)),
    # The installed PTY driver is shared by the AMD64 snapshot step and
    # the ARM64 snapshot inside the package qualification matrix.
    "scripts/e2e/terminal-operator-smoke.py": ("package", "snapshot"),
}


# These are the literal commands consumed by the existing regression/guest
# fixtures. Changing their executable text is not a prose-only docs change.
DOC_INPUTS = {
    "README.md": {"docs": rb"^/usr/bin/env -i HOME=/ .*stl-bootstrap\.sh"},
    "docs/INSTALL.md": {
        "official": rb"^/usr/bin/env -i HOME=/ .*stl-bootstrap\.sh",
        "local": rb"^/usr/bin/(?:sudo /usr/bin/)?env -i HOME=/root .*fail SHA256_MISMATCH",
    },
    "docs/MIRROR.md": {"mirror": rb"^/usr/bin/env -i HOME=/ .*stl\.example\.com/install\.sh"},
}


def documentation(path):
    return path in ("README.md", "AGENTS.md") or (
        path.startswith("docs/") and path.endswith(".md"))


def changed_entries(base, head):
    """One exact raw diff: paths, modes and full Git object identities."""
    raw = subprocess.check_output(["git", "diff", "--raw", "--no-renames",
                                  "--no-abbrev", "-z", base, head, "--"])
    if not raw:
        return {}
    fields = raw[:-1].split(b"\0")
    if raw[-1:] != b"\0" or len(fields) % 2:
        raise ValueError("malformed raw diff")
    entries = {}
    for meta, name in zip(fields[::2], fields[1::2]):
        oldmode, newmode, oldoid, newoid, status = meta[1:].split()
        modes = {b"000000", b"100644", b"100755"}
        if (not meta.startswith(b":") or oldmode not in modes or newmode not in modes
                or (oldmode != newmode and b"000000" not in (oldmode, newmode))
                or status not in (b"A", b"D", b"M")
                or not all(re.fullmatch(rb"[0-9a-f]{40}", oid) for oid in (oldoid, newoid))):
            raise ValueError("changed mode or nonregular input")
        entries[os.fsdecode(name)] = (oldoid if oldmode != b"000000" else None,
                                     newoid if newmode != b"000000" else None)
    return entries


def read_contents(entries):
    """Read only classification inputs, in one Git object batch."""
    needed = {p: pair for p, pair in entries.items()
              if p in DOC_INPUTS or p.endswith(".go")}
    oids = sorted({oid for pair in needed.values() for oid in pair if oid is not None})
    objects = {None: None}
    if oids:
        response = io.BytesIO(subprocess.check_output(["git", "cat-file", "--batch"],
                                    input=b"\n".join(oids) + b"\n"))
        for oid in oids:
            actual, kind, size = response.readline().split()
            if actual != oid or kind != b"blob":
                raise ValueError("missing or nonblob classification input")
            size = int(size)
            value = response.read(size)
            if len(value) != size or response.read(1) != b"\n":
                raise ValueError("incomplete blob")
            objects[oid] = value
        if response.read(1):
            raise ValueError("unexpected Git object response")
    return {p: tuple(objects[oid] for oid in pair) for p, pair in needed.items()}


def doc_changes(path, old, new):
    selected = set()
    if path not in DOC_INPUTS:
        return selected
    selected.add("docs")
    for key, pattern in DOC_INPUTS[path].items():
        def commands(data):
            return [line for line in (data or b"").split(b"\n") if re.match(pattern, line)]
        if commands(old) != commands(new):
            if key == "official":
                selected.update(("bootstrap", "mirror"))
            elif key == "local":
                selected.add("package")
            elif key == "mirror":
                selected.add("mirror")
            # README is a byte-identical copy of canonical INSTALL examples;
            # the documentation check rejects drift without executing them.
    return selected


# These packages are directly built or executed by hosted and documented
# native fixtures. Test-only changes there may alter shared setup/TestMain.
FIXTURE_PACKAGES = frozenset(("cmd/stl", "internal/backend/ipsec", "internal/linux",
    "internal/spoofhost", "internal/carrier/spoof", "internal/quichelper", "internal/quicguard",
    "internal/carrier/wss", "internal/carrier/quic", "internal/masquehost"))


def ordinary_unit_test(path, contents):
    if contents is None or not path.startswith("internal/") or not path.endswith("_test.go"):
        return False
    directory = os.path.dirname(path)
    if directory not in AREAS or directory in FIXTURE_PACKAGES:
        return False
    # Platform-suffixed or opt-in tests require the normal suite boundary.
    if re.search(r"_(?:amd64|arm64|386|arm|riscv64|ppc64le|s390x|windows|darwin|freebsd)_test\.go$", path):
        return False
    for data in contents[path]:
        if data is None:
            continue
        for line in data.split(b"\n"):
            if line.startswith((b"//go:build", b"// +build")) and line not in (b"//go:build linux", b"// +build linux"):
                return False
    return True


def select(paths, contents=None, semantic=None):
    """Union of validation for complete changed inputs; unknown means full."""
    if not paths:
        return ALL
    selected = set()
    semantic = semantic or {}
    for path in paths:
        if documentation(path):
            if contents is None:
                # Path-only callers cannot prove command bytes are unchanged.
                if path in DOC_INPUTS:
                    selected.update(("docs", "bootstrap", "mirror", "package"))
            elif path in DOC_INPUTS:
                selected.update(doc_changes(path, *contents[path]))
            continue
        if semantic.get(path) == "comment":
            continue
        if path in TEST_DATA:
            # Both fixtures also feed the documented WSS qualification
            # scripts. Keep the applicable hosted WSS/guard evidence.
            selected.update(("core", "managed_wg"))
            continue
        if ordinary_unit_test(path, contents):
            selected.add("core")
            continue
        if semantic.get(path) == "display":
            selected.add("core")
            # These two human-only screens are not used by installed guest
            # workflows. Other menu text can be consumed by real PTY fixtures.
            if path not in ("cmd/stl/menu_traffic.go", "cmd/stl/menu_connection_details.go"):
                selected.update(("package", "ipsec"))
            continue
        if path == "scripts/ci/check_docs.sh":
            selected.update(("docs", "syntax", "bootstrap"))
            continue
        if path in ("scripts/test-install.sh", "scripts/test-install-requirements.sh",
                    "scripts/test-quick-install.sh", "scripts/test-mirror-install.sh"):
            selected.add("syntax")
        elif path in EXACT:
            selected.update(EXACT[path])
        else:
            directory = os.path.dirname(path)
            if directory not in AREAS or not path.endswith(".go"):
                return ALL
            selected.update(AREAS[directory])
        if path.endswith(".go"):
            selected.add("core")
            # The explicitly routed native VICI probe is a standalone test
            # tool, never linked into the transferable STL artifact.
            if not path.endswith("_test.go") and path != "scripts/e2e/ipsec-vici-probe/main.go":
                selected.add("snapshot")
        if path.startswith("scripts/"):
            selected.add("syntax")
        if path in ("scripts/install.sh", "cmd/stl/canonical-installer.sh"):
            selected.update(("core", "install", "bootstrap", "mirror", "snapshot"))
        elif path in ("LICENSE", "THIRD-PARTY-NOTICES.txt", "scripts/build-artifacts.sh",
                      "scripts/local-install-entrypoint.sh", "scripts/e2e/snapshot-install-smoke.sh"):
            selected.update(("snapshot", "mirror"))
        elif path in ("scripts/quick-install.sh", "scripts/render-stable-bootstrap.sh"):
            selected.update(("bootstrap", "mirror"))
        elif path == "scripts/prepare-mirror.sh" or path == "scripts/test-mirror-install.sh":
            selected.add("mirror")
        elif path == "scripts/test-quick-install.sh":
            selected.add("bootstrap")
        elif path == "scripts/test-install.sh":
            selected.add("install")
        elif path == "scripts/test-install-requirements.sh":
            selected.add("requirements")
    if "managed_wg" in selected:
        selected.add("guard")
    return frozenset(selected)


def compare_entries(base, head):
    """Return all changed paths, including old and new names for renames."""
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        raise ValueError("missing or invalid commit identity")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != head:
        raise ValueError("checkout does not match requested head")
    subprocess.run(["git", "merge-base", "--is-ancestor", base, head], check=True)
    return changed_entries(base, head)


def compare(base, head):
    return list(compare_entries(base, head))


def semantics(contents):
    """Optional stdlib-only Go lexical comparison. Failure retains validation."""
    candidates = {}
    for path, (old, new) in contents.items():
        if not path.endswith(".go") or old is None or new is None:
            continue
        # The cheap line filter only avoids unnecessary parser launches;
        # the lexical comparison is the actual decision.
        old_text, new_text = old.decode("utf-8"), new.decode("utf-8")
        display = path.startswith("cmd/stl/menu_") and not path.endswith("_test.go")
        def ordinary_lines(text):
            return [line for line in text.splitlines() if line.strip() and
                    not line.lstrip().startswith("// ")]
        if old != new and (display or ordinary_lines(old_text) == ordinary_lines(new_text)):
            candidates[path] = [old_text, new_text]
    if not candidates:
        return {}
    env = dict(os.environ, GOTOOLCHAIN="local", GO111MODULE="off", GOWORK="off")
    try:
        result = subprocess.check_output(["go", "run", os.path.join(os.path.dirname(os.path.abspath(__file__)), "semantic.go")],
            input=json.dumps(candidates), text=True, env=env, timeout=45)
        classified = json.loads(result)
        if not isinstance(classified, dict) or any(p not in candidates or v not in ("comment", "display")
                                                  for p, v in classified.items()):
            return {}
        return classified
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}


def core_scope(paths, classified, selected):
    """Go test packages are selected later using the pinned toolchain graph."""
    if "core" not in selected or selected == ALL:
        return {}
    result = {}
    for path in paths:
        if documentation(path) or classified.get(path) == "comment":
            continue
        if path in TEST_DATA:
            result.setdefault(TEST_DATA[path], False)
            continue
        if not path.endswith(".go"):
            # Mixed installer/configuration input must keep the full Go gate.
            return {}
        directory = os.path.dirname(path)
        result[directory] = result.get(directory, False) or not path.endswith("_test.go")
    return result


def plan(base, head, force=False, candidate=None):
    if force:
        return ALL, "explicit full-ci", {}
    try:
        entries = compare_entries(base, head)
        paths = list(entries)
        if candidate:
            if not re.fullmatch(r"[0-9a-f]{40}", candidate):
                raise ValueError("invalid PR source identity")
            subprocess.run(["git", "merge-base", "--is-ancestor", base, candidate], check=True)
            subprocess.run(["git", "diff", "--quiet", head, candidate, "--"], check=True)
        if not paths:
            return frozenset(), "verified identical Git trees", {}
        # A single known broad input makes all other classifications moot.
        # Avoid reading source blobs or launching the lexical helper then.
        for path in paths:
            if (not path.endswith(".go") and not documentation(path)
                    and path not in EXACT and path not in TEST_DATA
                    and path not in ("scripts/ci/check_docs.sh", "scripts/test-install.sh",
                                     "scripts/test-install-requirements.sh", "scripts/test-quick-install.sh",
                                     "scripts/test-mirror-install.sh")):
                return ALL, "shared or unknown input; full qualification", {}
        contents = read_contents(entries)
        classified = semantics(contents)
        selected = select(paths, contents, classified)
        return selected, (f"complete comparison ({len(paths)} paths; "
                f"{len(classified)} proven comment/display-only source changes)"), core_scope(paths, classified, selected)
    except (ValueError, OSError, subprocess.CalledProcessError, UnicodeError):
        return ALL, "comparison unavailable or stale base; full qualification", {}


def input_receipt(base, tree, selected, scope):
    payload = [base, tree, sorted(selected), scope]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    selected, reason, scope = plan(args.base, args.head, args.full, args.candidate)
    message = (f"Validation: {reason}; selected={','.join(sorted(selected)) or 'none'}; "
               f"not selected={','.join(sorted(ALL - selected)) or 'none'}")
    print(message, file=sys.stderr)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as output:
            output.write(message + "\n\nNot selected is not a PASS. Native jobs remain same-repository PR-only.\n")
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != args.head:
        raise ValueError("validation checkout does not match event source")
    print("receipt=" + input_receipt(args.base, tree, selected, scope))
    print("core_scope=" + json.dumps(scope, separators=(",", ":")))
    selection = {suite: suite in selected for suite in sorted(ALL)}
    print("selection=" + json.dumps(selection, separators=(",", ":")))
    print("local_required=" + str(local_required(selected, os.environ.get("NATIVE_ELIGIBLE") == "true")).lower())


if __name__ == "__main__":
    main()
