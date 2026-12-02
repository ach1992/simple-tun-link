#!/usr/bin/env python3
"""Select validation from an exact effective Git tree comparison."""

import argparse
import os
import json
import re
import subprocess
import sys

SUITES = frozenset(("cross_backend", "ipsec", "l2tpv3", "managed_wg",
                    "masque", "package"))

# Local validation and native qualification share the same plan. Unknown
# inputs are deliberately conservative; skipping a suite is not passing it.
LOCAL = frozenset(("core", "install", "bootstrap", "mirror", "snapshot",
                   "spoof", "guard", "syntax", "docs", "routing"))
ALL = SUITES | LOCAL

# Narrow only established boundaries. Shared Engine, State, kernel,
# CLI dispatcher, dependencies, CI and unknown paths deliberately fall back
# to ALL. Multiple changed areas take the union, not the first match.
AREAS = (
    (("internal/backend/masque/", "internal/carrier/masque/",
      "internal/masquehost/"), ("masque",)),
    (("internal/backend/gre/",), ("cross_backend", "masque")),
    (("internal/backend/ipip/",), ("cross_backend",)),
    (("internal/backend/wireguard/",), ("cross_backend", "managed_wg")),
    (("internal/backend/l2tpv3/",), ("l2tpv3",)),
    (("internal/backend/ipsec/",), ("cross_backend", "ipsec", "package")),
    (("internal/carrier/wss/", "internal/carrier/quic/",
      "internal/quichelper/", "internal/quicguard/", "internal/quicwgkey/",
      "internal/quicwgorigin/"), ("managed_wg", "package")),
)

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
        "cmd/stl/l2tpv3_netns_test.go",
    ), ("l2tpv3",)),
    **dict.fromkeys((
        "scripts/e2e/wss-reconnect-systemd.sh",
        "scripts/e2e/quic-helper-systemd.sh",
        "scripts/e2e/quic-managed-wireguard.sh",
        "scripts/e2e/quic-managed-supervisor.py",
    ), ("managed_wg",)),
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
        "scripts/prepare-mirror.sh", "scripts/test-install.sh",
        "scripts/test-install-requirements.sh", "scripts/test-quick-install.sh",
        "scripts/test-mirror-install.sh", "scripts/e2e/package-prepare-docker.sh",
        "scripts/e2e/local-one-command-docker.sh",
        "scripts/e2e/quick-bootstrap-sudo-guest.sh",
        "scripts/e2e/installed-mirror-update-guest.sh",
        "scripts/e2e/installed-mirror-fixture.py",
        "scripts/e2e/terminal-offline-update.py",
        "scripts/e2e/snapshot-install-smoke.sh",
        "scripts/e2e/terminal-operator-smoke.py",
    ), ("package",)),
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


def read_blob(sha, path):
    """Read exact Git bytes, not untrusted paths or a working-tree symlink."""
    entry = subprocess.check_output(["git", "ls-tree", "-z", sha, "--", ":(literal)" + path])
    if not entry:
        return None
    mode, kind, oid = entry.split(b"\t", 1)[0].split()
    if mode not in (b"100644", b"100755") or kind != b"blob":
        raise ValueError("nonregular changed input")
    return subprocess.check_output(["git", "cat-file", "blob", oid.decode("ascii")])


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
    if os.path.dirname(path) in FIXTURE_PACKAGES:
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
            else:
                selected.update(doc_changes(path, *contents[path]))
            continue
        if semantic.get(path) == "comment":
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
            for prefixes, suites in AREAS:
                if path.startswith(prefixes):
                    selected.update(suites)
                    break
            else:
                return ALL
        if path.endswith(".go"):
            selected.add("core")
            if not path.endswith("_test.go"):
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
        elif path in ("scripts/test-install.sh", "scripts/test-install-requirements.sh"):
            selected.add("install")
    if "managed_wg" in selected:
        selected.add("guard")
    return frozenset(selected)


def compare(base, head):
    """Return all changed paths, including old and new names for renames."""
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        raise ValueError("missing or invalid commit identity")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != head:
        raise ValueError("checkout does not match requested head")
    subprocess.run(["git", "merge-base", "--is-ancestor", base, head], check=True)
    data = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head, "--"])
    return [os.fsdecode(path) for path in data.split(b"\0") if path]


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
        paths = compare(base, head)
        if candidate:
            if not re.fullmatch(r"[0-9a-f]{40}", candidate):
                raise ValueError("invalid PR source identity")
            subprocess.run(["git", "merge-base", "--is-ancestor", base, candidate], check=True)
            subprocess.run(["git", "diff", "--quiet", head, candidate, "--"], check=True)
        contents = {path: (read_blob(base, path), read_blob(head, path)) for path in paths}
        # A mode change, even with equal bytes, is not comment/prose evidence.
        raw = subprocess.check_output(["git", "diff", "--raw", "--no-renames", "-z", base, head, "--"])
        entries = raw.split(b"\0")
        for meta in entries[::2]:
            if meta:
                oldmode, newmode = meta[1:].split()[:2]
                if oldmode != newmode and oldmode != b"000000" and newmode != b"000000":
                    return ALL, "changed file mode; full qualification", {}
        if not paths:
            return frozenset(), "verified identical Git trees", {}
        classified = semantics(contents)
        selected = select(paths, contents, classified)
        return selected, (f"complete comparison ({len(paths)} paths; "
                f"{len(classified)} proven comment/display-only source changes)"), core_scope(paths, classified, selected)
    except (ValueError, OSError, subprocess.CalledProcessError, UnicodeError):
        return ALL, "comparison unavailable or stale base; full qualification", {}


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
    print("core_scope=" + json.dumps(scope, separators=(",", ":")))
    for suite in sorted(ALL):
        print(f"{suite}={'true' if suite in selected else 'false'}")


if __name__ == "__main__":
    main()
