#!/usr/bin/env python3
"""Select additional qualification, never replace the always-run Go gate."""

import argparse
import os
import re
import subprocess
import sys

SUITES = frozenset(("cross_backend", "ipsec", "l2tpv3", "managed_wg",
                    "masque", "package"))

# Narrow only established boundaries. Shared Engine, State, kernel,
# CLI dispatcher, dependencies, CI and unknown paths deliberately fall back
# to ALL. Multiple changed areas take the union, not the first match.
AREAS = (
    (("internal/backend/masque/", "internal/carrier/masque/",
      "internal/masquehost/"), ("masque",)),
    (("internal/backend/gre/", "internal/backend/ipip/"), ("cross_backend",)),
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
        "README.md", "docs/INSTALL.md", "LICENSE", "THIRD-PARTY-NOTICES.txt",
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


def select(paths):
    """Union of additional suites for a complete, nonempty path comparison."""
    if not paths:
        return SUITES
    selected = set()
    for path in paths:
        if path in EXACT:
            selected.update(EXACT[path])
        elif path == "AGENTS.md" or (path.startswith("docs/") and path.endswith(".md")):
            # Literal installation docs above are deliberately not exempt.
            continue
        else:
            for prefixes, suites in AREAS:
                if path.startswith(prefixes):
                    selected.update(suites)
                    break
            else:
                return SUITES
    return frozenset(selected)


def compare(base, head):
    """Return all changed paths, including old and new names for renames."""
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        raise ValueError("missing or invalid commit identity")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != head:
        raise ValueError("checkout does not match requested head")
    # If the candidate is behind/divergent from its integration target,
    # selective evidence is insufficient. Full qualification remains possible.
    subprocess.run(["git", "merge-base", "--is-ancestor", base, head], check=True)
    data = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head, "--"])
    return [os.fsdecode(path) for path in data.split(b"\0") if path]


def plan(base, head, force=False):
    if force:
        return SUITES, "explicit full-ci"
    try:
        paths = compare(base, head)
        return select(paths), f"complete comparison ({len(paths)} changed paths)"
    except (ValueError, OSError, subprocess.CalledProcessError):
        return SUITES, "comparison unavailable or stale base; full qualification"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    selected, reason = plan(args.base, args.head, args.full)
    print(f"Additional qualification: {reason}; selected={','.join(sorted(selected)) or 'none'}; "
          f"not selected={','.join(sorted(SUITES - selected)) or 'none'}",
          file=sys.stderr)
    for suite in sorted(SUITES):
        print(f"{suite}={'true' if suite in selected else 'false'}")


if __name__ == "__main__":
    main()
