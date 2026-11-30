#!/usr/bin/env python3
"""Routing tests use real Git comparisons for rename/deletion and stale bases."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from plan import SUITES, compare, plan, select


class PlanTests(unittest.TestCase):
    def test_narrow_and_mixed(self):
        cases = [
            (["docs/CLI.md", "AGENTS.md"], set()),
            (["docs/INSTALL.md", "docs/CLI.md"], {"package"}),
            (["README.md"], {"package"}),
            (["internal/carrier/masque/h3.go"], {"masque"}),
            (["cmd/stl/link_masque.go"], {"masque"}),
            (["cmd/stl/masque_managed_lifecycle_lab_test.go"], {"masque"}),
            (["internal/backend/l2tpv3/link.go", "internal/backend/masque/backend.go"],
             {"l2tpv3", "masque"}),
            (["internal/backend/wireguard/host.go"], {"cross_backend", "managed_wg"}),
            (["internal/backend/ipsec/native.go"], {"cross_backend", "ipsec", "package"}),
            (["internal/carrier/quic/helper_pin.go"], {"managed_wg", "package"}),
            (["scripts/install.sh"], {"package", "ipsec"}),
            (["scripts/build-artifacts.sh"], {"package", "ipsec"}),
            (["scripts/e2e/cross-backend-docker.sh"], {"cross_backend"}),
            (["scripts/e2e/l2tpv3-netns.sh"], {"l2tpv3"}),
            (["cmd/stl/menu_presentation.go"], {"package", "ipsec"}),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(select(paths), expected)

    def test_unknown_and_shared_select_all(self):
        for path in ("go.mod", "go.sum", ".github/workflows/ci.yml",
                     "scripts/ci/plan.py", "internal/app/engine.go",
                     "internal/state/masque.go", "internal/domain/link.go",
                     "internal/linux/link_identity.go", "cmd/stl/main.go",
                     "cmd/stl/menu_manage.go", "cmd/stl/new_test.go",
                     "scripts/e2e/new-fixture.sh", "unknown"):
            with self.subTest(path=path):
                self.assertEqual(select(["docs/CLI.md", path]), SUITES)
        self.assertEqual(select([]), SUITES)

    def test_real_comparison(self):
        prior = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                def git(*args):
                    return subprocess.check_output(["git", *args], text=True).strip()
                def commit(msg):
                    git("add", "-A")
                    git("-c", "user.name=CI test", "-c", "user.email=ci@example.invalid",
                        "commit", "-qm", msg)
                    return git("rev-parse", "HEAD")
                git("init", "-q", "-b", "main")
                Path("internal/carrier/masque").mkdir(parents=True)
                Path("internal/carrier/masque/old.go").write_text("fixture")
                Path("docs").mkdir()
                Path("docs/CLI.md").write_text("base")
                base = commit("base")
                Path("internal/carrier/masque/old.go").rename("docs/new.md")
                Path("docs/CLI.md").unlink()
                head = commit("rename and delete")
                self.assertEqual(set(compare(base, head)), {
                    "internal/carrier/masque/old.go", "docs/new.md", "docs/CLI.md"})
                self.assertEqual(plan(base, head)[0], {"masque"})
                self.assertEqual(plan(base, head, True)[0], SUITES)
                self.assertEqual(plan("0" * 40, head)[0], SUITES)
                self.assertEqual(plan(base, base)[0], SUITES)  # wrong checkout
                git("switch", "-q", "-c", "other", base)
                Path("docs/CLI.md").write_text("target advanced")
                target = commit("advanced target")
                git("switch", "-q", "main")
                self.assertEqual(plan(target, head)[0], SUITES)
            finally:
                os.chdir(prior)


if __name__ == "__main__":
    unittest.main()
