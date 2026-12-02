#!/usr/bin/env python3
"""Exact Git, lexical, dependency and required-gate routing regressions."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from plan import ALL, select, compare, plan, semantics
from core import affected
from check_gate import failures, NATIVE, CORE


class PlanTests(unittest.TestCase):
    def test_narrow_and_mixed(self):
        cases = [
            (["docs/CLI.md", "AGENTS.md"], set()),
            (["internal/carrier/masque/h3.go"], {"core", "snapshot", "masque"}),
            (["cmd/stl/link_masque.go"], {"core", "snapshot", "masque"}),
            (["cmd/stl/masque_managed_lifecycle_lab_test.go"], {"core", "masque"}),
            (["internal/backend/gre/backend.go"], {"core", "snapshot", "cross_backend", "masque"}),
            (["internal/backend/l2tpv3/link.go", "internal/backend/masque/backend.go"],
             {"core", "snapshot", "l2tpv3", "masque"}),
            (["internal/backend/wireguard/host.go"], {"core", "snapshot", "cross_backend", "managed_wg", "guard"}),
            (["internal/backend/ipsec/native.go"], {"core", "snapshot", "cross_backend", "ipsec", "package"}),
            (["internal/carrier/quic/helper_pin.go"], {"core", "snapshot", "managed_wg", "guard", "package"}),
            (["scripts/install.sh"], {"core", "install", "bootstrap", "mirror", "snapshot", "package", "ipsec", "syntax"}),
            (["scripts/build-artifacts.sh"], {"snapshot", "mirror", "package", "ipsec", "syntax"}),
            (["scripts/e2e/cross-backend-docker.sh"], {"cross_backend", "syntax"}),
            (["scripts/e2e/l2tpv3-netns.sh"], {"l2tpv3", "syntax"}),
            (["cmd/stl/menu_presentation.go"], {"core", "snapshot", "package", "ipsec"}),
            (["scripts/test-quick-install.sh"], {"bootstrap", "syntax"}),
            (["scripts/ci/check_docs.sh"], {"docs", "syntax", "bootstrap"}),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(select(paths), expected)

    def test_documentation_executable_inputs(self):
        path = "docs/INSTALL.md"
        official = b"/usr/bin/env -i HOME=/ test stl-bootstrap.sh\n"
        local = b"/usr/bin/env -i HOME=/root test fail SHA256_MISMATCH\n"
        for old, new, expected in (
            (official + local, official + local + b"New prose\n", {"docs"}),
            (official + local, official.replace(b"test", b"other") + local, {"docs", "bootstrap", "mirror"}),
            (official + local, official + local.replace(b"test", b"other"), {"docs", "package"}),
        ):
            self.assertEqual(select([path], {path: (old, new)}), expected)
        path = "README.md"
        self.assertEqual(select([path], {path: (b"old prose", b"new prose")}), {"docs"})
        self.assertEqual(select([path, "go.mod"], {path: (b"old", b"new")}), ALL)
        path = "docs/MIRROR.md"
        literal = b"/usr/bin/env -i HOME=/ test stl.example.com/install.sh\n"
        self.assertEqual(select([path], {path: (literal, literal.replace(b"test", b"other"))}), {"docs", "mirror"})

    def test_unknown_shared_dependency_config_ci(self):
        for path in ("go.mod", "go.sum", ".github/workflows/ci.yml", "scripts/ci/plan.py",
                     "internal/app/engine.go", "internal/state/masque.go", "internal/domain/link.go",
                     "internal/linux/link_identity.go", "cmd/stl/main.go", "cmd/stl/menu_manage.go",
                     "cmd/stl/new_test.go", "scripts/e2e/new-fixture.sh", "unknown", "config.toml"):
            with self.subTest(path=path):
                self.assertEqual(select(["docs/CLI.md", path]), ALL)
        self.assertEqual(select([]), ALL)

    def test_unit_test_only(self):
        path = "internal/backend/gre/backend_test.go"
        self.assertEqual(select([path], {path: (b"package gre\n", b"package gre\n// test\n")}), {"core"})
        path = "internal/backend/ipsec/native_test.go"
        self.assertEqual(select([path], {path: (b"package ipsec\n", b"package ipsec\n// test\n")}),
                         {"core", "cross_backend", "ipsec", "package"})
        path = "internal/backend/gre/privileged_test.go"
        self.assertEqual(select([path], {path: (None, b"//go:build special\npackage gre\n")}),
                         {"core", "cross_backend", "masque"})

    @unittest.skipUnless(shutil.which("go"), "preinstalled Go unavailable; planner falls back to pinned validation")
    def test_semantics(self):
        display = "cmd/stl/menu_traffic.go"
        source = b'package main\n\nfunc f() { menuProse(out, "old") }\n'
        ordinary = b'package x\n\n// Before\nfunc f() {}\n'
        raw = b'package x\n\nvar x = `\n// Old\n`\n'
        directive = b'//go:build linux\n\npackage x\n'
        shadow = b'package main\n\nfunc f() {\n\tmenuProse := func(_ any, s string) { send(s) }\n\tmenuProse(out, "old")\n}\n'
        action = b'package main\n\nfunc f() { menuActionSection(out, "title", "YES") }\n'
        inputs = {
            display: (source, source.replace(b'old', b'new')),
            "internal/x/ordinary.go": (ordinary, ordinary.replace(b'Before', b'After')),
            "internal/x/raw.go": (raw, raw.replace(b'Old', b'New')),
            "internal/x/directive.go": (directive, directive.replace(b'linux', b'arm64')),
            "cmd/stl/menu_shadow.go": (shadow, shadow.replace(b'old', b'new')),
            "cmd/stl/menu_action.go": (action, action.replace(b'YES', b'NO')),
            "internal/x/generated.go": (b'// Code generated old DO NOT EDIT.\npackage x\n', b'// Code generated new DO NOT EDIT.\npackage x\n'),
        }
        result = semantics(inputs)
        self.assertEqual(result, {display: "display", "internal/x/ordinary.go": "comment"})
        self.assertEqual(select([display], {display: inputs[display]}, result), {"core"})
        self.assertEqual(select(["cmd/stl/menu_companion.go"], {}, {"cmd/stl/menu_companion.go": "display"}), {"core", "package", "ipsec"})

    def test_real_git(self):
        prior = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                def git(*args):
                    return subprocess.check_output(["git", *args], text=True).strip()
                def commit(msg):
                    git("add", "-A")
                    git("-c", "user.name=CI test", "-c", "user.email=ci@example.invalid", "commit", "-qm", msg)
                    return git("rev-parse", "HEAD")
                git("init", "-q", "-b", "main")
                Path("internal/carrier/masque").mkdir(parents=True)
                Path("internal/carrier/masque/old.go").write_text("package masque\n")
                Path("docs").mkdir()
                Path("docs/CLI.md").write_text("base")
                Path("README.md").write_text("old")
                base = commit("base")
                Path("README.md").write_text("new")
                prose = commit("docs")
                self.assertEqual(plan(base, prose)[0], {"docs"})
                self.assertEqual(plan(prose, prose)[0], set())
                Path("internal/carrier/masque/old.go").rename("docs/new.md")
                Path("docs/CLI.md").unlink()
                head = commit("rename and delete")
                self.assertEqual(set(compare(prose, head)), {
                    "internal/carrier/masque/old.go", "docs/new.md", "docs/CLI.md"})
                self.assertEqual(plan(prose, head)[0], {"core", "snapshot", "masque"})
                self.assertEqual(plan(prose, head)[2], {"internal/carrier/masque": True})
                self.assertEqual(plan(base, head, True)[0], ALL)
                self.assertEqual(plan("0" * 40, head)[0], ALL)
                self.assertEqual(plan(base, base)[0], ALL)  # wrong checkout
                git("switch", "-q", "-c", "other", base)
                Path("docs/CLI.md").write_text("target advanced")
                target = commit("advanced target")
                git("switch", "-q", "main")
                self.assertEqual(plan(target, head)[0], ALL)
                self.assertEqual(plan(base, head, candidate=target)[0], ALL)
                Path("README.md").chmod(0o755)
                mode = commit("mode changed")
                self.assertEqual(plan(head, mode)[0], ALL)
                Path("docs/symlink.md").symlink_to("../README.md")
                symlink = commit("symlink")
                self.assertEqual(plan(mode, symlink)[0], ALL)
            finally:
                os.chdir(prior)

    def test_transitive_production_and_test_imports(self):
        root = Path("/repo")
        packages = [
            {"Dir": "/repo/a", "ImportPath": "a"},
            {"Dir": "/repo/b", "ImportPath": "b", "Imports": ["a"]},
            {"Dir": "/repo/c", "ImportPath": "c", "Imports": ["b"]},
            {"Dir": "/repo/d", "ImportPath": "d", "TestImports": ["b"]},
            {"Dir": "/repo/e", "ImportPath": "e", "XTestImports": ["c"]},
            {"Dir": "/repo/f", "ImportPath": "f", "Imports": ["d"]},
        ]
        self.assertEqual(affected(packages, {"a": True}, root), list("abcde"))
        self.assertEqual(affected(packages, {"a": False}, root), ["a"])
        self.assertEqual(affected(packages, {"unknown": True}, root), ["./..."])

    def test_required_gate(self):
        flags = set(NATIVE.values()) | set(CORE) | {"spoof", "syntax", "docs", "routing"}
        def receipt(selected, eligible):
            result = {"plan": {"result": "success", "outputs": {flag: str(flag in selected).lower() for flag in flags}}}
            result.update({name: {"result": "success" if eligible and flag in selected else "skipped"} for name, flag in NATIVE.items()})
            result["validate"] = {"result": "success" if set(CORE).intersection(selected) or (eligible and "spoof" in selected) else "skipped"}
            return result
        for selected, eligible in (({"docs"}, True), ({"core", "masque"}, True), (ALL, True), (ALL, False)):
            self.assertEqual(failures(receipt(selected, eligible), eligible), [])
        for status in ("failure", "cancelled", "skipped"):
            result = receipt({"core", "masque"}, True)
            result["masque-managed-systemd"]["result"] = status
            self.assertTrue(failures(result, True))
        result = receipt({"docs"}, True)
        result["validate"]["result"] = "success"
        self.assertTrue(failures(result, True))
        result = receipt({"docs"}, True)
        result["plan"]["result"] = "failure"
        self.assertTrue(failures(result, True))
        result = receipt({"docs"}, True)
        del result["plan"]["outputs"]["core"]
        self.assertTrue(failures(result, True))


if __name__ == "__main__":
    unittest.main()
