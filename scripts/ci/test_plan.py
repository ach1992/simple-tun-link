#!/usr/bin/env python3
"""Exact Git, lexical, dependency and required-gate routing regressions."""
import os
import json
import re
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from plan import ALL, select, compare, plan, semantics, input_receipt, core_scope, local_required
from core import affected
from check_gate import failures, NATIVE, CORE
from reuse import previous_run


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
            (["internal/backend/wireguard/host.go"], {"core", "snapshot", "cross_backend", "managed_wg", "guard", "package"}),
            (["internal/backend/ipsec/native.go"], {"core", "snapshot", "cross_backend", "ipsec", "package"}),
            (["internal/carrier/quic/helper_pin.go"], {"core", "snapshot", "managed_wg", "guard", "package"}),
            (["scripts/install.sh"], {"core", "install", "bootstrap", "mirror", "snapshot", "package", "ipsec", "syntax"}),
            (["scripts/build-artifacts.sh"], {"snapshot", "mirror", "package", "ipsec", "syntax"}),
            (["scripts/e2e/cross-backend-docker.sh"], {"cross_backend", "syntax"}),
            (["scripts/e2e/l2tpv3-netns.sh"], {"l2tpv3", "syntax"}),
            (["cmd/stl/menu_presentation.go"], {"core", "snapshot", "package", "ipsec"}),
            (["scripts/test-quick-install.sh"], {"bootstrap", "syntax"}),
            (["scripts/test-mirror-install.sh"], {"mirror", "syntax"}),
            (["scripts/test-install.sh"], {"install", "syntax"}),
            (["scripts/test-install-requirements.sh"], {"requirements", "syntax"}),
            (["scripts/test-install.sh", "scripts/test-install-requirements.sh"], {"install", "requirements", "syntax"}),
            (["scripts/e2e/spoof-managed-local-queue.sh"], {"spoof", "syntax"}),
            (["scripts/e2e/ipsec-managed-prepare-menu.exp"], {"ipsec", "syntax"}),
            (["scripts/e2e/ipsec-vici-probe/main.go"], {"core", "ipsec", "syntax"}),
            (["scripts/e2e/ipsec-vici-probe/main_test.go"], {"core", "ipsec", "syntax"}),
            (["scripts/ci/check_docs.sh"], {"docs", "syntax", "bootstrap"}),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(select(paths), expected)

    def test_shared_installed_fixture_routes(self):
        # Both architecture-specific snapshot consumers execute this PTY
        # driver. The native package matrix alone cannot cover AMD64.
        path = "scripts/e2e/terminal-operator-smoke.py"
        expected = {"package", "snapshot", "syntax"}
        self.assertEqual(select([path]), expected)
        self.assertEqual(select([path, "docs/CLI.md"], {}), expected)
        for eligible in (True, False):
            self.assertTrue(local_required(expected, eligible))
        self.assertEqual(select([path, "internal/backend/l2tpv3/link.go"]),
                         expected | {"core", "l2tpv3"})
        # Other known shared executable inputs must keep every existing
        # hosted consumer; no generic dependency framework is needed.
        for path, consumers in (
            ("scripts/e2e/snapshot-install-smoke.sh", {"package", "snapshot"}),
            ("scripts/local-install-entrypoint.sh", {"package", "snapshot", "mirror"}),
            ("scripts/quick-install.sh", {"package", "bootstrap", "mirror"}),
            ("scripts/render-stable-bootstrap.sh", {"package", "bootstrap", "mirror"}),
            ("scripts/prepare-mirror.sh", {"package", "mirror"}),
            ("scripts/e2e/terminal-offline-update.py", {"package"}),
        ):
            with self.subTest(path=path):
                self.assertTrue((consumers | {"syntax"}) <= select([path]))
        root = Path(__file__).resolve().parents[2]
        smoke = (root / "scripts/e2e/snapshot-install-smoke.sh").read_text()
        package = (root / "scripts/e2e/package-prepare-docker.sh").read_text()
        ci = (root / ".github/workflows/ci.yml").read_text()
        self.assertIn('python3 scripts/e2e/terminal-operator-smoke.py "$installed"', smoke)
        self.assertIn('scripts/e2e/snapshot-install-smoke.sh --bundle "$root/bundle"', package)
        self.assertRegex(ci, r'(?m)^        if: fromJSON\([^\n]*\)\.snapshot\n        run: .*scripts/e2e/snapshot-install-smoke\.sh$')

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

    @unittest.skipUnless(shutil.which("go"), "preinstalled Go unavailable; planner falls back to pinned validation")
    def test_example_output_is_executable(self):
        base = b'package gre\n\nfunc Example() {\n\t// Output:\n\t// before\n}\n'
        variants = (
            base.replace(b"before", b"after"),
            base.replace(b"Output:", b"Unordered output:"),
            base.replace(b"// Output:\n\t// before", b"// Ordinary explanation"),
            base.replace(b"\t// before\n", b""),
        )
        inputs = {f"internal/backend/gre/example{i}_test.go": (base, new)
                  for i, new in enumerate(variants)}
        ordinary = "internal/backend/gre/example_comment_test.go"
        inputs[ordinary] = (base, base.replace(b"func Example()", b"// Example documents the API.\nfunc Example()"))
        self.assertEqual(semantics(inputs), {ordinary: "comment"})
        for path in inputs.keys() - {ordinary}:
            self.assertEqual(select([path], {path: inputs[path]}, {}), {"core"})

    def test_native_fixture_and_offline_check_ownership(self):
        root = Path(__file__).resolve().parents[2]
        from plan import EXACT
        workflow = (root / ".github/workflows/ipsec-provision-e2e.yml").read_text()
        for path in set(re.findall(r"scripts/e2e/ipsec-[a-z0-9.-]+(?:\.[a-z]+|Dockerfile)", workflow)):
            if path.endswith("Dockerfile") or path.endswith((".sh", ".c", ".exp")):
                self.assertEqual(EXACT[path], ("ipsec",), path)
        self.assertEqual(core_scope(["scripts/e2e/ipsec-vici-probe/main.go"], {}, {"core", "ipsec", "syntax"}),
                         {"scripts/e2e/ipsec-vici-probe": True})
        self.assertTrue(local_required({"requirements"}, False))
        self.assertTrue(local_required({"requirements"}, True))
        self.assertFalse(local_required({"ipsec"}, True))
        self.assertFalse(local_required({"spoof"}, False))
        self.assertTrue(local_required({"spoof"}, True))
        ci = (root / ".github/workflows/ci.yml").read_text()
        self.assertEqual(ci.count("bash scripts/test-install-requirements.sh"), 1)
        self.assertIn(".requirements && !fromJSON(needs.plan.outputs.selection || '{}').install", ci)
        self.assertIn('bash "$(dirname "$0")/test-install-requirements.sh"', (root / "scripts/test-install.sh").read_text())
        self.assertEqual(ci.count("bash scripts/ci/check_docs.sh"), 1)
        self.assertIn(".docs && !fromJSON(steps.scope.outputs.selection || '{}').bootstrap", ci)
        self.assertIn('source "$repo/scripts/ci/check_docs.sh"', (root / "scripts/test-quick-install.sh").read_text())
        # Exact integrated evidence may cover the plan-side checks too. Each
        # must still run normally if the reuse step has no accepted run ID.
        reuse_index = ci.index("- name: Reuse exact previously validated integration inputs")
        for title, flag in (
            ("Documentation command contract", "docs"),
            ("Tracked fixture syntax and canonical installer identity", "syntax"),
            ("Qualification routing and gate regression", "routing"),
        ):
            index = ci.index("- name: " + title)
            self.assertLess(reuse_index, index)
            step = ci[index:].splitlines()[1]
            self.assertIn("steps.reuse.outputs.run_id == ''", step)
            self.assertIn("fromJSON(steps.scope.outputs.selection || '{}')." + flag, step)
        self.assertTrue(local_required({"docs", "bootstrap"}, False))
        self.assertTrue(local_required({"docs", "bootstrap"}, True))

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
                Path("docs/target.md").write_text("target advanced")
                target = commit("advanced target")
                git("switch", "-q", "main")
                self.assertEqual(plan(target, head)[0], ALL)
                self.assertEqual(plan(base, head, candidate=target)[0], ALL)
                git("-c", "user.name=CI test", "-c", "user.email=ci@example.invalid", "merge", "--no-ff", "-qm", "effective merge", target)
                effective = git("rev-parse", "HEAD")
                self.assertEqual(plan(target, effective, candidate=head)[0], ALL)
                self.assertNotEqual(git("rev-parse", f"{effective}^{{tree}}"), git("rev-parse", f"{head}^{{tree}}"))
                head = effective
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

    def test_fixture_and_unknown_nested_inputs(self):
        fixture = "internal/carrier/wss/testdata/restrictions-v11.yaml"
        self.assertEqual(select([fixture]), {"core", "managed_wg", "guard"})
        self.assertEqual(core_scope([fixture], {}, {"core"}), {"internal/carrier/wss": False})
        for path in ("internal/carrier/wss/new/config.yaml", "internal/carrier/wss/new/subpackage.go",
                     "internal/carrier/wss/new/subpackage_test.go", "internal/app/new_test.go"):
            contents = {path: (None, b"package example\n")} if path.endswith(".go") else {}
            self.assertEqual(select([path], contents), ALL)

    def test_workflow_contract(self):
        root = Path(__file__).resolve().parents[2]
        ci = (root / ".github/workflows/ci.yml").read_text()
        jobs = set(re.findall(r"^  ([a-z0-9_-]+):$", ci.split("jobs:\n", 1)[1], re.M))
        self.assertEqual(jobs, {"plan", "validate", "go", *NATIVE})
        for suite in ALL:
            self.assertNotIn(f"needs.plan.outputs.{suite} ==", ci)
            self.assertNotIn(f"steps.scope.outputs.{suite} ==", ci)
            self.assertRegex(ci, rf"fromJSON\([^\n]*?\)\.{re.escape(suite)}\b")
        for name, suite in NATIVE.items():
            section = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)", ci, re.M | re.S)
            self.assertIsNotNone(section)
            self.assertRegex(section[1], rf"fromJSON\([^\n]*?\)\.{re.escape(suite)}\b")
        needs = re.search(r"^  go:\n    needs: \[([^\]]+)\]", ci, re.M)
        self.assertIsNotNone(needs)
        self.assertEqual({name.strip() for name in needs[1].split(",")}, jobs - {"go"})
        for workflow in (root / ".github/workflows").glob("*.yml"):
            text = workflow.read_text()
            checkouts = re.findall(r"- uses: actions/checkout@[^\n]+\n((?: +[^\n]*\n)*?)(?=      - |\Z)", text)
            self.assertEqual(len(checkouts), text.count("- uses: actions/checkout@"), workflow.name)
            for checkout in checkouts:
                self.assertIn("ref: ${{ github.sha }}", checkout, workflow.name)
                self.assertIn("persist-credentials: false", checkout, workflow.name)

    def test_exact_tree_reuse(self):
        repo = "owner/repo"
        base, head, source, tree = (ch * 40 for ch in "abcd")
        selected = {"core", "docs", "bootstrap", "syntax", "routing"}
        fingerprint = input_receipt(base, tree, selected, {"internal/example": True})
        self.assertNotEqual(fingerprint, input_receipt(base, tree, selected, {"internal/example": False}))
        self.assertNotEqual(fingerprint, input_receipt(head, tree, selected, {"internal/example": True}))
        self.assertNotEqual(fingerprint, input_receipt(base, tree, selected - {"routing"}, {"internal/example": True}))
        merged = "2026-12-02T14:20:50Z"
        pr = {"merged_at": merged, "merge_commit_sha": head,
              "base": {"sha": base, "ref": "main", "repo": {"full_name": repo}},
              "head": {"sha": source, "repo": {"full_name": repo}}}
        run = {"event": "pull_request", "status": "completed", "conclusion": "success", "head_sha": source,
               "path": ".github/workflows/ci.yml", "repository": {"full_name": repo},
               "head_repository": {"full_name": repo}, "head_commit": {"tree_id": tree}, "id": 123, "run_attempt": 1}
        jobs = [{"name": name, "status": "completed", "conclusion": "success", "completed_at": merged,
                 "steps": []} for name in ("plan", "validate", "go")]
        jobs[0]["steps"] = [{"name": f"Validation inputs {fingerprint}", "status": "completed", "conclusion": "success"}]
        evidence = {"prs": [pr], "runs": {"workflow_runs": [run]}, "jobs": {"jobs": jobs, "total_count": len(jobs)}}
        def attempt(data):
            def api(path):
                if "/commits/" in path:
                    return data["prs"]
                if "/workflows/" in path:
                    return data["runs"]
                self.assertIn("/runs/123/attempts/1/jobs", path)
                return data["jobs"]
            return previous_run(api, repo, base, head, tree, fingerprint)
        self.assertEqual(attempt(evidence), 123)
        for mutation in (
            lambda e: e["prs"][0]["base"].update(sha=head),
            lambda e: e["prs"][0]["head"]["repo"].update(full_name="fork/repo"),
            lambda e: e["prs"][0].update(merge_commit_sha=source),
            lambda e: e["runs"]["workflow_runs"][0].update(event="push"),
            lambda e: e["runs"]["workflow_runs"][0]["head_commit"].update(tree_id=source),
            lambda e: e["jobs"].update(total_count=4),
            lambda e: e["jobs"]["jobs"][0]["steps"][0].update(name="Validation inputs wrong"),
            lambda e: e["jobs"]["jobs"][0].update(conclusion="failure"),
            lambda e: e["jobs"]["jobs"][1].update(conclusion="skipped"),
            lambda e: e["jobs"]["jobs"][2].update(conclusion="failure"),
            lambda e: e["jobs"]["jobs"][2].update(completed_at="2026-12-02T14:21:00Z"),
        ):
            data = deepcopy(evidence)
            mutation(data)
            self.assertIsNone(attempt(data))

    def test_required_gate(self):
        def receipt(selected, eligible):
            outputs = {"selection": json.dumps({flag: flag in selected for flag in ALL}),
                       "local_required": str(local_required(selected, eligible)).lower()}
            result = {"plan": {"result": "success", "outputs": outputs}}
            result.update({name: {"result": "success" if eligible and flag in selected else "skipped"} for name, flag in NATIVE.items()})
            result["validate"] = {"result": "success" if set(CORE).intersection(selected) or (eligible and "spoof" in selected) else "skipped"}
            return result
        for selected, eligible in (({"docs"}, True), ({"docs", "bootstrap"}, True),
                                   ({"docs", "bootstrap"}, False), ({"requirements"}, True), ({"requirements"}, False), ({"ipsec"}, True), ({"spoof"}, True), ({"spoof"}, False), ({"core", "masque"}, True),
                                   ({"package", "snapshot", "syntax"}, True),
                                   ({"package", "snapshot", "syntax"}, False),
                                   (ALL, True), (ALL, False)):
            self.assertEqual(failures(receipt(selected, eligible), eligible), [])
        for status in ("failure", "cancelled", "skipped"):
            result = receipt({"core", "masque"}, True)
            result["masque-managed-systemd"]["result"] = status
            self.assertTrue(failures(result, True))
        result = receipt({"docs", "bootstrap"}, True)
        result["validate"]["result"] = "skipped"
        self.assertTrue(failures(result, True))
        result = receipt({"docs"}, True)
        result["validate"]["result"] = "success"
        self.assertTrue(failures(result, True))
        result = receipt({"docs"}, True)
        result["plan"]["result"] = "failure"
        self.assertTrue(failures(result, True))
        result = receipt({"docs"}, True)
        del result["plan"]["outputs"]["selection"]
        self.assertTrue(failures(result, True))
        result = receipt({"core", "docs", "bootstrap", "syntax", "routing"}, False)
        result["plan"]["outputs"]["reused_run"] = "123"
        result["validate"]["result"] = "skipped"
        self.assertEqual(failures(result, False, "push"), [])
        self.assertTrue(failures(result, False, "pull_request"))
        result["validate"]["result"] = "success"
        self.assertTrue(failures(result, False, "push"))


if __name__ == "__main__":
    unittest.main()
