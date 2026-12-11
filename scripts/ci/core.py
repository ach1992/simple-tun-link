#!/usr/bin/env python3
"""Check Go formatting, then vet/test the selected packages and actual consumers."""
import json
import os
import subprocess
import sys
from pathlib import Path


def affected(packages, scope, root):
    by_dir = {str(Path(p["Dir"]).relative_to(root)): p for p in packages}
    if not scope or not scope.keys() <= by_dir.keys():
        return ["./..."]
    sources = {by_dir[d]["ImportPath"] for d, production in scope.items() if production}
    tests = {by_dir[d]["ImportPath"] for d in scope}
    # First follow actual production reverse imports transitively. Then add
    # test-only consumers of that closure. Test imports do not alter packages
    # importing their production package.
    while True:
        expanded = sources | {p["ImportPath"] for p in packages
                              if sources.intersection(p.get("Imports", []))}
        if expanded == sources:
            break
        sources = expanded
    tests.update(sources)
    tests.update(p["ImportPath"] for p in packages if sources.intersection(
        p.get("TestImports", []) + p.get("XTestImports", [])))
    return sorted(tests) or ["./..."]


def go_packages():
    data = subprocess.check_output(["go", "list", "-json=Dir,ImportPath,Imports,TestImports,XTestImports", "./..."], text=True)
    decoder = json.JSONDecoder()
    packages = []
    while data.strip():
        package, end = decoder.raw_decode(data.lstrip())
        packages.append(package)
        data = data.lstrip()[end:]
    return packages


def main():
    files = subprocess.check_output(["gofmt", "-l", "."], text=True)
    if files:
        print(files, end="", file=sys.stderr)
        raise SystemExit(1)
    scope = json.loads(os.environ.get("STL_CI_CORE_SCOPE", "{}"))
    if scope:
        packages = affected(go_packages(), scope, Path.cwd())
    else:
        packages = ["./..."]
    print("Go validation packages: " + " ".join(packages), flush=True)
    subprocess.run(["go", "vet", *packages], check=True)
    # The explicit full vet pass above covers go test's default subset.
    subprocess.run(["go", "test", "-vet=off", *packages], check=True)


if __name__ == "__main__":
    main()
