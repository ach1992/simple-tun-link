#!/usr/bin/env python3
"""Reuse successful same-repository PR validation for an identical main input."""
import json
import os
import re
import subprocess


def previous_run(api, repo, base, head, tree, receipt):
    # The merge association is the authority; a branch name, green status or
    # equal source SHA alone is not a proof of the integrated comparison.
    prs = [p for p in api(f"repos/{repo}/commits/{head}/pulls")
           if p.get("merged_at") and p.get("merge_commit_sha") == head
           and p["base"]["sha"] == base and p["base"]["ref"] == "main"
           and p["base"]["repo"]["full_name"] == repo
           and p["head"]["repo"]["full_name"] == repo]
    if len(prs) != 1:
        return None
    pr = prs[0]
    source = pr["head"]["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        return None
    runs = api(f"repos/{repo}/actions/workflows/ci.yml/runs?event=pull_request"
               f"&head_sha={source}&status=success&per_page=10")["workflow_runs"]
    for run in runs:
        if (run.get("event") != "pull_request" or run.get("status") != "completed"
                or run.get("conclusion") != "success" or run.get("head_sha") != source
                or run.get("path") != ".github/workflows/ci.yml"
                or run["repository"]["full_name"] != repo
                or run["head_repository"]["full_name"] != repo
                or run["head_commit"]["tree_id"] != tree):
            continue
        run_id, attempt = run["id"], run["run_attempt"]
        if type(run_id) is not int or type(attempt) is not int or min(run_id, attempt) <= 0:
            continue
        report = api(f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
        jobs = report["jobs"]
        if report["total_count"] != len(jobs):
            continue  # Missing evidence costs a normal validation run, not a pass.
        required = {name: [job for job in jobs if job["name"] == name]
                    for name in ("plan", "validate", "go")}
        if any(len(matches) != 1 or matches[0]["status"] != "completed"
               or matches[0]["conclusion"] != "success" for matches in required.values()):
            continue
        if required["go"][0]["completed_at"] > pr["merged_at"]:
            continue
        if any(job["conclusion"] not in ("success", "skipped") for job in jobs):
            continue
        # The successful prior planner recorded the same base, tree, selected
        # flags and package scope. Its aggregate gate proved selected results.
        steps = required["plan"][0]["steps"]
        if sum(step["name"] == f"Validation inputs {receipt}" and
               step["status"] == "completed" and step["conclusion"] == "success"
               for step in steps) == 1:
            return run_id
    return None


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", "--method", "GET", path],
                                             text=True, timeout=20))


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    base, head, receipt = (os.environ[k] for k in ("BASE", "HEAD", "RECEIPT"))
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    run = None
    # Only main integration may reuse. Never reuse main evidence in a PR or
    # accept a user-provided token, cache entry, run ID or receipt as success.
    try:
        if (os.environ["GITHUB_EVENT_NAME"] == "push" and os.environ["GITHUB_REF"] == "refs/heads/main"
                and head == os.environ["GITHUB_SHA"]
                and all(re.fullmatch(r"[0-9a-f]{40}", value) for value in (base, head, tree))
                and re.fullmatch(r"[0-9a-f]{64}", receipt)):
            run = previous_run(api, repo, base, head, tree, receipt)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        print("Prior PR evidence unavailable or incomplete; run local validation normally.")
    if run:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"run_id={run}\n")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(f"Reused exact-tree [PR validation](https://github.com/{repo}/actions/runs/{run}). "
                          "No new artifact or release was qualified.\n")
    else:
        print("No matching successful prior validation; run local validation normally.")


if __name__ == "__main__":
    main()
