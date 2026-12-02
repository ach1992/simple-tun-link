#!/usr/bin/env python3
"""Keep the existing required check non-skippable and verify selected results."""
import json
import os
import re
import sys

from plan import ALL, LOCAL_EXEC, local_required

NATIVE = {"wss-reconnect-systemd": "managed_wg", "quic-managed-kernel": "managed_wg",
          "masque-managed-systemd": "masque", "cross-backend": "cross_backend",
          "ipsec-provision": "ipsec", "l2tpv3": "l2tpv3", "package-prepare": "package"}
CORE = LOCAL_EXEC


def failures(needs, eligible, event="pull_request"):
    if set(needs) != {"plan", "validate", *NATIVE}:
        return ["required job set differs from validation contract"]
    if needs["plan"]["result"] != "success":
        return ["validation plan did not succeed"]
    outputs = needs["plan"]["outputs"]
    try:
        selection = json.loads(outputs["selection"])
    except (KeyError, TypeError, ValueError):
        return ["validation plan missing or invalid"]
    if (not isinstance(selection, dict) or set(selection) != ALL
            or any(type(flag) is not bool for flag in selection.values())):
        return ["validation plan missing or invalid"]
    selected = {flag for flag, enabled in selection.items() if enabled}
    expected = {job: eligible and flag in selected for job, flag in NATIVE.items()}
    reuse = outputs.get("reused_run", "")
    required_local = local_required(selected, eligible)
    if outputs.get("local_required") != str(required_local).lower():
        return ["local selection differs from required validation"]
    if reuse and (event != "push" or eligible or not required_local or not re.fullmatch(r"[1-9][0-9]*", reuse)):
        return ["invalid prior validation reuse"]
    expected["validate"] = required_local and not reuse
    result = []
    for job, required in expected.items():
        observed = needs[job]["result"]
        wanted = "success" if required else "skipped"
        if observed != wanted:
            result.append(f"{job}: expected {wanted}, observed {observed}")
    return result


if __name__ == "__main__":
    needs = json.loads(os.environ["STL_CI_NEEDS"])
    eligible = os.environ["STL_CI_NATIVE"] == "true"
    errors = failures(needs, eligible, os.environ["STL_CI_EVENT"])
    message = "\n".join(errors) if errors else "All applicable selected validation succeeded; unselected jobs were not run."
    if not eligible:
        message += " Native PR-only jobs NOT RUN on this event/origin."
    reuse = needs.get("plan", {}).get("outputs", {}).get("reused_run")
    if not errors and reuse:
        message += f" Local validation REUSED from prior PR run {reuse}; not executed again."
    print(message)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(message + "\n")
    sys.exit(bool(errors))
