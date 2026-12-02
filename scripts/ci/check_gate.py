#!/usr/bin/env python3
"""Keep the existing required check non-skippable and verify selected results."""
import json
import os
import sys

NATIVE = {"wss-reconnect-systemd": "managed_wg", "quic-managed-kernel": "managed_wg",
          "masque-managed-systemd": "masque", "cross-backend": "cross_backend",
          "ipsec-provision": "ipsec", "l2tpv3": "l2tpv3", "package-prepare": "package"}
CORE = ("core", "install", "bootstrap", "mirror", "snapshot", "guard")


def failures(needs, eligible):
    if needs["plan"]["result"] != "success":
        return ["validation plan did not succeed"]
    outputs = needs["plan"]["outputs"]
    flags = set(NATIVE.values()) | set(CORE) | {"spoof", "syntax", "docs", "routing"}
    if any(outputs.get(flag) not in ("true", "false") for flag in flags):
        return ["validation plan missing or invalid"]
    selected = {flag for flag in flags if outputs[flag] == "true"}
    expected = {job: eligible and flag in selected for job, flag in NATIVE.items()}
    expected["validate"] = bool(selected.intersection(CORE) or (eligible and "spoof" in selected))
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
    errors = failures(needs, eligible)
    message = "\n".join(errors) if errors else "All applicable selected validation succeeded; unselected jobs were not run."
    if not eligible:
        message += " Native PR-only jobs NOT RUN on this event/origin."
    print(message)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(message + "\n")
    sys.exit(bool(errors))
