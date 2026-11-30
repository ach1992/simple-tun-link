#!/usr/bin/env bash
# Real systemd and TUN acceptance, only on a disposable hosted PR runner.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_REPOSITORY:-}" = ach1992/simple-tun-link
test "${GITHUB_EVENT_NAME:-}" = pull_request
test -f "$GITHUB_EVENT_PATH"
scratch="$(mktemp -d "$RUNNER_TEMP/stl-masque-managed.XXXXXXXX")"
identity="$(stat -c '%d:%i' -- "$scratch")"
cleanup() {
  code=$?
  if [ "$code" -ne 0 ]; then
    echo 'Failed disposable fixture: original evidence retained until runner disposal.' >&2
    return "$code"
  fi
  [[ -d "$scratch" && ! -L "$scratch" && "$(stat -c '%d:%i' -- "$scratch")" = "$identity" ]] || {
    echo 'Fixture identity changed; cleanup refused' >&2
    return 1
  }
  sudo rm -rf --one-file-system -- "$scratch"
}
trap cleanup EXIT
go build -o "$scratch/stl" ./cmd/stl
go test -tags stl_e2e_lab -c -o "$scratch/stl.test" ./cmd/stl
sudo chown 0:0 -- "$scratch" "$scratch/stl" "$scratch/stl.test"
sudo chmod 0700 -- "$scratch" "$scratch/stl" "$scratch/stl.test"
sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  GITHUB_ACTIONS="$GITHUB_ACTIONS" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" \
  GITHUB_REPOSITORY="$GITHUB_REPOSITORY" GITHUB_EVENT_NAME="$GITHUB_EVENT_NAME" \
  GITHUB_EVENT_PATH="$GITHUB_EVENT_PATH" STL_MASQUE_MANAGED_LAB="$scratch" \
  "$scratch/stl.test" -test.run '^TestMASQUEManagedLocalLifecycleLab$' -test.v -test.count=1 -test.timeout=340s
