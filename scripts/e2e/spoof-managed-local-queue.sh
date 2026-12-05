#!/usr/bin/env bash
# Real PID1 helper and local TUN only; no carrier traffic.
# Seed the migration with the actual immutable v0.1.40 Engine/helper.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_REPOSITORY:-}" = ach1992/simple-tun-link
test "${GITHUB_EVENT_NAME:-}" = pull_request
test -f "$GITHUB_EVENT_PATH"
build="$(mktemp -d "$RUNNER_TEMP/stl-spoof-build.XXXXXXXX")"
fixture=""
identity=""
cleanup() {
  code=$?
  if [[ "$code" != 0 ]]; then
    echo 'Failed disposable local queue fixture; retain evidence until runner disposal.' >&2
    return "$code"
  fi
  [[ -n "$fixture" && -d "$fixture" && ! -L "$fixture" && "$(sudo stat -c '%d:%i' -- "$fixture")" = "$identity" ]] || {
    echo 'Fixture identity changed; cleanup refused' >&2
    return 1
  }
  sudo rm -rf --one-file-system -- "$fixture"
  rm -rf -- "$build"
}
trap cleanup EXIT
go build -o "$build/stl" ./cmd/stl
go test -tags stl_e2e_lab -c -o "$build/stl.test" ./cmd/stl
legacy_sha=2f8262149d2e975ba020ca796365cea17e95f216
if ! git cat-file -e "$legacy_sha^{commit}" 2>/dev/null; then
  git fetch --no-tags --depth=1 origin "$legacy_sha"
fi
test "$(git rev-parse "$legacy_sha^{commit}")" = "$legacy_sha"
mkdir "$build/legacy"
git archive "$legacy_sha" | tar -x -C "$build/legacy"
cp cmd/stl/spoof_legacy_seed_lab_test.go "$build/legacy/cmd/stl/"
(
  cd "$build/legacy"
  go build -o "$build/stl.v11" ./cmd/stl
  go test -tags stl_e2e_lab -c -o "$build/stl-legacy.test" ./cmd/stl
)
echo "SPOOF_LEGACY_SOURCE_SHA=$legacy_sha"
sha256sum "$build/stl.v11" "$build/stl"

fixture="$(sudo mktemp -d /var/lib/stl-spoof-local.XXXXXXXX)"
identity="$(sudo stat -c '%d:%i' -- "$fixture")"
sudo install -d -o root -g root -m 0700 "$fixture/bin"
sudo install -o root -g root -m 0700 "$build/stl.v11" "$fixture/stl.v11"
sudo install -o root -g root -m 0700 "$build/stl.v11" "$fixture/bin/stl"
sudo install -o root -g root -m 0700 "$build/stl" "$fixture/stl.next"
sudo install -o root -g root -m 0700 "$build/stl-legacy.test" "$fixture/stl-legacy.test"
sudo install -o root -g root -m 0700 "$build/stl.test" "$fixture/stl.test"
sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  GITHUB_ACTIONS="$GITHUB_ACTIONS" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" \
  GITHUB_REPOSITORY="$GITHUB_REPOSITORY" GITHUB_EVENT_NAME="$GITHUB_EVENT_NAME" \
  GITHUB_EVENT_PATH="$GITHUB_EVENT_PATH" STL_SPOOF_MANAGED_QUEUE_LAB="$fixture" \
  "$fixture/stl.test" -test.run '^TestSpoofManagedLocalQueueLab$' -test.v -test.count=1 -test.timeout=200s
