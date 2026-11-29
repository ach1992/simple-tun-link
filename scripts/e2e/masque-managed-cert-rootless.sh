#!/usr/bin/env bash
# Real system CA and file-lifecycle test in a disposable mapped-root chroot.
# This never installs a CA into the host or connects to an outside endpoint.
set -euo pipefail
[[ $# -eq 0 && $(id -u) != 0 && $(printenv STL_MASQUE_MANAGED_CERT_E2E || :) == approved ]] || {
  echo "Run as non-root with STL_MASQUE_MANAGED_CERT_E2E=approved" >&2
  exit 2
}
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$repo"
lab=$(mktemp -d "$repo/.managed-cert-lab.XXXXXXXX")
chmod 0700 "$lab"
cleanup() {
  [[ -d $lab && ! -L $lab && $(stat -c %u -- "$lab") == "$(id -u)" ]] || return 1
  rm -rf -- "$lab"
}
trap cleanup EXIT
mkdir -m 700 "$lab/tmp"
CGO_ENABLED=0 go test -c -o "$lab/test" ./internal/masquehost
STL_MANAGED_CERTIFICATE_FILE_LAB=approved unshare -Urn -- chroot "$lab" /test \
  -test.run '^TestManagedCertificateStagingSystemTrustLab$' -test.v

