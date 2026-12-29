#!/usr/bin/env bash
# Start the executable from the archive and check that it came from this checkout.
set -eo pipefail
source "$(dirname "$0")/lib/ckdev-binary.sh"

smoke_binary=$(ckdev_binary "$1" "$2")
# Compare against the checkout, not the revision passed to the build.
built_rev=$(git rev-parse HEAD)
v=$("$smoke_binary" --version)
echo "ck-account -> $v"
case "$v" in
  *unknown*) echo 'REFUSING: ck-account cannot name its own revision'; exit 1 ;;
esac
if [[ "$v" != "ck-account $CRATE_VERSION "* ]]; then
  echo "REFUSING: ck-account does not report crate version $CRATE_VERSION"
  exit 1
fi
if [[ "$v" != "ck-account $CRATE_VERSION ($built_rev)" ]]; then
  echo 'REFUSING: ck-account reports a revision that is not the checked-out source'
  echo "  reported: $v"
  echo "  built at: $built_rev"
  exit 1
fi
python3 "$(dirname "$0")/release_causes.py" probe "$smoke_binary" "$built_rev"
