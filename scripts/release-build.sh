#!/usr/bin/env bash
# Stage a signed macOS binary for local verification. GitHub Actions alone packages
# and publishes the fleet release.
set -euo pipefail
case "${1:-}" in
  --help|-h) echo "Usage: $0 (stage ck-account on macOS)"; exit 0 ;;
esac
[ "$#" -eq 0 ] || { echo "Unknown argument: $1" >&2; exit 1; }
cd "$(dirname "$0")/.."

# A stamped revision must name the source that was actually built.
require_clean_tree() {
  local status
  status=$(git status --porcelain)
  if [ -n "$status" ]; then
    echo "REFUSING: the tree has uncommitted changes." >&2
    git status --short >&2
    exit 1
  fi
}
require_clean_tree

# A clean feature branch can still contain committed changes that have not passed
# review. Keep a loud override for staging a fix locally, not for publishing it.
branch=$(git symbolic-ref -q --short HEAD || echo '<detached>')
if [ "$branch" != master ]; then
  if [ "${CK_RELEASE_ALLOW_BRANCH:-}" != 1 ]; then
    echo "REFUSING: on branch '$branch', not master. Override with CK_RELEASE_ALLOW_BRANCH=1." >&2
    exit 1
  fi
  echo "WARNING: staging on '$branch', not master." >&2
fi

# A clean local master can be ahead of origin; neither of the checks above would
# catch a revision consumers cannot fetch. A failed fetch is not an ancestry check.
rev=$(git rev-parse HEAD)
if ! (git fetch --quiet origin master && git merge-base --is-ancestor "$rev" origin/master); then
  if [ "${CK_RELEASE_ALLOW_UNLANDED:-}" != 1 ]; then
    echo "REFUSING: cannot confirm that HEAD is on origin/master. Override with CK_RELEASE_ALLOW_UNLANDED=1." >&2
    exit 1
  fi
  echo "WARNING: staging a revision not verified on origin/master." >&2
fi

if [ "$(uname -s)" != Darwin ]; then
  echo "REFUSING: the local staging script signs binaries on macOS only." >&2
  exit 1
fi

# Use the full source SHA, the committed lockfile, and a separate Cargo target
# directory so stamped and ordinary builds do not invalidate each other.
CK_BUILD_REV="$rev" CARGO_TARGET_DIR=target/stamped cargo build --locked --release --bin ck-account
require_clean_tree
if [ "$(git rev-parse HEAD)" != "$rev" ]; then
  echo "REFUSING: source revision changed during the build." >&2
  exit 1
fi

mkdir -p target/staged
stage=$(mktemp -d "target/staged/$rev.XXXXXX")
# Bash 3.2 can report success on a nounset abort; require explicit completion.
finished=0
cleanup() {
  status=$?
  if [ "${finished:-0}" -ne 1 ]; then
    rm -rf "$stage"
    if [ "$status" -eq 0 ]; then
      echo "release-build.sh: exited before successful completion" >&2
      status=1
    fi
  fi
  exit "$status"
}
trap cleanup EXIT

bin=ck-account
cp "target/stamped/release/$bin" "$stage/$bin"
# Pin the identifier across rebuilds and enable hardened runtime so attaching a
# debugger does not expose account data. Re-signing at placement would lose the pin.
codesign --force --sign - --options runtime --identifier "$bin" "$stage/$bin"
# Capture before inspecting so a quick grep cannot give codesign SIGPIPE.
signature=$(codesign -dv "$stage/$bin" 2>&1)
case "$signature" in
  *flags=*runtime*) ;;
  *) echo "REFUSING: $bin was signed without the hardened runtime." >&2; exit 1 ;;
esac
if ! printf '%s\n' "$signature" | grep -Fx "Identifier=$bin"; then
  echo "REFUSING: $bin has the wrong signing identifier." >&2
  exit 1
fi

# Hash after signing rewrites the binary. Replay the consumer's verification to
# check both the file bytes and the sidecar's two-field checksum format.
(cd "$stage" && shasum -a 256 "$bin" > "$bin.sha256" && shasum -c "$bin.sha256")

# Execute a copy of the exact staged bytes, not a binary built by `cargo test`.
# shellcheck source=scripts/lib/ckdev-binary.sh
source scripts/lib/ckdev-binary.sh
smoke=$(ckdev_binary "$stage/$bin" "$stage")
version=$("$smoke" --version)
if [[ "$version" != "ck-account "*" ($rev)" ]]; then
  echo "REFUSING: staged binary reports '$version', expected revision $rev." >&2
  exit 1
fi
python3 scripts/release_causes.py probe "$smoke" "$rev"
rm -rf "${smoke%/*}"

printf 'Staged %s: %s\n' "$stage/$bin" "$version"
# Replacing a running macOS binary in place can invalidate its mapped signature.
echo "If installing locally, place by rename, not by cp over an existing binary, and do not re-sign."
finished=1
