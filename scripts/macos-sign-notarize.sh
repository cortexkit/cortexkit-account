#!/usr/bin/env bash
# Sign ck-account with Developer ID, package its notices, and notarize the ZIP.
# The checksum is written only after Apple accepts the exact archive being released.
set -euo pipefail

refuse() {
  echo "REFUSING: $*" >&2
  exit 1
}

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <ck-account> <third-party-notices> <darwin-zip> | --verify-only <darwin-zip> <scratch-dir>" >&2
  exit 1
fi
if [[ "$1" == --verify-only ]]; then
  archive=$2
  work=$3
else
  binary=$1
  notices=$2
  archive=$3
fi
archive_name=${archive##*/}
case "$archive_name" in
  ck-account-darwin-arm64.zip) expected_arch=arm64 ;;
  ck-account-darwin-x64.zip) expected_arch=x86_64 ;;
  *) refuse "macOS archive must be named ck-account-darwin-arm64.zip or ck-account-darwin-x64.zip" ;;
esac

verify_architecture() {
  local architectures
  architectures=$(lipo -archs "$1") || refuse "cannot read the Mach-O architecture of $1"
  # A single-architecture ZIP must not contain a different slice or a universal binary.
  [[ "$architectures" == "$expected_arch" ]] ||
    refuse "$archive_name requires $expected_arch, but $1 has $architectures"
}

verify_libraries() {
  local libraries foreign
  # A library from Homebrew exists on the build Mac but not on the Macs of most people.
  libraries=$(otool -L "$1" | awk 'NR > 1 { print $1 }') || refuse "cannot read the libraries of $1"
  if foreign=$(grep -Ev '^(/usr/lib|/System/Library)/' <<< "$libraries"); then
    refuse "$1 needs libraries that macOS doesn't have: $foreign"
  fi
}

verify_developer_id() {
  local path=$1 signature flags identifier team_id authority entitlements
  codesign --verify --strict "$path" || refuse "strict signature verification failed for $path"
  if [[ -z "${identity:-}" ]]; then
    # The verifier has no signing keychain. Require Apple's Developer ID Application
    # certificate type, rather than trusting the authority's displayed name alone.
    codesign --verify --strict \
      --test-requirement='=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists' \
      "$path" || refuse "$path is not signed with an Apple Developer ID Application identity"
  fi
  if ! signature=$(codesign -dv --verbose=4 "$path" 2>&1); then
    refuse "cannot inspect the signature on $path"
  fi
  identifier=$(sed -n 's/^Identifier=//p' <<< "$signature")
  [[ "$identifier" == ck-account ]] || refuse "$path has the wrong signing identifier: $identifier"
  flags=$(sed -n 's/^CodeDirectory .*flags=\([^ ]*\).*/\1/p' <<< "$signature")
  [[ "$flags" == *runtime* ]] || refuse "$path lacks the hardened runtime: $flags"
  authority=$(sed -n 's/^Authority=//p' <<< "$signature")
  if [[ -n "${identity:-}" ]]; then
    [[ "${authority%%$'\n'*}" == "$identity" ]] || refuse "$path is not anchored at $identity"
  fi
  team_id=$(sed -n 's/^TeamIdentifier=//p' <<< "$signature")
  [[ "$team_id" =~ ^[A-Z0-9]+$ ]] || refuse "$path has no Developer ID Team ID"
  if ! entitlements=$(codesign -d --entitlements - "$path" 2>/dev/null); then
    refuse "cannot inspect entitlements on $path"
  fi
  [[ "$entitlements" != *'<key>'* ]] || refuse "ck-account must carry no entitlements"
}

verify_archive() {
  # Inspect the program from the finished ZIP, not the build tree.
  local extracted="$work/extracted" quarantined="$work/quarantined"
  local quarantined_binary="$work/quarantined/ck-account" actual_quarantine
  local quarantine_value='0083;00000000;Safari;'
  mkdir "$extracted" "$quarantined"
  unzip -q "$archive" -d "$extracted"
  [[ -f "$extracted/ck-account" ]] || refuse "the final ZIP does not contain ck-account"
  verify_architecture "$extracted/ck-account"
  verify_libraries "$extracted/ck-account"
  verify_developer_id "$extracted/ck-account"

  # Assess a fresh, unexecuted copy with a browser download's quarantine attribute.
  # --check-notarization asks Apple online for the ticket for this bare executable.
  cp "$extracted/ck-account" "$quarantined_binary"
  xattr -w com.apple.quarantine "$quarantine_value" "$quarantined_binary" ||
    refuse "cannot apply quarantine to the packaged copy"
  actual_quarantine=$(xattr -p com.apple.quarantine "$quarantined_binary") ||
    refuse "cannot read back quarantine on the packaged copy"
  [[ "$actual_quarantine" == "$quarantine_value" ]] || refuse "quarantine was not applied to the packaged copy"
  codesign --verify --strict --check-notarization --test-requirement="=notarized" "$quarantined_binary" ||
    refuse "Apple did not confirm notarization for a quarantined copy of $archive_name"
}

if [[ "$1" == --verify-only ]]; then
  # The workflow checks the archive inventory and checksum before calling this.
  identity=
  verify_archive
  printf 'Verified signature and notarization for %s\n' "$archive_name"
  exit 0
fi

[[ -f "$binary" && -x "$binary" ]] || refuse "ck-account is missing or not executable: $binary"
[[ -r "$notices" ]] || refuse "third-party notices are not readable: $notices"
verify_architecture "$binary"
verify_libraries "$binary"

: "${APP_STORE_CONNECT_API_KEY_PATH:?missing App Store Connect API key file}"
: "${APP_STORE_CONNECT_API_KEY_ID:?missing App Store Connect API key ID}"
: "${APP_STORE_CONNECT_API_ISSUER_ID:?missing App Store Connect API issuer ID}"
[[ -r "$APP_STORE_CONNECT_API_KEY_PATH" ]] || refuse "App Store Connect API key is not readable"

asset_dir=${archive%/*}
if [[ "$asset_dir" == "$archive" ]]; then
  asset_dir=.
fi
mkdir -p "$asset_dir"
asset_dir=$(cd "$asset_dir" && pwd)
archive="$asset_dir/$archive_name"
scratch_root=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
[[ -d "$scratch_root" ]] || refuse "temporary directory does not exist: $scratch_root"
work=$(mktemp -d "$scratch_root/ck-account-macos-release.XXXXXX")
trap 'rm -rf "$work"' EXIT

# An Apple Development or ad hoc identity can sign locally but cannot produce a
# notarized release. The temporary keychain must contain exactly one Developer ID
# Application identity so an ambiguous lookup cannot select the wrong certificate.
identities=$(security find-identity -v -p codesigning | awk -F'"' '$2 ~ /^Developer ID Application:/ { print $2 }')
if [[ -z "$identities" || "$identities" == *$'\n'* ]]; then
  refuse "release requires exactly one valid Developer ID Application signing identity"
fi
identity=$identities

# The identifier is pinned because macOS privacy grants are bound to it. Hardened
# runtime prevents debugger attachment while the CLI holds account data. The CLI
# needs no entitlements, and --timestamp asks Apple's timestamp server to certify
# when the signature was made.
codesign --force --options runtime --timestamp --sign "$identity" --identifier ck-account "$binary"
verify_developer_id "$binary"

stage="$work/package"
mkdir "$stage"
cp "$binary" "$stage/ck-account"
cp "$notices" "$stage/THIRD-PARTY-NOTICES.md"
# Never update an old archive: a stale member would otherwise survive in the ZIP.
rm -f "$archive" "$archive.sha256"
(cd "$stage" && zip -q "$archive" ck-account THIRD-PARTY-NOTICES.md)

# Submit the finished ZIP and capture failures instead of letting `set -e` skip
# the diagnostic log. The response contains no credentials and is safe to print.
submission_exit=0
result=$(xcrun notarytool submit "$archive" \
  --key "$APP_STORE_CONNECT_API_KEY_PATH" \
  --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
  --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" \
  --wait --output-format json) || submission_exit=$?
printf '%s\n' "$result"
if ! submission=$(python3 -c \
  'import json, sys; d = json.load(sys.stdin); print(str(d.get("id", "")) + "\t" + str(d.get("status", "")))' \
  <<< "$result"); then
  refuse "notarytool did not return a JSON submission result"
fi
submission_id=${submission%%$'\t'*}
notary_status=${submission#*$'\t'}
if [[ $submission_exit -ne 0 || "$notary_status" != Accepted ]]; then
  echo "REFUSING: notarization was not accepted for $archive_name (status: ${notary_status:-unknown})" >&2
  if [[ -n "$submission_id" ]]; then
    # A rejected submission's log explains which file Apple rejected and why.
    xcrun notarytool log "$submission_id" \
      --key "$APP_STORE_CONNECT_API_KEY_PATH" \
      --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
      --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" || \
      echo "REFUSING: could not retrieve the notarytool log for $submission_id" >&2
  else
    echo "REFUSING: notarytool returned no submission ID for its diagnostic log" >&2
  fi
  exit 1
fi

# A ZIP cannot carry a stapled notarization ticket. Acceptance above means
# Gatekeeper can retrieve the ticket online; no best-effort stapling is needed.
# Hash only the accepted bytes, and replay the consumer's checksum validation.
(
  cd "$asset_dir"
  shasum -a 256 "$archive_name" > "$archive_name.sha256"
  shasum -c "$archive_name.sha256"
)

verify_archive
printf 'Signed, notarized and verified %s\n' "$archive_name"
