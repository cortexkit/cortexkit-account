"""Exercise macOS release signing with local stand-ins for Apple's tools."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/macos-sign-notarize.sh'
IDENTITY = 'Developer ID Application: CortexKit Example (TEAM000001)'


class MacOSReleaseScriptTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.source = self.root / 'source'
        self.source.mkdir()
        self.binary = self.source / 'ck-account'
        # This is deliberately not a runnable program. A passing test therefore
        # cannot have executed either the extracted or the quarantined copy.
        self.binary.write_bytes(b'unsigned mach-o test placeholder\n')
        self.binary.chmod(0o755)
        self.notices = self.root / 'THIRD-PARTY-NOTICES.md'
        self.notices.write_text('third-party license texts\n')
        self.key = self.root / 'notary-key.p8'
        self.key.write_text('PRIVATE KEY MATERIAL THAT MUST NOT BE PRINTED\n')
        self.archive = self.root / 'dist/ck-account-darwin-arm64.zip'
        self.env = dict(
            os.environ,
            HOME=str(self.root),
            RUNNER_TEMP=str(self.root),
            PATH=str(self.bin) + os.pathsep + os.environ['PATH'],
            IDENTITY=IDENTITY,
            APP_STORE_CONNECT_API_KEY_PATH=str(self.key),
            APP_STORE_CONNECT_API_KEY_ID='key-id',
            APP_STORE_CONNECT_API_ISSUER_ID='issuer-id',
            REAL_SHASUM=self.require_tool('shasum'),
            REAL_ZIP=self.require_tool('zip'),
            REAL_UNZIP=self.require_tool('unzip'),
        )
        self.install_tool_stubs()

    def require_tool(self, name):
        path = shutil.which(name)
        if path is None:
            self.fail(f'{name} is required by the macOS release script tests')
        return path

    def executable(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\nset -euo pipefail\n' + body + '\n')
        path.chmod(0o700)

    def install_tool_stubs(self):
        self.executable('lipo', '''printf 'lipo:%s\\n' "$*" >> "$HOME/tool-order"
        [[ "$1" == -archs && -f "$2" ]] || exit 99
        printf '%s\\n' "${STUB_ARCH:-arm64}"''')
        self.executable('otool', '''[[ "$1" == -L && -f "$2" ]] || exit 99
        printf '%s:\\n\\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\\n' "$2"
        [[ -z "${STUB_LIBRARY:-}" ]] || printf '\\t%s (compatibility version 1.0.0)\\n' "$STUB_LIBRARY"''')
        self.executable('security', '''printf 'security:%s\\n' "$*" >> "$HOME/tool-order"
        [[ "$*" == 'find-identity -v -p codesigning' ]] || exit 99
        case "${IDENTITY_MODE:-one}" in
          one) printf '  1) abc123 "%s"\\n' "$IDENTITY" ;;
          zero) printf '  1) abc123 "Apple Development: Example (TEAM000001)"\\n' ;;
          multiple)
            printf '  1) abc123 "%s"\\n  2) def456 "Developer ID Application: Other (TEAM000002)"\\n' "$IDENTITY" ;;
          *) exit 99 ;;
        esac''')
        self.executable('codesign', '''printf 'codesign:%s\\n' "$*" >> "$HOME/tool-order"
        target="${@: -1}"
        case "$*" in
          '--force --options runtime --timestamp --sign '*)
            [[ "$*" == *"--sign $IDENTITY --identifier ck-account "* ]] || exit 90
            [[ "${REFUSE_SIGN:-0}" == 0 ]] || exit 1
            printf '# developer-id-signed\\n' >> "$target" ;;
          '--verify --strict --check-notarization --test-requirement==notarized '*)
            [[ "${NOTARIZED_CHECK:-ok}" == ok ]] || exit 1
            [[ -f "$HOME/quarantine-path" && -f "$HOME/quarantine-value" ]] || exit 91
            [[ "$(< "$HOME/quarantine-path")" == "$target" ]] || exit 92
            [[ "$(< "$HOME/quarantine-value")" == '0083;00000000;Safari;' ]] || exit 93 ;;
          '--verify --strict --test-requirement==anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '*)
            [[ "${DEVELOPER_ID_CHECK:-ok}" == ok ]] || exit 1 ;;
          '--verify --strict '*)
            if [[ -n "${STRICT_FAILURE_ON:-}" && "$target" == *"$STRICT_FAILURE_ON"* ]]; then
              exit 1
            fi ;;
          '-dv --verbose=4 '*)
            identifier="${STUB_IDENTIFIER-ck-account}"
            authority="${STUB_AUTHORITY-$IDENTITY}"
            team="${STUB_TEAM_ID-TEAM000001}"
            flags="${STUB_FLAGS-0x10000(runtime)}"
            if [[ "$target" == *'/extracted/'* ]]; then
              case "${FINAL_SIGNATURE_FAULT:-}" in
                identifier) identifier=wrong-identifier ;;
                authority) authority='Developer ID Application: Other (TEAM000002)' ;;
                team) team='not set' ;;
                runtime) flags=0x0 ;;
              esac
            fi
            printf 'Executable=%s\\nIdentifier=%s\\nAuthority=%s\\nAuthority=Apple Worldwide Developer Relations Certification Authority\\nTeamIdentifier=%s\\nCodeDirectory v=20500 size=1234 flags=%s hashes=5+3 location=embedded\\n' \
              "$target" "$identifier" "$authority" "$team" "$flags" ;;
          '-d --entitlements - '*)
            printf '<?xml version="1.0"?><plist><dict>%s</dict></plist>\\n' "${STUB_ENTITLEMENTS-}" ;;
          *) exit 99 ;;
        esac''')
        self.executable('xcrun', '''printf 'xcrun:%s\\n' "$*" >> "$HOME/tool-order"
        case "$1 $2" in
          'notarytool submit')
            cp "$3" "$HOME/notarized.zip"
            printf '%s\\n' "$*" > "$HOME/notary-argv"
            if [[ "${NOTARY_JSON:-valid}" == malformed ]]; then
              printf 'not json\\n'
            else
              printf '{"id":"submission-123","status":"%s"}\\n' "${NOTARY_STATUS:-Accepted}"
            fi
            exit "${NOTARY_EXIT:-0}" ;;
          'notarytool log')
            printf 'Apple diagnostic log for %s: signature rejected\\n' "$3"
            touch "$HOME/notary-log-printed" ;;
          *) exit 99 ;;
        esac''')
        self.executable('xattr', '''printf 'xattr:%s\\n' "$*" >> "$HOME/tool-order"
        [[ "${XATTR_FAILURE:-0}" == 0 ]] || exit 1
        case "$1" in
          -w)
            [[ "$2" == com.apple.quarantine ]] || exit 90
            printf '%s' "$4" > "$HOME/quarantine-path"
            printf '%s' "$3" > "$HOME/quarantine-value" ;;
          -p)
            [[ "$2" == com.apple.quarantine && "$3" == "$(< "$HOME/quarantine-path")" ]] || exit 91
            printf '%s\\n' "$(< "$HOME/quarantine-value")" ;;
          *) exit 99 ;;
        esac''')
        self.executable('zip', '''printf 'zip:%s\\n' "$*" >> "$HOME/tool-order"
        exec "$REAL_ZIP" "$@"''')
        self.executable('unzip', '''printf 'unzip:%s\\n' "$*" >> "$HOME/tool-order"
        exec "$REAL_UNZIP" "$@"''')
        self.executable('shasum', '''printf 'shasum:%s\\n' "$*" >> "$HOME/tool-order"
        exec "$REAL_SHASUM" "$@"''')

    def run_script(self, **env):
        return self.run_macos_script(self.binary, self.notices, self.archive, **env)

    def run_macos_script(self, *args, **env):
        return subprocess.run(
            ['bash', str(SCRIPT), *map(str, args)],
            env=dict(self.env, **env), text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=20,
        )

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stdout)

    def events(self):
        order = self.root / 'tool-order'
        return order.read_text().splitlines() if order.exists() else []

    def event_index(self, prefix):
        return next(index for index, event in enumerate(self.events()) if event.startswith(prefix))

    def test_success_notarizes_the_checksummed_zip_and_verifies_a_quarantined_copy(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn('PRIVATE KEY MATERIAL', result.stdout)
        with zipfile.ZipFile(self.archive) as zipped:
            self.assertEqual(sorted(zipped.namelist()), ['THIRD-PARTY-NOTICES.md', 'ck-account'])
            self.assertEqual(zipped.read('ck-account'), self.binary.read_bytes())
            self.assertEqual(zipped.read('THIRD-PARTY-NOTICES.md'), self.notices.read_bytes())
        self.assertTrue(self.binary.read_bytes().endswith(b'# developer-id-signed\n'))
        notarized_bytes = (self.root / 'notarized.zip').read_bytes()
        self.assertEqual(notarized_bytes, self.archive.read_bytes())
        sidecar = Path(str(self.archive) + '.sha256')
        self.assertEqual(sidecar.read_text(),
                         f'{hashlib.sha256(notarized_bytes).hexdigest()}  {self.archive.name}\n')
        argv = (self.root / 'notary-argv').read_text()
        self.assertIn('--wait --output-format json', argv)
        self.assertIn(f'--key {self.key}', argv)
        self.assertNotIn('PRIVATE KEY MATERIAL', argv)

        # Signing precedes packing; Apple accepts the ZIP before its sidecar is
        # made; and strict verification is repeated only after extracting that ZIP.
        self.assertLess(self.event_index('codesign:--force'), self.event_index('zip:'))
        self.assertLess(self.event_index('zip:'), self.event_index('xcrun:notarytool submit'))
        self.assertLess(self.event_index('xcrun:notarytool submit'), self.event_index('shasum:-a 256'))
        self.assertLess(self.event_index('shasum:-a 256'), self.event_index('unzip:'))
        self.assertLess(self.event_index('unzip:'), self.event_index('xattr:-w'))
        self.assertLess(self.event_index('xattr:-w'), self.event_index('codesign:--verify --strict --check-notarization'))
        strict = [event for event in self.events() if event.startswith('codesign:--verify --strict /')]
        self.assertEqual(len(strict), 2)
        self.assertIn('/extracted/ck-account', strict[1])
        quarantine_path = (self.root / 'quarantine-path').read_text()
        self.assertIn('/quarantined/ck-account', quarantine_path)
        self.assertNotIn('/extracted/', quarantine_path)
        self.assertNotIn('stapler', '\n'.join(self.events()))

    def test_wrong_macos_processor_is_refused_before_signing_or_packing(self):
        for platform, expected, actual in (('arm64', 'arm64', 'x86_64'), ('x64', 'x86_64', 'arm64'),
                                           ('x64', 'x86_64', 'x86_64 arm64')):
            with self.subTest(platform=platform, actual=actual):
                self.archive = self.archive.with_name(f'ck-account-darwin-{platform}.zip')
                self.assert_refused(self.run_script(STUB_ARCH=actual), f'requires {expected}')
                self.assertFalse(any(event.startswith('codesign:--force') for event in self.events()))
                self.assertFalse(self.archive.exists())

    def test_library_from_outside_macos_is_refused_before_signing_or_packing(self):
        for library in ('/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib', '@rpath/libx.dylib'):
            with self.subTest(library=library):
                self.assert_refused(self.run_script(STUB_LIBRARY=library), library)
                self.assertFalse(any(event.startswith('codesign:--force') for event in self.events()))
                self.assertFalse(self.archive.exists())

    def test_intel_archive_can_be_verified_without_signing_credentials(self):
        self.archive = self.archive.with_name('ck-account-darwin-x64.zip')
        signed = self.run_script(STUB_ARCH='x86_64')
        self.assertEqual(signed.returncode, 0, signed.stdout)
        (self.root / 'tool-order').unlink()
        self.key.unlink()
        for fault, message in (({}, None), ({'DEVELOPER_ID_CHECK': 'fail'}, 'not signed with an Apple Developer ID'),
                               ({'NOTARIZED_CHECK': 'fail'}, 'Apple did not confirm notarization')):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.root) as scratch:
                result = self.run_macos_script('--verify-only', self.archive, scratch, STUB_ARCH='x86_64', **fault)
                if message:
                    self.assert_refused(result, message)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout)
                    self.assertEqual((Path(scratch) / 'extracted/ck-account').read_bytes(), self.binary.read_bytes())
        self.assertFalse(any(event.startswith(('security:', 'codesign:--force', 'xcrun:')) for event in self.events()))

    def test_missing_or_unreadable_notary_credentials_refuse_before_signing(self):
        cases = (
            ({'APP_STORE_CONNECT_API_KEY_PATH': ''}, 'missing App Store Connect API key file'),
            ({'APP_STORE_CONNECT_API_KEY_ID': ''}, 'missing App Store Connect API key ID'),
            ({'APP_STORE_CONNECT_API_ISSUER_ID': ''}, 'missing App Store Connect API issuer ID'),
            ({'APP_STORE_CONNECT_API_KEY_PATH': str(self.root / 'absent.p8')},
             'App Store Connect API key is not readable'),
        )
        for env, message in cases:
            with self.subTest(message=message):
                self.assert_refused(self.run_script(**env), message)
                self.assertFalse(self.archive.exists())
        self.assertFalse(any(event.startswith('security:') for event in self.events()))

    def test_zero_or_multiple_developer_id_identities_refuse(self):
        for mode in ('zero', 'multiple'):
            with self.subTest(mode=mode):
                self.assert_refused(self.run_script(IDENTITY_MODE=mode),
                                    'exactly one valid Developer ID Application signing identity')
                self.assertFalse(self.archive.exists())
        self.assertFalse(any(event.startswith('codesign:--force') for event in self.events()))

    def test_signing_refuses_every_broken_signature_contract(self):
        result = self.run_script(REFUSE_SIGN='1')
        self.assertEqual(result.returncode, 1, result.stdout)
        cases = (
            ({'STRICT_FAILURE_ON': '/source/'}, 'strict signature verification failed'),
            ({'STUB_IDENTIFIER': 'wrong-identifier'}, 'wrong signing identifier'),
            ({'STUB_FLAGS': '0x0'}, 'lacks the hardened runtime'),
            ({'STUB_AUTHORITY': 'Developer ID Application: Other (TEAM000002)'}, 'is not anchored at'),
            ({'STUB_TEAM_ID': 'not set'}, 'has no Developer ID Team ID'),
            ({'STUB_ENTITLEMENTS': '<key>com.apple.security.cs.allow-jit</key><true/>'},
             'must carry no entitlements'),
        )
        for env, message in cases:
            with self.subTest(message=message):
                self.assert_refused(self.run_script(**env), message)
                self.assertFalse(self.archive.exists())

    def test_nonaccepted_notarization_prints_apples_log_and_writes_no_checksum(self):
        cases = (
            ({'NOTARY_STATUS': 'Invalid'}, 'status: Invalid'),
            ({'NOTARY_STATUS': 'Accepted', 'NOTARY_EXIT': '1'}, 'status: Accepted'),
        )
        for env, message in cases:
            with self.subTest(message=message):
                result = self.run_script(**env)
                self.assert_refused(result, 'notarization was not accepted')
                self.assertIn(message, result.stdout)
                self.assertIn('Apple diagnostic log for submission-123: signature rejected', result.stdout)
                self.assertFalse(Path(str(self.archive) + '.sha256').exists())
        result = self.run_script(NOTARY_JSON='malformed')
        self.assert_refused(result, 'notarytool did not return a JSON submission result')
        self.assertFalse(Path(str(self.archive) + '.sha256').exists())

    def test_the_binary_from_the_final_zip_must_pass_every_signature_check(self):
        cases = (
            ({'STRICT_FAILURE_ON': '/extracted/'}, 'strict signature verification failed'),
            ({'FINAL_SIGNATURE_FAULT': 'identifier'}, 'wrong signing identifier'),
            ({'FINAL_SIGNATURE_FAULT': 'runtime'}, 'lacks the hardened runtime'),
            ({'FINAL_SIGNATURE_FAULT': 'authority'}, 'is not anchored at'),
            ({'FINAL_SIGNATURE_FAULT': 'team'}, 'has no Developer ID Team ID'),
        )
        for env, message in cases:
            with self.subTest(message=message):
                self.assert_refused(self.run_script(**env), message)
                self.assertEqual((self.root / 'notarized.zip').read_bytes(), self.archive.read_bytes())

    def test_quarantine_and_online_notarization_checks_cannot_be_skipped(self):
        self.assert_refused(self.run_script(XATTR_FAILURE='1'), 'cannot apply quarantine')
        self.assertFalse(any(event.startswith('codesign:--verify --strict --check-notarization')
                             for event in self.events()))
        self.assert_refused(self.run_script(NOTARIZED_CHECK='fail'),
                            'Apple did not confirm notarization for a quarantined copy')


if __name__ == '__main__':
    unittest.main()
