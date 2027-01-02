"""Exercise the release workflow's actual shell blocks with local fixtures."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import textwrap
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / '.github/workflows/release.yml').read_text()
RUNNERS = {
    'darwin-arm64': ('macos-15', 'ARM64', 'aarch64-apple-darwin'),
    'darwin-x64': ('macos-15', 'ARM64', 'aarch64-apple-darwin'),
    'linux-x64': ('ubuntu-latest', 'X64', 'x86_64-unknown-linux-gnu'),
    'linux-arm64': ('ubuntu-24.04-arm', 'ARM64', 'aarch64-unknown-linux-gnu'),
    'windows-x64': ('windows-latest', 'X64', 'x86_64-pc-windows-msvc'),
    'windows-arm64': ('windows-11-arm', 'ARM64', 'aarch64-pc-windows-msvc'),
}
SHA = 'a' * 40
CAUSES = 'causes-account.json'
SAMPLE_CAUSES = '{ "sample": "réseau" }\n'.encode('utf-8')


def commit_fixture(root, filename):
    git = ['git', '-C', str(root), '-c', 'core.autocrlf=false']
    subprocess.run([*git, 'init', '-q'], check=True)
    subprocess.run([*git, 'add', filename], check=True)
    subprocess.run([*git, '-c', 'user.name=Release Test', '-c', 'user.email=test@example.invalid',
                    '-c', 'commit.gpgsign=false', 'commit', '-qm', f'Fixture {filename}'], check=True)
    return subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip()


def commit_causes(root):
    (root / CAUSES).write_bytes(SAMPLE_CAUSES)
    return commit_fixture(root, CAUSES)


def zip_payload(platform, payload):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        archive.writestr('ck-account.exe' if platform.startswith('windows-') else 'ck-account', payload)
        archive.writestr('THIRD-PARTY-NOTICES.md', 'sample notices\n')
    return data.getvalue()


def steps():
    # Split only at the workflow's step boundaries. Preserve the shell block's
    # indentation for heredocs; actionlint separately checks the YAML structure.
    return re.findall(r'^ {6}- (name: [^\n]+|uses: [^\n]+)\n((?:^ {8}[^\n]*\n|^\n)*)',
                      WORKFLOW, re.M)


def step(name):
    return dict(steps())['name: ' + name]


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.env = dict(os.environ, HOME=str(self.root), PATH=str(self.bin) + os.pathsep + os.environ['PATH'])

    def executable(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\nset -eu\n' + body + '\n')
        path.chmod(0o700)
        return path

    def copy_scripts(self, *names):
        for name in names:
            path = self.root / 'scripts' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'scripts' / name, path)

    def run_step(self, name, cwd=None, **env):
        body = step(name).split('        run: ', 1)[1].removeprefix('|\n')
        return subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', textwrap.dedent(body)],
                              cwd=cwd or self.root, env=dict(self.env, **env), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout)

    def assert_refused(self, result, why):
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(why, result.stdout)

    def release_matrix(self):
        output = self.root / 'matrix-output'
        output.write_text('')
        self.assert_ok(self.run_step('Define release platforms', GITHUB_OUTPUT=str(output)))
        key, value = output.read_text().strip().split('=', 1)
        self.assertEqual(key, 'matrix')
        return value

    def test_release_matrix_covers_six_platforms_and_intel_build_cross_compiles(self):
        rows = json.loads(self.release_matrix())['include']
        self.assertCountEqual([row['platform'] for row in rows], RUNNERS.keys())
        for row in rows:
            self.assertEqual((row['runner'], row['arch'], row['host']), RUNNERS[row['platform']])
            if row['platform'].startswith('linux-'):
                self.assertEqual(row['rust_target'], row['host'])
                self.assertRegex(row['zig_sha256'], r'^[0-9a-f]{64}$')
                self.assertRegex(row['zigbuild_sha256'], r'^[0-9a-f]{64}$')
            if row['platform'] == 'darwin-x64':
                self.assertEqual(row['rust_target'], 'x86_64-apple-darwin')
        self.assertIn("if: matrix.platform != 'darwin-x64'", step('Test workspace'))
        for label in ('Test workspace', 'Test workspace natively on Intel Mac'):
            self.assertIn('cargo test --locked --workspace --features test-seam', step(label))
        self.assertIn("if: matrix.platform == 'darwin-x64'", step('Install the Intel Mac Rust target'))
        self.assertIn('rustup target add "$RUST_TARGET"', step('Install the Intel Mac Rust target'))
        self.assertIn("format('target/{0}/release', matrix.rust_target)", WORKFLOW)
        self.assertIn('matrix: ${{ fromJSON(needs.prepare.outputs.asset_matrix) }}', WORKFLOW)
        self.assertIn('ASSET_MATRIX: ${{ needs.prepare.outputs.asset_matrix }}',
                      step('Verify uploaded asset names and checksums'))

    def test_release_checks_pinned_linux_tools_before_unpacking(self):
        expected = {
            'linux-x64': ('02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239',
                          'c636e4f72b6f40a40ddf0414c8c6056f78b87eea3be0edf01f08d65fa028a373'),
            'linux-arm64': ('958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f',
                            '5917d5416884cba0f23c2653016f7f2df2ec04e74eb6b259598fecc066f8c429'),
        }
        rows = json.loads(self.release_matrix())['include']
        self.assertEqual({row['platform']: (row['zig_sha256'], row['zigbuild_sha256'])
                          for row in rows if row['platform'].startswith('linux-')}, expected)
        install = step('Install Zig and cargo-zigbuild')
        for line in ("if: runner.os == 'Linux'", "ZIG_VERSION: '0.15.2'", "CARGO_ZIGBUILD_VERSION: '0.23.0'",
                     'ZIG_SHA256: ${{ matrix.zig_sha256 }}', 'CARGO_ZIGBUILD_SHA256: ${{ matrix.zigbuild_sha256 }}'):
            self.assertIn(line, install)
        checksums = 'sha256sum --check <<EOF\n          $ZIG_SHA256  $zig.tar.xz\n          $CARGO_ZIGBUILD_SHA256  $zigbuild.tar.xz'
        self.assertLess(install.index(checksums), install.index('tar -xJf'))

    def test_linux_build_targets_glibc_2_28_and_checks_the_binary_before_packaging(self):
        rows = json.loads(self.release_matrix())['include']
        self.copy_scripts('release-paths.py')
        self.executable('cargo', 'printf "%s\n" "$CK_BUILD_REV" "$@" "CFLAGS=$CFLAGS"')
        # aws-lc doesn't remove its folder from its C code itself on Windows.
        c_flags = {'windows-x64': '-d1trimfile:/cargo-home',
                   'windows-arm64': '-Xclang -fmacro-prefix-map=/cargo-home='}
        self.executable('rustc', 'if [ "$1" = --print ]; then echo /toolchain; else echo "host: $TEST_HOST"; fi')
        for row in rows:
            platform = row['platform']
            runner_os = {'linux': 'Linux', 'darwin': 'macOS', 'windows': 'Windows'}[platform.split('-')[0]]
            target = row.get('rust_target', '')
            with self.subTest(platform=platform):
                result = self.run_step('Build release binaries', RUNNER_OS=runner_os, RUST_TARGET=target,
                                       CK_BUILD_REV=SHA, CARGO_HOME='/cargo-home', CFLAGS='',
                                       TEST_HOST=row['host'])
                self.assert_ok(result)
                config = ['--config', 'target/release-paths.toml']
                # Without the static runtime the Windows programs need Microsoft's installed.
                written = (self.root / config[1]).read_text()
                self.assertEqual('+crt-static' in written, runner_os == 'Windows')
                self.assertIn('--remap-path-prefix=/toolchain=/rust', written)
                args = ['zigbuild' if runner_os == 'Linux' else 'build', *config, '--locked', '--release']
                if target:
                    args += ['--target', f'{target}.2.28' if runner_os == 'Linux' else target]
                self.assertEqual(result.stdout.splitlines(), [SHA, *args, '--bin', 'ck-account',
                                                              'CFLAGS=' + c_flags.get(platform, '')])
        labels = [label.removeprefix('name: ') for label, _ in steps()]
        check = 'Check Linux glibc requirements'
        self.assertIn("if: runner.os == 'Linux'", step(check))
        self.assertNotIn('continue-on-error', step(check))
        self.assertIn('python3 scripts/check-release-glibc.py "$RELEASE_DIR/ck-account"', step(check))
        self.assertLess(labels.index('Build release binaries'), labels.index(check))
        for label in ('Package assets', 'Upload rehearsal archives'):
            self.assertLess(labels.index(check), labels.index(label))

    def test_the_archive_carries_checked_third_party_notices_for_its_own_target(self):
        generate = step('Generate third-party notices')
        check = step('Check third-party notices in the archive')
        action = re.compile(r'uses: (cortexkit/commons/\.github/actions/third-party-notices@[0-9a-f]{40})\n')
        self.assertEqual(action.search(generate)[1], action.search(check)[1])
        inputs = ('manifest-paths: crates/account-cli/Cargo.toml\n',
                  # The Linux programs are linked by Zig against glibc 2.28.
                  "target: ${{ matrix.rust_target || matrix.host }}${{ runner.os == 'Linux' && '.2.28' || '' }}\n",
                  "linker: ${{ runner.os == 'Linux' && 'zig' || '' }}\n", 'program-name: ck account\n')
        for text in inputs:
            self.assertIn(text, generate)
            self.assertIn(text, check)
        self.assertIn('output: target/notices/THIRD-PARTY-NOTICES.md\n', generate)
        self.assertIn('mode: check\n', check)
        self.assertIn('archive: dist/ck-account-${{ matrix.platform }}.zip\n', check)
        self.assertNotIn('if:', check)
        names = [name for name, _ in steps()]
        order = [names.index('name: ' + name) for name in (
            'Generate third-party notices', 'Package assets', 'Check third-party notices in the archive',
            'Upload rehearsal archives')]
        self.assertEqual(order, sorted(order))

    def test_macos_release_signs_notarizes_and_cleans_up_before_upload(self):
        labels = [label.removeprefix('name: ') for label, _ in steps()]
        ordered = (
            'Generate third-party notices', 'Import Developer ID certificate (macOS)',
            'Sign, package, notarize and verify macOS archive', 'Remove signing credentials (macOS)',
            'Verify the platform archive inventory', 'Check third-party notices in the archive',
            'Verify packaged versions and revisions',
            'Upload rehearsal archives',
        )
        positions = [labels.index(label) for label in ordered]
        self.assertEqual(positions, sorted(positions))
        imported = step('Import Developer ID certificate (macOS)')
        signed = step('Sign, package, notarize and verify macOS archive')
        cleanup = step('Remove signing credentials (macOS)')
        for body in (imported, signed):
            self.assertIn("        if: runner.os == 'macOS'\n", body)
            self.assertNotIn('rehearse', body)
            self.assertNotIn('continue-on-error', body)
        self.assertIn("        if: always() && runner.os == 'macOS'\n", cleanup)
        self.assertIn("        if: runner.os != 'macOS'\n", step('Package assets'))
        for secret in (
            'DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64', 'DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD',
            'APP_STORE_CONNECT_API_KEY', 'APP_STORE_CONNECT_API_KEY_ID', 'APP_STORE_CONNECT_API_ISSUER_ID',
        ):
            self.assertIn('${{ secrets.' + secret + ' }}', WORKFLOW)
        self.assertIn('security create-keychain', imported)
        self.assertIn('security set-key-partition-list', imported)
        self.assertIn('bash scripts/macos-sign-notarize.sh', signed)
        self.assertIn('unset APP_STORE_CONNECT_API_KEY', signed)
        for credential in ('developer-id.p12', 'notary-key.p8', 'developer-id.keychain-db'):
            self.assertIn(credential, cleanup)
        self.assertIn('security delete-keychain', cleanup)
        # The only general packaging step cannot run on macOS, and no workflow
        # step can bypass Developer ID signing with an ad hoc signature.
        self.assertNotRegex(WORKFLOW, r'codesign[^\n]*--sign\s+-')
        self.assertNotIn('stapler', WORKFLOW)

    def test_macos_credentials_are_required_and_cleanup_removes_them(self):
        runner_temp = self.root
        certificate_cases = (
            ({'DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64': '',
              'DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD': 'password'}, 'missing Developer ID certificate'),
            ({'DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64': 'Y2VydGlmaWNhdGU=',
              'DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD': ''}, 'missing Developer ID certificate password'),
        )
        for env, message in certificate_cases:
            with self.subTest(message=message):
                self.assert_refused(self.run_step('Import Developer ID certificate (macOS)',
                                                  RUNNER_TEMP=str(runner_temp), **env), message)
        key_env = dict(PLATFORM='darwin-arm64', RELEASE_DIR='target/release', RUNNER_TEMP=str(runner_temp),
                       APP_STORE_CONNECT_API_KEY='private-key', APP_STORE_CONNECT_API_KEY_ID='key-id',
                       APP_STORE_CONNECT_API_ISSUER_ID='issuer-id')
        for name, message in (
            ('APP_STORE_CONNECT_API_KEY', 'missing App Store Connect API key'),
            ('APP_STORE_CONNECT_API_KEY_ID', 'missing App Store Connect API key ID'),
            ('APP_STORE_CONNECT_API_ISSUER_ID', 'missing App Store Connect API issuer ID'),
        ):
            with self.subTest(name=name):
                env = dict(key_env, **{name: ''})
                self.assert_refused(self.run_step('Sign, package, notarize and verify macOS archive', **env), message)
                self.assertFalse((runner_temp / 'notary-key.p8').exists())

        self.executable('security', '''case "$1" in
            create-keychain) touch "${@: -1}" ;;
            delete-keychain) rm -f "$2" ;;
        esac''')
        password = 'certificate-password'
        encoded = 'Y2VydGlmaWNhdGU='
        result = self.run_step('Import Developer ID certificate (macOS)', RUNNER_TEMP=str(runner_temp),
                               DEVELOPER_ID_APPLICATION_CERTIFICATE_BASE64=encoded,
                               DEVELOPER_ID_APPLICATION_CERTIFICATE_PASSWORD=password)
        self.assert_ok(result)
        self.assertNotIn(password, result.stdout)
        self.assertNotIn(encoded, result.stdout)
        certificate = runner_temp / 'developer-id.p12'
        key = runner_temp / 'notary-key.p8'
        self.assertFalse(certificate.exists())
        certificate.write_text('certificate')
        key.write_text('private-key')
        self.assert_ok(self.run_step('Remove signing credentials (macOS)', RUNNER_TEMP=str(runner_temp)))
        self.assertFalse(certificate.exists())
        self.assertFalse(key.exists())
        self.assertFalse((runner_temp / 'developer-id.keychain-db').exists())

    def test_rehearsal_never_calls_gh_release_and_verify_gates_publish(self):
        release_steps = [(label, body) for label, body in steps() if re.search(r'\bgh\s+release\b', body)]
        self.assertCountEqual([label for label, _ in release_steps], [
            'name: Refuse to replace a published release', 'name: Create the release if it does not exist',
            'name: Upload the tested packages to the release', 'name: Download draft release assets',
            'name: Undraft the release',
        ])
        for label, body in release_steps:
            # Looking for a published release changes nothing, so a trial does it too.
            condition = '!inputs.rehearse' if 'Refuse' in label else '!inputs.rehearse && !inputs.rehearse_publish'
            self.assertIn('        if: ${{ ' + condition + ' }}\n', body, label)
        self.assertIn('  verify:\n', WORKFLOW)
        self.assertIn('    needs: [prepare, assets, verify_intel_mac, tested_packages]\n',
                      WORKFLOW.split('  verify:\n')[1].split('  publish:\n')[0])
        publish = WORKFLOW.split('  publish:\n')[1]
        self.assertIn("    if: ${{ !cancelled() && !inputs.rehearse && !inputs.rehearse_publish && "
                      "needs.verify.result == 'success' }}\n", publish)
        self.assertIn('    needs: [prepare, verify]\n', publish)
        for label in ('Upload rehearsal manifest', 'Upload rehearsal causes', 'Upload rehearsal archives',
                      'Download rehearsal artifacts'):
            self.assertIn('        if: inputs.rehearse\n', step(label))
        self.assertIn("if: matrix.platform != 'darwin-x64'", step('Verify packaged versions and revisions'))
        for label in ('Build release binaries', 'Verify the platform archive inventory',
                      'Verify uploaded asset names and checksums'):
            self.assertNotIn('        if:', step(label))
        self.assertIn("        if: runner.os != 'macOS'\n", step('Package assets'))

    def test_build_uses_only_the_ancestry_checked_commit_and_serializes_by_tag(self):
        self.assertIn('  group: release-${{ inputs.tag || github.ref_name }}\n  cancel-in-progress: false', WORKFLOW)
        self.assertIn('      contents: write\n', WORKFLOW)
        self.assertIn('permissions:\n  contents: read\n', WORKFLOW)
        assets = WORKFLOW.split('  assets:\n')[1].split('  tested_packages:\n')[0]
        self.assertIn('    needs: prepare\n', assets)
        self.assertIn('      fail-fast: false\n', assets)
        self.assertIn('          ref: ${{ needs.prepare.outputs.checked_sha }}\n', assets)
        self.assertIn('CHECKED_SHA: ${{ needs.prepare.outputs.checked_sha }}', step('Resolve the built revision'))
        self.assertIn('CK_BUILD_REV: ${{ steps.rev.outputs.sha }}', step('Build release binaries'))

    def test_workflow_inputs_are_data_not_shell_source(self):
        for label, body in steps():
            if '        run: ' in body:
                self.assertNotRegex(body.split('        run: ', 1)[1], r'\$\{\{\s*(?:inputs\.|github\.ref_name)', label)

    def test_manual_release_requires_a_tag_and_tag_must_match_crate(self):
        self.assert_refused(self.run_step('Require a tag for a manual release', TAG=''), 'specify an existing tag')
        self.assert_ok(self.run_step('Require a tag for a manual release', TAG='v0.1.0'))
        for tag in ('master', '0.1.0', 'v0.1.0/extra'):
            self.assert_refused(self.run_step('Require a version tag before resolving it', TAG=tag),
                                'v-prefixed crate version tag')
        self.assert_ok(self.run_step('Require a version tag before resolving it', TAG='v0.1.0-rc.1'))
        self.assert_refused(self.run_step('Refuse a tag that disagrees with the crate version',
                                         TAG='v0.1.1', CRATE_VERSION='0.1.0'), 'disagrees with crate version')
        self.assert_ok(self.run_step('Refuse a tag that disagrees with the crate version',
                                     TAG='v0.1.0', CRATE_VERSION='0.1.0'))

    def test_release_dev_marker_refuses_public_release_but_warns_in_rehearsal(self):
        (self.root / 'crates').mkdir()
        (self.root / 'docs').mkdir()
        marker = self.root / 'crates' / 'development.rs'
        marker.write_text('// remove before the next public release\n')
        self.assert_refused(self.run_step('Refuse development-only code', REHEARSE='false'), 'marked for removal')
        result = self.run_step('Refuse development-only code', REHEARSE='true')
        self.assert_ok(result)
        self.assertIn('crates/development.rs:1:', result.stdout)
        self.assertIn('::warning::', result.stdout)
        marker.unlink()
        self.assert_ok(self.run_step('Refuse development-only code', REHEARSE='false'))

    def test_release_refuses_off_master_and_mismatched_asset_or_publish_revisions(self):
        self.executable('git', f'''case "$*" in
            'fetch --quiet origin master') exit 0 ;;
            'rev-parse HEAD') echo {SHA} ;;
            'rev-parse --short HEAD') echo {SHA[:7]} ;;
            'merge-base --is-ancestor '*) [ "$ON_MASTER" = true ] ;;
            *) exit 99 ;;
        esac''')
        output = self.root / 'checked-output'
        self.assert_refused(self.run_step('Refuse a commit that is not on master', ON_MASTER='false',
                                         GITHUB_OUTPUT=str(output)), 'not an ancestor of origin/master')
        self.assertFalse(output.exists())
        self.assert_ok(self.run_step('Refuse a commit that is not on master', ON_MASTER='true', GITHUB_OUTPUT=str(output)))
        self.assertEqual(output.read_text(), f'sha={SHA}\n')
        for label in ('Resolve the built revision', 'Refuse publication if the tag moved'):
            with self.subTest(label=label):
                self.assert_refused(self.run_step(label, CHECKED_SHA='b' * 40, GITHUB_OUTPUT=str(output)), 'REFUSING:')
                self.assert_ok(self.run_step(label, CHECKED_SHA=SHA, GITHUB_OUTPUT=str(output)))

    def test_packaged_binary_has_the_expected_version_and_full_checked_revision(self):
        self.copy_scripts('check_windows_imports.py', 'lib/ckdev-binary.sh', 'release-smoke.sh',
                          'release_causes.py', 'tested-run.py')
        revision_at_head = commit_causes(self.root)
        self.env['STUB_CAUSES'] = SAMPLE_CAUSES.decode('utf-8')
        self.executable('dumpbin.exe', '''test -f "$3" || exit 99
printf 'File Type: EXECUTABLE IMAGE\\nImage has the following dependencies:\\nKERNEL32.dll\\nImage has the following delay load dependencies:\\n%s\\nSummary\\n' "${STUB_DLL:-USER32.dll}"''')
        notices = self.root / 'target/notices/THIRD-PARTY-NOTICES.md'
        notices.parent.mkdir(parents=True)
        notices.write_text('license texts\n')
        for runner, platform, ext in (('Linux', 'linux-x64', ''), ('Windows', 'windows-arm64', '.exe')):
            with self.subTest(platform=platform):
                binary = self.executable('ck-account' + ext, '''case "$*" in
--version) printf 'ck-account %s (%s)\n' "$STUB_VERSION" "$STUB_REV" ;;
--causes) printf '%s' "$STUB_CAUSES" ;;
*) exit 99 ;;
esac''')
                self.assert_ok(self.run_step('Package assets', RUNNER_OS=runner, PLATFORM=platform,
                                             RELEASE_DIR=str(binary.parent)))
                self.assert_ok(self.run_step('Verify the platform archive inventory', PLATFORM=platform))
                archive = self.root / 'dist' / f'ck-account-{platform}.zip'
                with zipfile.ZipFile(archive) as zipped:
                    self.assertEqual(sorted(zipped.namelist()), sorted([binary.name, notices.name]))
                    self.assertEqual(zipped.read(notices.name), notices.read_bytes())
                    self.assertEqual(zipped.read(binary.name), binary.read_bytes())
                self.assertEqual(Path(str(archive) + '.sha256').read_text(),
                                 f'{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n')
                self.assertEqual(sorted(path.name for path in archive.parent.iterdir()),
                                 [archive.name, archive.name + '.sha256'])
                if runner == 'Windows':
                    result = self.run_step('Verify packaged versions and revisions', RUNNER_OS=runner,
                                           CRATE_VERSION='1.2.3', STUB_VERSION='1.2.3', STUB_REV=revision_at_head,
                                           STUB_DLL='VCRUNTIME140.dll')
                    self.assert_refused(result, 'non-inbox VC runtime imports')
                for version, revision, refusal in (
                    ('1.2.3', revision_at_head, None),
                    ('1.2.30', revision_at_head, 'does not report crate version'),
                    ('1.2.3', 'unknown', 'cannot name its own revision'),
                    ('1.2.3', 'b' * 40, 'not the checked-out source'),
                ):
                    with self.subTest(version=version, revision=revision):
                        result = self.run_step('Verify packaged versions and revisions', RUNNER_OS=runner,
                                               CRATE_VERSION='1.2.3', STUB_VERSION=version, STUB_REV=revision)
                        if refusal:
                            self.assert_refused(result, refusal)
                        else:
                            self.assert_ok(result)
                self.assert_refused(self.run_step('Verify packaged versions and revisions', RUNNER_OS=runner,
                                                  CRATE_VERSION='1.2.3', STUB_VERSION='1.2.3', STUB_REV=revision_at_head,
                                                  STUB_CAUSES=self.env['STUB_CAUSES'].rstrip('\n')),
                                    '--causes does not match causes-account.json byte for byte')
                shutil.rmtree(self.root / 'dist')

    def test_platform_gate_refuses_standalone_or_zipped_causes_in_dist(self):
        self.copy_scripts('release_causes.py', 'tested-run.py')
        dist = self.root / 'dist'
        dist.mkdir()
        archive = dist / 'ck-account-darwin-arm64.zip'
        archive.write_bytes(zip_payload('darwin-arm64', b'sample binary'))
        sidecar = archive.with_suffix('.zip.sha256')

        def rehash():
            sidecar.write_text(f'{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n')

        rehash()
        gate = 'Verify the platform archive inventory'
        self.assert_ok(self.run_step(gate, PLATFORM='darwin-arm64'))
        (dist / CAUSES).write_bytes(SAMPLE_CAUSES)
        self.assert_refused(self.run_step(gate, PLATFORM='darwin-arm64'), f'unexpected {CAUSES}')
        (dist / CAUSES).unlink()
        with zipfile.ZipFile(archive, 'a') as zipped:
            zipped.writestr(CAUSES, SAMPLE_CAUSES)
        rehash()
        self.assert_refused(self.run_step(gate, PLATFORM='darwin-arm64'), 'must contain exactly')

    def test_causes_artifact_is_from_the_committed_blob_with_a_standard_sidecar(self):
        self.copy_scripts('release_causes.py')
        stage_name = 'Stage rehearsal causes'
        self.assert_refused(self.run_step(stage_name), f'cannot read {CAUSES} from the source revision')
        self.assertFalse((self.root / 'release-causes').exists())
        commit_causes(self.root)
        (self.root / CAUSES).write_bytes(b'wrong checkout bytes\r\n')
        self.assert_ok(self.run_step(stage_name))
        output = self.root / 'release-causes'
        self.assertCountEqual([path.name for path in output.iterdir()], [CAUSES, f'{CAUSES}.sha256'])
        self.assertEqual((output / CAUSES).read_bytes(), SAMPLE_CAUSES)
        self.assertEqual((output / f'{CAUSES}.sha256').read_bytes(),
                         f'{hashlib.sha256(SAMPLE_CAUSES).hexdigest()}  {CAUSES}\n'.encode('ascii'))
        check = subprocess.run(['sha256sum', '-c', f'{CAUSES}.sha256'], cwd=output,
                               capture_output=True, text=True, check=True)
        self.assertEqual(check.stdout, f'{CAUSES}: OK\n')
        self.assertIn('name: rehearsal-causes\n          path: release-causes/', step('Upload rehearsal causes'))

    def test_manifest_has_the_exact_workspace_core_floor_shape(self):
        output = self.root / 'core-output'
        self.assert_ok(self.run_step('Resolve minimum core version', cwd=ROOT, GITHUB_OUTPUT=str(output)))
        key, core = output.read_text().strip().split('=', 1)
        self.assertEqual(key, 'requires_core')
        self.assertRegex(core, r'^\d+\.\d+\.\d+$')
        self.assertIn('REQUIRES_CORE: ${{ steps.core.outputs.requires_core }}', step('Generate release manifest'))
        self.assert_ok(self.run_step('Generate release manifest', REQUIRES_CORE=core))
        self.assertEqual((self.root / 'release-manifest.json').read_bytes(), f'{{"requires_core":"{core}"}}\n'.encode())

    def test_draft_requires_tracked_release_notes_and_explicit_replacement(self):
        self.executable('gh', '''case "$*" in
            *"--json isDraft"*) echo false ;;
            *"release view"*) [ "$PUBLISHED" = true ] ;;
            *"release create"*"--draft --verify-tag"*|*"release edit"*"--draft=true"*)
                while [ "$1" != --title ]; do shift; done
                printf %s "$2" > "$HOME/title"
                cp release-notes.txt "$HOME/captured-notes" ;;
            *) exit 99 ;;
        esac''')
        output = self.root / 'text-output'
        env = dict(TAG='v0.1.0', GITHUB_REPOSITORY='scratch/repo', REPLACE_PUBLISHED='false',
                   PUBLISHED='false', REQUIRES_CORE='9.8.7', GITHUB_OUTPUT=str(output))
        text, refuse = "Write the release's title and text", 'Refuse to replace a published release'
        create = 'Create the release if it does not exist'
        self.assert_refused(self.run_step(text, **env), 'missing or empty tracked release notes')
        self.assertFalse(output.exists())
        notes = self.root / '.cortexkit/release-notes/v0.1.0.md'
        notes.parent.mkdir(parents=True)
        extra = '# Release-specific notes\n\n`ck account status`\n'
        notes.write_text(extra)
        self.assert_ok(self.run_step(text, **env))
        self.assertEqual(output.read_text(), 'title=CortexKit Account (ck account) 0.1.0\n')
        self.assertIn('        id: release-text\n', step(text))
        self.assertIn('          TITLE: ${{ steps.release-text.outputs.title }}\n', step(create))
        env['TITLE'] = output.read_text().strip().removeprefix('title=')
        self.assert_ok(self.run_step(refuse, **env))
        self.assert_ok(self.run_step(create, **env))
        capture = self.root / 'captured-notes'
        captured = capture.read_text()
        self.assertIn('It needs CortexKit 9.8.7 or newer.', captured)
        self.assertIn('run `ck setup`, or `ck upgrade`', captured)
        self.assertIn('`ck-account-darwin-arm64.zip` for Apple silicon or `ck-account-darwin-x64.zip` for Intel', captured)
        self.assertEqual((self.root / 'title').read_text(), 'CortexKit Account (ck account) 0.1.0')
        self.assertTrue(captured.endswith(extra))
        env['PUBLISHED'] = 'true'
        capture.unlink()
        self.assert_refused(self.run_step(refuse, **env), 'is published; set replace_published explicitly')
        # A refusal protects a published release only when it comes before the step that changes one.
        labels = [label for label, _ in steps()]
        self.assertLess(labels.index('name: ' + refuse), labels.index('name: ' + create))
        env['REPLACE_PUBLISHED'] = 'true'
        self.assert_ok(self.run_step(refuse, **env))
        self.assert_ok(self.run_step(create, **env))
        self.assertEqual(capture.read_text(), captured)

    def test_old_tag_cannot_be_redrafted_even_with_explicit_replacement(self):
        legacy = self.root / 'scripts/tested-run.py'
        legacy.parent.mkdir()
        legacy.write_text('print(1234)\n')  # The legacy selector does not require the causes artifact.
        old = commit_fixture(self.root, 'scripts/tested-run.py')
        subprocess.run(['git', '-c', 'tag.gpgSign=false', 'tag', 'v0.1.0', old], cwd=self.root, check=True)
        current = commit_causes(self.root)
        self.assert_ok(self.run_step('Require causes source in the checked commit', CHECKED_SHA=current))
        subprocess.run(['git', 'checkout', '-q', '--detach', 'v0.1.0'], cwd=self.root, check=True)
        (self.root / CAUSES).write_bytes(SAMPLE_CAUSES)  # Only the checked Git object counts.

        self.executable('gh', '''printf '%s\n' "$*" >> "$HOME/gh-calls"
if [[ "$*" == *'--json isDraft'* ]]; then echo false; fi''')
        output = self.root / 'prepare-output'
        env = dict(CHECKED_SHA=old, GITHUB_OUTPUT=str(output), GITHUB_REPOSITORY='scratch/repo',
                   TAG='v0.1.0', TITLE='Old release', REPLACE_PUBLISHED='true')
        release_steps = {'Require causes source in the checked commit', 'Find the tested run',
                         'Refuse to replace a published release', 'Create the release if it does not exist'}
        result = None
        for label, _ in steps():
            name = label.removeprefix('name: ')
            if name in release_steps:
                result = self.run_step(name, **env)
                if result.returncode:
                    break
        assert result is not None
        self.assert_refused(result, 'the checked commit has no tracked causes-account.json')
        self.assertFalse(output.exists())
        self.assertFalse((self.root / 'gh-calls').exists())

    def uploaded_release(self):
        self.copy_scripts('release_causes.py', 'tested-run.py')
        commit_causes(self.root)
        assets = self.root / 'uploaded'
        assets.mkdir()
        for platform in RUNNERS:
            name = f'ck-account-{platform}.zip'
            payload = zip_payload(platform, (name + ' uploaded bytes').encode())
            (assets / name).write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            (assets / (name + '.sha256')).write_text(f'{digest}  {name}\n')
        (assets / 'release-manifest.json').write_text('{"requires_core":"9.8.7"}\n')
        (assets / CAUSES).write_bytes(SAMPLE_CAUSES)
        (assets / f'{CAUSES}.sha256').write_text(f'{hashlib.sha256(SAMPLE_CAUSES).hexdigest()}  {CAUSES}\n')
        return assets, dict(ASSET_DIR=str(assets), ASSET_MATRIX=self.release_matrix(), REQUIRES_CORE='9.8.7',
                            GROUPED_ARTIFACTS='false')

    def test_asset_gate_requires_all_uploaded_files_and_checks_their_bytes(self):
        assets, env = self.uploaded_release()
        label = 'Verify uploaded asset names and checksums'
        self.assert_ok(self.run_step(label, **env))
        for asset in sorted(assets.iterdir()):
            with self.subTest(asset=asset.name):
                original = asset.read_bytes()
                asset.unlink()
                self.assert_refused(self.run_step(label, **env), f'missing {asset.name}')
                if asset.suffix == '.zip' or asset.name == CAUSES:
                    asset.write_bytes(original + b'changed after upload')
                    self.assert_refused(self.run_step(label, **env), f"{asset.name} doesn't match its checksum file")
                asset.write_bytes(original)
        self.assert_ok(self.run_step(label, **env))

    def test_comparison_requires_six_package_pairs_and_three_metadata_files(self):
        assets, env = self.uploaded_release()
        digests = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in assets.iterdir()}
        label = 'Compare the draft with the tested run'
        result = self.run_step(label, **env, TESTED_SHA256=json.dumps(digests))
        self.assert_ok(result)
        self.assertIn('all 15 files of the draft release are the tested ones', result.stdout)
        for filename in ('ck-account-darwin-x64.zip', 'ck-account-darwin-x64.zip.sha256'):
            with self.subTest(filename=filename):
                partial = {name: digest for name, digest in digests.items() if name != filename}
                self.assert_refused(self.run_step(label, **env, TESTED_SHA256=json.dumps(partial)), f'missing {filename}')

    def test_asset_gate_rejects_a_sidecar_for_another_zip_but_allows_crlf(self):
        assets, env = self.uploaded_release()
        label = 'Verify uploaded asset names and checksums'
        filename = 'ck-account-windows-arm64.zip.sha256'
        path = assets / filename
        path.write_bytes(path.read_bytes().replace(b'  ', b' *', 1).replace(b'\n', b'\r\n'))
        self.assert_ok(self.run_step(label, **env))
        path.write_bytes((assets / 'ck-account-linux-arm64.zip.sha256').read_bytes())
        self.assert_refused(self.run_step(label, **env), f'{filename} must describe ck-account-windows-arm64.zip')

    def test_asset_gate_refuses_a_wrong_or_empty_manifest(self):
        assets, env = self.uploaded_release()
        for invalid in ('', '{"requires_core":"0.0.0"}', '{"requires_core":"9.8.7"}\n{}'):
            with self.subTest(manifest=invalid):
                (assets / 'release-manifest.json').write_text(invalid)
                self.assert_refused(self.run_step('Verify uploaded asset names and checksums', **env),
                                    'does not match the minimum core version')

    def test_verify_downloads_draft_bytes_and_publish_preserves_the_body(self):
        _, env = self.uploaded_release()
        self.executable('gh', '''case "$*" in
            *"release download"*)
                shift 3
                destination=.
                while [ "$#" -gt 0 ]; do
                    case "$1" in
                        --dir) destination="$2"; shift 2 ;;
                        --repo) shift 2 ;;
                        *) exit 99 ;;
                    esac
                done
                mkdir -p "$destination"
                cp "$HOME/uploaded/"* "$destination/" ;;
            *"release list"*) printf '%s\n' ${STUB_PUBLISHED:-} ;;
            *"release edit"*"--draft=false"*) printf '%s\n' "$@" > "$HOME/publish-args" ;;
            *) exit 99 ;;
        esac''')
        env.update(ASSET_DIR=str(self.root / 'downloaded'), TAG='v0.1.0', GITHUB_REPOSITORY='scratch/repo')
        for label in ('Download draft release assets', 'Verify uploaded asset names and checksums', 'Undraft the release'):
            self.assert_ok(self.run_step(label, **env))
        self.assertNotRegex((self.root / 'publish-args').read_text(), '--(notes|title)')
        # A version that goes out after a newer one leaves GitHub's label "Latest" there.
        for published, latest in (('', 'true'), ('v0.0.9 samples-v3', 'true'), ('v0.1.2 v0.0.9', 'false'),
                                  ('v0.1.10', 'false')):
            with self.subTest(published=published):
                self.assert_ok(self.run_step('Undraft the release', **env, STUB_PUBLISHED=published))
                self.assertIn('--latest=' + latest, (self.root / 'publish-args').read_text().splitlines())

    def test_local_staging_refuses_dirty_source_and_hashes_after_signing(self):
        scripts = self.root / 'scripts'
        self.copy_scripts('release-build.sh', 'lib/ckdev-binary.sh', 'release_causes.py')
        sha = commit_causes(self.root)
        git_path = shutil.which('git')
        assert git_path is not None
        real_git = shlex.quote(git_path)
        self.executable('uname', '[[ "$*" == -s ]] && echo Darwin')
        self.executable('git', f'''case "$*" in
            'status --porcelain') [ "$DIRTY" = false ] || echo ' M changed' ;;
            'status --short'|'fetch --quiet origin master'|'merge-base --is-ancestor '*) exit 0 ;;
            'symbolic-ref -q --short HEAD') echo master ;;
            'rev-parse HEAD') echo {sha} ;;
            'cat-file blob '*) exec {real_git} "$@" ;;
            *) exit 99 ;;
        esac''')
        self.executable('cargo', fr'''[ "$CK_BUILD_REV" = {sha} ]
[ "$*" = 'build --locked --release --bin ck-account' ]
mkdir -p "$CARGO_TARGET_DIR/release"
cat > "$CARGO_TARGET_DIR/release/ck-account" <<EOF
#!/bin/bash
case "\$*" in
  --version) echo 'ck-account 1.2.3 ($CK_BUILD_REV)' ;;
  --causes) printf '%s' "\$STUB_CAUSES" ;;
  *) exit 99 ;;
esac
EOF
chmod +x "$CARGO_TARGET_DIR/release/ck-account"
''')
        self.executable('codesign', '''case "$*" in
            '--force --sign - --options runtime --identifier ck-account '*) printf '# signed\n' >> "${@: -1}" ;;
            '-dv '*) printf 'Identifier=ck-account\nflags=%s\n' "$RUNTIME" ;;
            *) exit 99 ;;
        esac''')

        def stage(dirty, runtime, causes=SAMPLE_CAUSES.decode('utf-8')):
            return subprocess.run(['bash', str(scripts / 'release-build.sh')], cwd=self.root,
                                  env=dict(self.env, DIRTY=dirty, RUNTIME=runtime, STUB_CAUSES=causes), text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)

        self.assert_refused(stage('true', 'runtime'), 'tree has uncommitted changes')
        self.assertFalse((self.root / 'target').exists())
        self.assert_refused(stage('false', 'none'), 'signed without the hardened runtime')
        self.assertEqual(list((self.root / 'target/staged').iterdir()), [])
        self.assert_refused(stage('false', 'runtime', 'wrong probe'), '--causes does not match causes-account.json')
        self.assertEqual(list((self.root / 'target/staged').iterdir()), [])
        self.assert_ok(stage('false', 'runtime'))
        binary, = (self.root / 'target/staged').glob(f'{sha}.*/ck-account')
        self.assertCountEqual([path.name for path in binary.parent.iterdir()], ['ck-account', 'ck-account.sha256'])
        self.assertTrue(binary.read_bytes().endswith(b'# signed\n'))
        self.assertEqual(binary.with_suffix('.sha256').read_text(),
                         f'{hashlib.sha256(binary.read_bytes()).hexdigest()}  ck-account\n')
