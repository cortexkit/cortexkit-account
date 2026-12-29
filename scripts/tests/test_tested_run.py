#!/usr/bin/env python3
"""A release must publish the packages of a tested rehearsal, and nothing else.

The jobs of release.yml run here with their own conditions and commands. A stub `gh`
answers from a scratch folder, so nothing reaches GitHub.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

from test_release_workflow import CAUSES, ROOT, RUNNERS, SAMPLE_CAUSES, WORKFLOW, commit_causes, zip_payload

JOBS = yaml.safe_load(WORKFLOW)['jobs']
RUN = 51772777788
MATRIX = json.dumps({'include': [{'platform': platform} for platform in RUNNERS]})
ARTIFACTS = ['rehearsal-manifest', 'rehearsal-causes', *(f'rehearsal-{platform}' for platform in RUNNERS)]
MANIFEST = '{"requires_core":"1.2.3"}\n'
INTEL_PROOF = {'name': 'Verify Intel Mac package natively', 'status': 'completed', 'conclusion': 'success'}

RELEASE = {}
REHEARSAL = {'rehearse': True}
TRIAL = {'rehearse_publish': True}

# The API filters are ignored on purpose: the script must check every run it is given.
STUB_GH = r'''#!/usr/bin/env python3
import fnmatch, json, os, shutil, sys
from pathlib import Path

root, args = Path(os.environ["STUB_ROOT"]), sys.argv[1:]
with open(root / "calls", "a") as log:
    log.write(json.dumps(args) + "\n")
state = json.loads((root / "state.json").read_text())


def values(name):
    return [args[i + 1] for i, argument in enumerate(args) if argument == name]


if args[0] == "api":
    path = next(argument for argument in args[1:] if argument.startswith("repos/"))
    if "/artifacts?" in path:
        for artifact in state["artifacts"][path.split("/runs/")[1].split("/")[0]]:
            print(json.dumps(artifact))
    elif "/jobs?filter=latest&" in path:
        for job in state["jobs"][path.split("/runs/")[1].split("/")[0]]:
            print(json.dumps(job))
    elif "/runs?" in path:
        for run in state["runs"]:
            print(json.dumps(run))
    else:
        named = [run for run in state["runs"] if str(run["id"]) == path.rsplit("/", 1)[1]]
        if not named:
            sys.exit("HTTP 404")
        print(json.dumps(named[0]))
elif args[:2] == ["run", "download"]:
    names, target = values("--name"), Path(values("--dir")[0])
    for name in names or [path.name for path in (root / "artifacts").iterdir()]:
        shutil.copytree(root / "artifacts" / name, target if len(names) == 1 else target / name,
                        dirs_exist_ok=True)
elif args[:2] == ["release", "upload"]:
    (root / "draft").mkdir(exist_ok=True)
    for name in args[3:args.index("--repo")]:
        shutil.copy(name, root / "draft")
elif args[:2] == ["release", "download"]:
    target, patterns = Path(values("--dir")[0]), values("--pattern") or ["*"]
    target.mkdir()
    for path in (root / "draft").iterdir():
        if any(fnmatch.fnmatchcase(path.name, pattern) for pattern in patterns):
            shutil.copy(path, target)
elif args[:2] != ["release", "edit"]:
    sys.exit("unexpected gh " + " ".join(args))
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def holds(condition, inputs, results=None, cancelled=False):
    """Evaluate the part of GitHub's expression language that release.yml uses."""
    expression = condition.strip()
    if expression.startswith('${{'):
        expression = expression[3:-2]
    expression = re.sub(r'needs\.(\w+)\.result', lambda match: repr(results[match[1]]), expression)
    expression = re.sub(r'inputs\.(\w+)', lambda match: repr(inputs.get(match[1], '')), expression)
    for name, value in {'cancelled()': cancelled,
                        'github.event_name': 'push' if not inputs else 'workflow_dispatch'}.items():
        expression = expression.replace(name, repr(value))
    expression = re.sub(r'!(?!=)', ' not ', expression.replace('&&', ' and ').replace('||', ' or '))
    # An unknown name or function is an error here instead of a wrong answer.
    return bool(eval(expression.strip(), {'__builtins__': {}, 'false': False}))


def ancestors(job):
    needs = JOBS[job].get('needs') or []
    needs = [needs] if isinstance(needs, str) else needs
    return set(needs).union(*(ancestors(need) for need in needs))


def job_results(inputs, forced=None, cancelled=False):
    """Every job's result, when each job that runs succeeds unless `forced` says otherwise.

    Without a status function in its condition, GitHub runs a job only when all jobs before
    it succeeded, also over several steps, and a skipped job didn't succeed. `cancelled`
    cancels the whole run once a forced job was reached.
    """
    results, stopped = {}, False
    for name, job in JOBS.items():
        condition = job.get('if', 'True')
        runs = holds(condition, inputs, results, stopped)
        if not re.search(r'\b(cancelled|always|failure|success)\(\)', condition):
            runs = runs and not stopped and all(results[need] == 'success' for need in ancestors(name))
        results[name] = (forced or {}).get(name, 'success') if runs else 'skipped'
        stopped = stopped or (cancelled and name in (forced or {}))
    return results


def steps_that_run(inputs):
    """The steps of the jobs that run in a release or a trial."""
    results = job_results(inputs)
    return [step for name, job in JOBS.items() if results[name] == 'success'
            for step in job['steps'] if holds(step.get('if', 'True'), inputs)]


class TestedRun(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'bin').mkdir()
        gh = self.root / 'bin/gh'
        gh.write_text(STUB_GH)
        gh.chmod(0o755)
        self.work = self.root / 'work'
        (self.work / 'scripts').mkdir(parents=True)
        for script in ('tested-run.py', 'release_causes.py'):
            shutil.copy(ROOT / 'scripts' / script, self.work / 'scripts')
        self.sha = commit_causes(self.work)
        (self.work / 'release-manifest.json').write_text(MANIFEST)

        for platform in RUNNERS:
            name = f'ck-account-{platform}.zip'
            data = zip_payload(platform, f'tested bytes of {name}'.encode())
            self.artifact_file(name).parent.mkdir(parents=True, exist_ok=True)
            self.artifact_file(name).write_bytes(data)
            self.artifact_file(name + '.sha256').write_text(f'{digest(data)}  {name}\n')
        # Windows runners may write the checksum file this way.
        crlf = self.artifact_file('ck-account-windows-x64.zip.sha256')
        crlf.write_bytes(crlf.read_bytes().replace(b'  ', b' *').replace(b'\n', b'\r\n'))
        (self.root / 'artifacts/rehearsal-manifest').mkdir()
        self.artifact_file('release-manifest.json').write_text(MANIFEST)
        (self.root / 'artifacts/rehearsal-causes').mkdir()
        self.write_causes(SAMPLE_CAUSES)
        self.set_runs((self.run_of(RUN), self.artifacts_of(*ARTIFACTS)))

    def artifact_file(self, name):
        if name == 'release-manifest.json':
            artifact = 'rehearsal-manifest'
        elif name in (CAUSES, f'{CAUSES}.sha256'):
            artifact = 'rehearsal-causes'
        else:
            artifact = 'rehearsal-' + re.sub(r'^ck-account-|\.zip.*$', '', name)
        return self.root / 'artifacts' / artifact / name

    def write_causes(self, data, directory=None):
        path = self.artifact_file(CAUSES) if directory is None else directory / CAUSES
        path.write_bytes(data)
        path.with_suffix('.json.sha256').write_bytes(f'{digest(data)}  {CAUSES}\n'.encode('ascii'))

    def package_files(self):
        return {path.name: path.read_bytes() for path in (self.root / 'artifacts').rglob('*') if path.is_file()}

    def run_of(self, run_id, **changes):
        return {'id': run_id, 'path': '.github/workflows/release.yml', 'event': 'workflow_dispatch',
                'head_sha': self.sha, 'status': 'completed', 'conclusion': 'success', **changes}

    def artifacts_of(self, *names, expired=()):
        return [{'name': name, 'expired': name in expired} for name in names]

    def set_runs(self, *runs, jobs=None):
        (self.root / 'state.json').write_text(json.dumps({
            'runs': [run for run, _ in runs], 'artifacts': {str(run['id']): artifacts for run, artifacts in runs},
            'jobs': {str(run['id']): [INTEL_PROOF] if jobs is None else jobs for run, _ in runs}}))

    def calls(self, verb):
        log = self.root / 'calls'
        lines = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return [call for call in lines if call[:len(verb)] == verb]

    def shell(self, step, expressions):
        env = dict(os.environ, PATH=f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", STUB_ROOT=os.fspath(self.root),
                   GITHUB_REPOSITORY='scratch/repo', GITHUB_OUTPUT=os.fspath(self.root / 'output'),
                   GITHUB_STEP_SUMMARY=os.fspath(self.root / 'summary'), ASSET_DIR=JOBS['verify']['env']['ASSET_DIR'],
                   GROUPED_ARTIFACTS=expressions.get('grouped_artifacts', 'false'))
        # An expression this test doesn't know raises instead of reaching the shell.
        env.update({key: expressions[value] if value.startswith('${{') else value
                    for key, value in (step.get('env') or {}).items()})
        return subprocess.run(['bash', '-e', '-c', step['run']], cwd=self.work, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def pick(self, tested_run=''):
        step = next(step for step in JOBS['prepare']['steps'] if step.get('id') == 'tested')
        return self.shell(step, {
            '${{ secrets.GITHUB_TOKEN }}': 'token', '${{ steps.checked.outputs.sha }}': self.sha,
            '${{ steps.platforms.outputs.matrix }}': MATRIX, '${{ inputs.tested_run }}': tested_run})

    def run_job(self, name, inputs, tested=''):
        """Run a job's steps in order until one fails, and return the last result."""
        expressions = {
            '${{ secrets.GITHUB_TOKEN }}': 'token', '${{ inputs.tag || github.ref_name }}': 'v1.2.3',
            '${{ needs.prepare.outputs.tested_run }}': str(RUN), '${{ needs.prepare.outputs.asset_matrix }}': MATRIX,
            '${{ needs.prepare.outputs.requires_core }}': '1.2.3',
            '${{ needs.tested_packages.outputs.sha256 }}': tested,
            'grouped_artifacts': str(holds(JOBS['verify']['env']['GROUPED_ARTIFACTS'], inputs)).lower()}
        result = None
        for step in JOBS[name]['steps']:
            if not holds(step.get('if', 'True'), inputs):
                continue
            if 'run' in step:
                result = self.shell(step, expressions)
                if result.returncode:
                    return result
            elif step['uses'].startswith('actions/download-artifact@'):
                if inputs is TRIAL:
                    self.assertEqual(step['with']['run-id'], '${{ needs.prepare.outputs.tested_run }}')
                self.assertNotIn('pattern', step['with'])
                self.assertNotIn('name', step['with'])
                self.assertFalse(step['with'].get('merge-multiple'))
                target = self.work / JOBS['verify']['env']['ASSET_DIR']
                shutil.copytree(self.root / 'artifacts', target)
            else:
                self.assertTrue(step['uses'].startswith('actions/checkout@'), step['uses'])
        assert result is not None, f'{name} ran no shell steps'
        return result

    def assert_no_run_picked(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stdout)
        output = self.root / 'output'
        self.assertEqual(output.read_text() if output.exists() else '', '')

    def test_the_one_rehearsal_of_the_commit_is_picked(self):
        # A trial of publishing is a successful dispatch of the same workflow, without packages.
        self.set_runs((self.run_of(RUN), self.artifacts_of(*ARTIFACTS)), (self.run_of(9), []))
        for tested_run in ('', str(RUN)):
            with self.subTest(tested_run=tested_run):
                (self.root / 'output').write_text('')
                result = self.pick(tested_run)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual((self.root / 'output').read_text(), f'run={RUN}\n')

    def test_a_run_that_does_not_qualify_is_refused(self):
        for changes in ({'head_sha': 'b' * 40}, {'conclusion': 'failure'}, {'conclusion': 'cancelled'},
                        {'status': 'in_progress', 'conclusion': None}, {'status': 'in_progress'},
                        {'path': '.github/workflows/ci.yml'}, {'event': 'push'}):
            with self.subTest(**changes):
                self.set_runs((self.run_of(RUN, **changes), self.artifacts_of(*ARTIFACTS)))
                self.assert_no_run_picked(self.pick(), 'run a rehearsal of that commit first')
                self.assert_no_run_picked(self.pick(str(RUN)), f"run {RUN} can't be released")
        self.set_runs()
        self.assert_no_run_picked(self.pick(), 'run a rehearsal of that commit first')

    def test_publishing_refuses_a_rehearsal_without_the_exact_successful_intel_job(self):
        for jobs in ([], [dict(INTEL_PROOF, conclusion='skipped')], [dict(INTEL_PROOF, conclusion='failure')],
                     [dict(INTEL_PROOF, name='Verify a different package')], [INTEL_PROOF, INTEL_PROOF]):
            with self.subTest(jobs=jobs):
                self.set_runs((self.run_of(RUN), self.artifacts_of(*ARTIFACTS)), jobs=jobs)
                self.assert_no_run_picked(self.pick(str(RUN)), "successful 'Verify Intel Mac package natively' job")
                self.assert_no_run_picked(self.pick(), 'no successful rehearsal with the Intel Mac proof')
        self.assertEqual(self.calls(['run', 'download']), [])
        self.assertEqual(self.calls(['release']), [])

    def test_a_missing_expired_or_doubled_artifact_is_refused(self):
        for artifact in ARTIFACTS:
            others = [name for name in ARTIFACTS if name != artifact]
            for problem, artifacts in (('missing', self.artifacts_of(*others)),
                                       ('expired', self.artifacts_of(*ARTIFACTS, expired=(artifact,))),
                                       ('doubled', self.artifacts_of(*ARTIFACTS, artifact))):
                with self.subTest(artifact=artifact, problem=problem):
                    self.set_runs((self.run_of(RUN), artifacts))
                    self.assert_no_run_picked(self.pick(), 'run a rehearsal of that commit first')
                    self.assert_no_run_picked(self.pick(str(RUN)), artifact)

    def test_a_run_with_an_extra_artifact_is_refused(self):
        self.set_runs((self.run_of(RUN), self.artifacts_of(*ARTIFACTS, 'notes')))
        self.assert_no_run_picked(self.pick(str(RUN)), 'unexpected artifacts: notes')

    def test_several_rehearsals_need_a_named_one(self):
        self.set_runs(*((self.run_of(run_id), self.artifacts_of(*ARTIFACTS)) for run_id in (11, 22)))
        self.assert_no_run_picked(self.pick(), f'several rehearsals of {self.sha} qualify: 11, 22')
        result = self.pick('22')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.root / 'output').read_text(), 'run=22\n')

    def test_the_named_run_must_be_a_number(self):
        for tested_run in ('v1', '-1', '0', '1/../2', '1\n2', '1; exit 0', ' 1'):
            with self.subTest(tested_run=tested_run):
                self.assert_no_run_picked(self.pick(tested_run), 'tested_run must be the id of a workflow run')
        self.assertEqual(self.calls([]), [])

    def test_the_tested_manifest_must_say_the_same_as_this_commit(self):
        for body in ('{"requires_core":"1.2.4"}', '{"requires_core":"1.2.3","stores":{"store.db":8}}', '{}'):
            with self.subTest(body=body):
                self.artifact_file('release-manifest.json').write_text(body)
                self.assert_no_run_picked(self.pick(), 'says something else than this commit')

    def test_wrong_causes_with_a_matching_checksum_are_refused_against_the_source(self):
        # Identical JSON values are not enough: the release preserves the source bytes.
        wrong = SAMPLE_CAUSES.rstrip(b'\n')
        refusal = f'{CAUSES} does not match the source revision byte for byte'
        self.write_causes(wrong)
        self.assert_no_run_picked(self.pick(), refusal)
        for job, inputs in (('tested_packages', RELEASE), ('tested_packages', TRIAL), ('verify', REHEARSAL)):
            with self.subTest(job=job, inputs=inputs):
                result = self.run_job(job, inputs)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(refusal, result.stdout)
        self.assertEqual(self.calls(['release']), [])
        self.assertFalse((self.work / 'tested-packages').exists())
        shutil.rmtree(self.work / JOBS['verify']['env']['ASSET_DIR'])

        self.write_causes(SAMPLE_CAUSES)
        result = self.run_job('tested_packages', RELEASE)
        self.assertEqual(result.returncode, 0, result.stdout)
        digests = (self.root / 'output').read_text()[len('sha256='):]
        self.write_causes(wrong)
        self.write_causes(wrong, self.root / 'draft')
        for inputs in (TRIAL, RELEASE):
            with self.subTest(inputs=inputs):
                result = self.run_job('verify', inputs, digests)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(refusal, result.stdout)
                shutil.rmtree(self.work / JOBS['verify']['env']['ASSET_DIR'])

    def test_a_release_uploads_the_tested_files_and_verifies_them(self):
        tested = self.package_files()
        result = self.run_job('tested_packages', RELEASE)
        self.assertEqual(result.returncode, 0, result.stdout)
        uploaded = {path.name: path.read_bytes() for path in (self.root / 'draft').iterdir()}
        self.assertEqual(uploaded, tested)
        self.assertIn('release-manifest.json', uploaded)
        self.assertEqual(uploaded[CAUSES], SAMPLE_CAUSES)
        self.assertEqual(uploaded[f'{CAUSES}.sha256'], f'{digest(SAMPLE_CAUSES)}  {CAUSES}\n'.encode('ascii'))
        summary = (self.root / 'summary').read_text()
        self.assertIn(str(RUN), summary)
        for name, data in tested.items():
            self.assertIn(f'| `{name}` | `{digest(data)}` |', summary)
        output = (self.root / 'output').read_text()
        self.assertEqual(output.count('\n'), 1)
        digests = output[len('sha256='):]
        self.assertEqual(json.loads(digests), {name: digest(data) for name, data in tested.items()})
        self.assertEqual(JOBS['tested_packages']['outputs'], {'sha256': '${{ steps.fetch.outputs.sha256 }}'})
        result = self.run_job('verify', RELEASE, digests)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_a_file_that_fails_its_check_is_never_uploaded(self):
        def extra():
            (self.root / 'artifacts/rehearsal-linux-x64/notes.txt').write_text('not a package')

        def moved():
            self.artifact_file('ck-account-linux-x64.zip').rename(self.root / 'artifacts/rehearsal-manifest/ck-account-linux-x64.zip')

        def other_sidecar():
            shutil.copy(self.artifact_file('ck-account-linux-x64.zip.sha256'), self.artifact_file('ck-account-linux-arm64.zip.sha256'))

        def extra_artifact():
            (self.root / 'artifacts/notes').mkdir()
            (self.root / 'artifacts/notes/unexpected').write_text('not a release asset')

        cases = [(extra, 'unexpected rehearsal-linux-x64/notes.txt'), (moved, 'missing rehearsal-linux-x64/ck-account-linux-x64.zip'),
                 (other_sidecar, 'ck-account-linux-arm64.zip.sha256 must describe ck-account-linux-arm64.zip'),
                 (extra_artifact, 'unexpected notes')]
        for name in self.package_files():
            cases.append((lambda name=name: self.artifact_file(name).unlink(), f'/{name}'))
            if name.endswith('.zip') or name == CAUSES:
                cases.append((lambda name=name: self.artifact_file(name).write_bytes(b'damaged'),
                              f"{name} doesn't match its checksum file"))
        good = self.root / 'good'
        shutil.copytree(self.root / 'artifacts', good)
        for damage, message in cases:
            with self.subTest(message=message):
                shutil.rmtree(self.root / 'artifacts')
                shutil.copytree(good, self.root / 'artifacts')
                shutil.rmtree(self.work / 'tested-packages', ignore_errors=True)
                damage()
                result = self.run_job('tested_packages', RELEASE)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls(['release']), [])

    def test_verify_refuses_a_draft_that_differs_from_the_tested_run(self):
        self.assertEqual(self.run_job('tested_packages', RELEASE).returncode, 0)
        digests = (self.root / 'output').read_text()[len('sha256='):]
        name = 'ck-account-linux-x64.zip'
        draft = self.root / 'draft'
        good = {path.name: path.read_bytes() for path in draft.iterdir()}

        def replaced():
            # The checksum file matches the new bytes, so only the tested run gives it away.
            rebuilt = zip_payload('linux-x64', b'built again')
            (draft / name).write_bytes(rebuilt)
            (draft / (name + '.sha256')).write_text(f'{digest(rebuilt)}  {name}\n')

        cases = ((replaced, digests, f'other bytes than the tested run for {name}'),
                 (lambda: (draft / 'ck-account-linux-riscv64.zip').write_bytes(b'left over'), digests,
                  'unexpected ck-account-linux-riscv64.zip'),
                 (lambda: (draft / 'notes.txt').write_text('left over'), digests, 'unexpected notes.txt'),
                 (lambda: None, '{}', 'missing'), (lambda: None, '', 'REFUSING'))
        for change, tested, message in cases:
            with self.subTest(message=message):
                shutil.rmtree(self.work / JOBS['verify']['env']['ASSET_DIR'], ignore_errors=True)
                shutil.rmtree(draft)
                draft.mkdir()
                for file, data in good.items():
                    (draft / file).write_bytes(data)
                change()
                result = self.run_job('verify', RELEASE, tested)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stdout)

    def test_rehearsal_checks_inventory_before_any_artifact_is_flattened(self):
        result = self.run_job('verify', REHEARSAL)
        self.assertEqual(result.returncode, 0, result.stdout)
        shutil.rmtree(self.work / JOBS['verify']['env']['ASSET_DIR'])
        # With a merged download this duplicate would overwrite the right file with identical bytes.
        duplicate = self.root / 'artifacts/rehearsal-manifest' / CAUSES
        duplicate.write_bytes(SAMPLE_CAUSES)
        result = self.run_job('verify', REHEARSAL)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f'unexpected rehearsal-manifest/{CAUSES}', result.stdout)

    def test_a_trial_checks_everything_and_only_reports(self):
        self.assertEqual(self.pick().returncode, 0)
        (self.root / 'output').write_text('')
        result = self.run_job('tested_packages', TRIAL)
        self.assertEqual(result.returncode, 0, result.stdout)
        digests = (self.root / 'output').read_text()[len('sha256='):]
        (self.root / 'summary').write_text('')
        result = self.run_job('verify', TRIAL, digests)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.calls(['release']), [])
        report = (self.root / 'summary').read_text()
        self.assertIn('nothing was created, uploaded or published', report)
        self.assertIn(str(RUN), report)
        for name, data in self.package_files().items():
            self.assertIn(f'| `{name}` | `{digest(data)}` |', report)
        # The comparison is part of the trial as well.
        shutil.rmtree(self.work / JOBS['verify']['env']['ASSET_DIR'])
        result = self.run_job('verify', TRIAL, digests.replace(digest(MANIFEST.encode()), '0' * 64))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('other bytes than the tested run', result.stdout)

    def test_only_a_real_release_writes_and_only_a_rehearsal_builds(self):
        writes = re.compile(r'\bgh\s+release\s+(create|edit|upload|delete)\b')
        for inputs in (RELEASE, TRIAL):
            steps = steps_that_run(inputs)
            names = {step.get('name') for step in steps}
            for step in steps:
                self.assertNotIn('actions/upload-artifact', step.get('uses', ''))
                self.assertNotRegex(step.get('run', ''), r'\bcargo (?!metadata\b)')
            written = {step['name'] for step in steps if writes.search(step.get('run', ''))}
            self.assertEqual(written, set() if inputs is TRIAL else {
                'Create the release if it does not exist', 'Upload the tested packages to the release',
                'Undraft the release'})
            self.assertLessEqual({
                'Refuse a commit that is not on master', 'Refuse development-only code',
                'Refuse a tag that disagrees with the crate version', 'Find the tested run',
                "Write the release's title and text", 'Refuse to replace a published release',
                'Download and check the tested packages', 'Verify uploaded asset names and checksums',
                'Compare the draft with the tested run'}, names)
            self.assertEqual('Say what a release would have uploaded' in names, inputs is TRIAL)
            # Only a real release has a tag that can be wrong or move.
            for name in ('Require a version tag before resolving it', 'Refuse publication if the tag moved'):
                self.assertEqual(name in names, inputs is RELEASE, name)

    def test_the_tested_run_is_found_before_any_draft_exists(self):
        names = [step.get('name') for step in JOBS['prepare']['steps']]
        self.assertLess(names.index('Refuse a commit that is not on master'), names.index('Find the tested run'))
        self.assertLess(names.index('Find the tested run'), names.index('Create the release if it does not exist'))
        self.assertEqual(JOBS['prepare']['outputs']['tested_run'], '${{ steps.tested.outputs.run }}')

    def test_a_trial_checks_the_tag_its_commit_would_need(self):
        steps = {step.get('name'): step for step in JOBS['prepare']['steps']}
        for name in ('Refuse a tag that disagrees with the crate version', "Write the release's title and text",
                     'Refuse to replace a published release'):
            self.assertEqual(steps[name]['env']['TAG'], "${{ inputs.rehearse_publish && format('v{0}', "
                             'steps.version.outputs.version) || inputs.tag || github.ref_name }}')

    def test_development_only_code_stops_only_a_real_release(self):
        steps = {step.get('name'): step for step in JOBS['prepare']['steps']}
        only_warn = steps['Refuse development-only code']['env']['REHEARSE']
        for inputs, warns in ((RELEASE, False), (TRIAL, True), (REHEARSAL, True)):
            self.assertEqual(holds(only_warn, inputs), warns)

    def test_both_rehearsals_together_are_refused_first(self):
        first = JOBS['prepare']['steps'][0]
        both = {**REHEARSAL, **TRIAL}
        for inputs, refused in ((both, True), (RELEASE, False), (REHEARSAL, False), (TRIAL, False)):
            self.assertEqual(holds(first['if'], inputs), refused)
        result = self.shell(first, {})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('REFUSING', result.stdout)
        results = job_results(both, {'prepare': 'failure'})
        self.assertEqual(results.pop('prepare'), 'failure')
        self.assertEqual(set(results.values()), {'skipped'})

    def test_which_jobs_run(self):
        for inputs, running in (
                (RELEASE, {'prepare', 'tested_packages', 'verify', 'publish'}),
                ({'tag': 'v1.2.3', 'rehearse': False, 'rehearse_publish': False},
                 {'prepare', 'tested_packages', 'verify', 'publish'}),
                (TRIAL, {'prepare', 'tested_packages', 'verify'}),
                (REHEARSAL, {'prepare', 'assets', 'verify_intel_mac', 'verify'})):
            with self.subTest(inputs=inputs):
                results = job_results(inputs)
                self.assertEqual({name for name, result in results.items() if result == 'success'}, running)
                self.assertEqual({result for name, result in results.items() if name not in running}, {'skipped'})

    def test_intel_proof_downloads_the_rehearsed_zip_and_uses_native_toolchain(self):
        job = JOBS['verify_intel_mac']
        self.assertEqual(job['name'], INTEL_PROOF['name'])
        self.assertEqual(job['runs-on'], 'macos-15-intel')
        self.assertEqual(job['needs'], ['prepare', 'assets'])
        steps = job['steps']
        self.assertEqual(steps[0]['with']['ref'], '${{ needs.prepare.outputs.checked_sha }}')
        self.assertRegex(steps[1]['with']['toolchain'], r'^\d+\.\d+\.\d+-x86_64-apple-darwin$')
        self.assertEqual(steps[3]['with'], {'name': 'rehearsal-darwin-x64', 'path': 'dist'})
        self.assertEqual(steps[4]['env']['PLATFORM'], 'darwin-x64')
        run = steps[4]['run']
        order = [run.index(command) for command in ('tested-run.py verify-platform dist',
                 'macos-sign-notarize.sh --verify-only dist/ck-account-darwin-x64.zip',
                 'release-smoke.sh "$work/extracted/ck-account"')]
        self.assertEqual(order, sorted(order))

    def test_nothing_runs_after_a_failed_or_cancelled_job(self):
        for inputs in (RELEASE, TRIAL, REHEARSAL):
            for failed in {name for name, result in job_results(inputs).items() if result == 'success'} - {'publish'}:
                for outcome, cancelled in (('failure', False), ('cancelled', False), ('cancelled', True), ('success', True)):
                    with self.subTest(inputs=inputs, job=failed, outcome=outcome, cancelled=cancelled):
                        results = job_results(inputs, {failed: outcome}, cancelled)
                        if failed != 'verify':
                            self.assertEqual(results['verify'], 'skipped')
                        self.assertEqual(results['publish'], 'skipped')

    def test_a_rehearsal_needs_no_tested_run(self):
        steps = {step.get('name'): step for job in JOBS.values() for step in job['steps']}
        for name in ('Find the tested run', 'Compare the draft with the tested run'):
            self.assertFalse(holds(steps[name]['if'], REHEARSAL), name)

    def test_only_the_jobs_that_need_it_get_a_permission(self):
        self.assertEqual({name: job['permissions'] for name, job in JOBS.items()}, {
            'prepare': {'contents': 'write', 'actions': 'read'},
            'assets': {'contents': 'read'},
            'verify_intel_mac': {'contents': 'read'},
            'tested_packages': {'contents': 'write', 'actions': 'read'},
            # GitHub shows a draft release only to a token that may write.
            'verify': {'contents': 'write', 'actions': 'read'},
            'publish': {'contents': 'write'},
        })


if __name__ == '__main__':
    unittest.main()
