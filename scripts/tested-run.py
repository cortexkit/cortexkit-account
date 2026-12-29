#!/usr/bin/env python3
"""Make a release publish the packages of a tested rehearsal instead of building new ones.

A rehearsal (release.yml, dispatched with rehearse=true) keeps its packages as run
artifacts, and people install and test those. The release job must publish the same bytes.

  tested-run.py pick MANIFEST      print the id of the rehearsal of CHECKED_SHA, after
                                   comparing its release manifest with MANIFEST
  tested-run.py fetch DIRECTORY    download the files of TESTED_RUN, check them, and put
                                   them into DIRECTORY for the upload
  tested-run.py verify-platform DIRECTORY  verify the archive and checksum for PLATFORM
  tested-run.py verify DIRECTORY   check the stored artifacts or draft assets against the checkout
  tested-run.py compare DIRECTORY  compare those files with TESTED_SHA256, which `fetch` handed over
  tested-run.py report             end a trial with the files a release would have uploaded

The workflow passes everything else through the environment: GITHUB_REPOSITORY,
ASSET_MATRIX (the platforms, as prepare defines them), and a token for gh.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

from release_causes import CAUSES, CAUSES_CHECKSUM, check_causes, source_bytes

WORKFLOW = ".github/workflows/release.yml"
MANIFEST = "release-manifest.json"
CAUSES_ARTIFACT = "rehearsal-causes"
INTEL_MAC_JOB = "Verify Intel Mac package natively"


def platform_assets(platform: str) -> list[str]:
    return [f"ck-account-{platform}.zip{suffix}" for suffix in ("", ".sha256")]


def expected_artifacts(matrix: str) -> dict[str, list[str]]:
    """Map each artifact a release needs to the files it must hold, no more and no fewer."""
    artifacts = {"rehearsal-manifest": [MANIFEST], CAUSES_ARTIFACT: [CAUSES, CAUSES_CHECKSUM]}
    platforms = [entry["platform"] for entry in json.loads(matrix)["include"]]
    if not platforms:
        raise ValueError("the release matrix names no platform")
    for platform in platforms:
        artifacts[f"rehearsal-{platform}"] = platform_assets(platform)
    return artifacts


def objection(run: dict, artifacts: list[dict], jobs: list[dict], sha: str,
              needed: dict[str, list[str]]) -> str | None:
    """Say why a release of commit `sha` can't use this run, or None when it can."""
    for field, wanted in (("path", WORKFLOW), ("event", "workflow_dispatch"), ("head_sha", sha),
                          ("status", "completed"), ("conclusion", "success")):
        if run[field] != wanted:
            return f"its {field} is {run[field]}, not {wanted}"
    usable = [artifact["name"] for artifact in artifacts if artifact["expired"] is False]
    # Two artifacts of one name would leave open which of them was tested.
    missing = [name for name in needed if usable.count(name) != 1]
    if missing:
        return f"it doesn't hold exactly one unexpired {', '.join(missing)}"
    extra = set(usable) - needed.keys()
    if extra:
        return f"it holds unexpected artifacts: {', '.join(sorted(extra))}"
    # A successful run can still contain a skipped job. Require the proof by name.
    intel = [job for job in jobs if job["name"] == INTEL_MAC_JOB]
    if len(intel) != 1 or (intel[0]["status"], intel[0]["conclusion"]) != ("completed", "success"):
        return f"it doesn't have exactly one successful '{INTEL_MAC_JOB}' job"
    return None


def choose(runs: list[tuple[dict, list[dict], list[dict]]], sha: str, needed: dict[str, list[str]], named: str) -> int:
    """Return the id of the one usable run from runs with their artifacts and jobs."""
    objections = {run["id"]: objection(run, artifacts, jobs, sha, needed) for run, artifacts, jobs in runs}
    usable = [run_id for run_id, reason in objections.items() if reason is None]
    if len(usable) == 1:
        return usable[0]
    if usable:
        raise ValueError(
            f"several rehearsals of {sha} qualify: {', '.join(map(str, usable))}. Dispatch this "
            "workflow with the tag and tested_run set to the one whose packages were tested.")
    if named:
        raise ValueError(f"run {named} can't be released: {'; '.join(map(str, objections.values()))}")
    raise ValueError(
        f"commit {sha} has no successful rehearsal with the Intel Mac proof and all its packages, "
        "so run a rehearsal of that commit first (rehearse=true) and test its packages.")


def gh(*arguments: str) -> str:
    return subprocess.run(["gh", *arguments], check=True, stdout=subprocess.PIPE, text=True).stdout


def api_list(path: str, field: str) -> list[dict]:
    # One JSON object per line, because gh prints the pages of a long reply one after another.
    lines = gh("api", "--paginate", f"{path}per_page=100", "--jq", f".{field}[] | tojson").splitlines()
    return [json.loads(line) for line in lines]


def pick(manifest: Path) -> None:
    repository, sha = os.environ["GITHUB_REPOSITORY"], os.environ["CHECKED_SHA"]
    causes = source_bytes(sha)
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    named = os.environ.get("TESTED_RUN", "")
    actions = f"repos/{repository}/actions"
    if named:
        # The id becomes part of an API path.
        if re.fullmatch(r"[1-9][0-9]*", named) is None:
            raise ValueError("tested_run must be the id of a workflow run, the number in its address")
        found = [json.loads(gh("api", f"{actions}/runs/{named}"))]
    else:
        found = api_list(f"{actions}/workflows/{Path(WORKFLOW).name}/runs?event=workflow_dispatch"
                         f"&head_sha={sha}&", "workflow_runs")
    runs = []
    for run in found:
        api_run = f"{actions}/runs/{run['id']}"
        artifacts = api_list(f"{api_run}/artifacts?", "artifacts")
        # Ask for the latest execution of each job if the rehearsal was retried.
        jobs = api_list(f"{api_run}/jobs?filter=latest&", "jobs")
        runs.append((run, artifacts, jobs))
    run_id = choose(runs, sha, needed, named)

    with tempfile.TemporaryDirectory() as directory:
        metadata = {name: needed[name] for name in ("rehearsal-manifest", CAUSES_ARTIFACT)}
        download_artifacts(str(run_id), directory, *metadata)
        files = asset_paths(metadata, grouped=True)
        check_files(Path(directory), files)
        check_causes(Path(directory) / files[CAUSES], causes)
        tested = json.loads((Path(directory) / files[MANIFEST]).read_text(encoding="utf-8"))
    if tested != json.loads(manifest.read_text(encoding="utf-8")):
        raise ValueError(f"the {MANIFEST} of run {run_id} says something else than this commit")
    print(run_id)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def same_names(found: set[str], wanted: set[str]) -> None:
    if wanted - found:
        raise ValueError(f"missing {', '.join(sorted(wanted - found))}")
    if found - wanted:
        raise ValueError(f"unexpected {', '.join(sorted(found - wanted))}")


def asset_paths(artifacts: dict[str, list[str]], *, grouped: bool) -> dict[str, Path]:
    return {name: Path(artifact, name) if grouped else Path(name)
            for artifact, names in artifacts.items() for name in names}


def check_names(directory: Path, files: dict[str, Path]) -> None:
    parents = {path.parent for path in files.values() if path.parent != Path(".")}
    wanted = {path.as_posix() for path in (*files.values(), *parents)}
    same_names({path.relative_to(directory).as_posix() for path in directory.rglob("*")}, wanted)
    for path in parents:
        if (directory / path).is_symlink() or not (directory / path).is_dir():
            raise ValueError(f"expected an artifact directory at {path}")
    for path in files.values():
        if (directory / path).is_symlink() or not (directory / path).is_file():
            raise ValueError(f"expected a regular asset file at {path}")


def check_archive(archive: Path) -> None:
    binary = "ck-account.exe" if archive.name.startswith("ck-account-windows-") else "ck-account"
    expected = ["THIRD-PARTY-NOTICES.md", binary]
    with ZipFile(archive) as zip_file:
        # A list comparison also rejects duplicate entries that an extractor might overwrite.
        if sorted(zip_file.namelist()) != expected:
            raise ValueError(f"{archive.name} must contain exactly {', '.join(expected)}")


def check_files(directory: Path, files: dict[str, Path]) -> dict[str, str]:
    """Verify the inventory and checksummed assets, and return all file digests."""
    check_names(directory, files)
    digests = {name: sha256(directory / path) for name, path in files.items()}
    for sidecar in (name for name in files if name.endswith(".sha256")):
        name = sidecar[:-len(".sha256")]
        # Windows runners may write " *" before the name and a carriage return after it.
        line = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]" + re.escape(name) + r"\r?\n?",
                            (directory / files[sidecar]).read_bytes().decode("utf-8", "replace"))
        if line is None:
            raise ValueError(f"{sidecar} must describe {name}")
        if line.group(1).lower() != digests[name]:
            raise ValueError(f"{name} doesn't match its checksum file")
        if name.endswith(".zip"):
            check_archive(directory / files[name])
    return digests


def summarize(title: str, digests: dict[str, str]) -> None:
    rows = "".join(f"| `{name}` | `{digest}` |\n" for name, digest in sorted(digests.items()))
    summary = f"### {title}\n\n| File | SHA-256 |\n| --- | --- |\n{rows}"
    print(summary)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
        output.write(summary)


def download_artifacts(run_id: str, directory: str, *artifacts: str) -> None:
    # gh gives each artifact its own folder when downloading several or all of them.
    names = [argument for name in artifacts for argument in ("--name", name)]
    gh("run", "download", run_id, "--repo", os.environ["GITHUB_REPOSITORY"], "--dir", directory, *names)


def fetch(upload: Path) -> None:
    run_id = os.environ["TESTED_RUN"]
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    files = asset_paths(needed, grouped=True)
    causes = source_bytes()
    with tempfile.TemporaryDirectory() as temporary:
        # Download all artifacts so an unexpected one can't disappear during flattening.
        download_artifacts(run_id, temporary)
        digests = check_files(Path(temporary), files)
        check_causes(Path(temporary) / files[CAUSES], causes)
        upload.mkdir()
        for name, path in files.items():
            shutil.copyfile(Path(temporary) / path, upload / name)
    summarize(f"Packages of tested run {run_id}", digests)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"sha256={json.dumps(digests)}\n")


def verify_platform(directory: Path) -> None:
    check_files(directory, {name: Path(name) for name in platform_assets(os.environ["PLATFORM"])})


def verification_paths() -> dict[str, Path]:
    needed = expected_artifacts(os.environ["ASSET_MATRIX"])
    return asset_paths(needed, grouped=os.environ["GROUPED_ARTIFACTS"] == "true")


def verify(directory: Path) -> None:
    files = verification_paths()
    check_files(directory, files)
    check_causes(directory / files[CAUSES], source_bytes())
    core = os.environ["REQUIRES_CORE"]
    try:
        manifest = json.loads((directory / files[MANIFEST]).read_bytes())
    except ValueError:
        manifest = None
    if not isinstance(manifest, dict) or manifest.get("requires_core") != core:
        raise ValueError(f"{MANIFEST} does not match the minimum core version {core}")


def compare(directory: Path) -> None:
    tested = json.loads(os.environ["TESTED_SHA256"])
    files = verification_paths()
    # An empty or partial list of checksums must not make the comparison pass.
    same_names(set(tested), set(files))
    check_names(directory, files)
    changed = [name for name, digest in sorted(tested.items()) if sha256(directory / files[name]) != digest]
    if changed:
        raise ValueError(f"the draft release holds other bytes than the tested run for {', '.join(changed)}")
    print(f"all {len(tested)} files of the draft release are the tested ones")


def report() -> None:
    summarize("Trial: nothing was created, uploaded or published. A release would have uploaded "
              f"these files of tested run {os.environ['TESTED_RUN']}", json.loads(os.environ["TESTED_SHA256"]))


def main() -> int:
    arguments = sys.argv[1:]
    commands = {"pick": pick, "fetch": fetch, "verify-platform": verify_platform, "verify": verify, "compare": compare}
    if arguments != ["report"] and (len(arguments) != 2 or arguments[0] not in commands):
        print(f"usage: {sys.argv[0]} pick MANIFEST | {'|'.join(list(commands)[1:])} DIRECTORY | report", file=sys.stderr)
        return 2
    try:
        if arguments == ["report"]:
            report()
        else:
            commands[arguments[0]](Path(arguments[1]))
    except subprocess.CalledProcessError as error:
        print(f"REFUSING: gh {' '.join(error.cmd[1:3])} failed; see its message above", file=sys.stderr)
        return 1
    except (OSError, ValueError, BadZipFile) as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
