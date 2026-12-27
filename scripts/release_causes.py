#!/usr/bin/env python3
"""Stage or probe the causes asset without translating any bytes."""

import hashlib
from pathlib import Path
import subprocess
import sys

CAUSES = "causes-account.json"
CAUSES_CHECKSUM = f"{CAUSES}.sha256"


def source_bytes(revision: str = "HEAD") -> bytes:
    # Read the committed blob, not a possibly modified or newline-converted checkout.
    result = subprocess.run(["git", "cat-file", "blob", f"{revision}:{CAUSES}"],
                            capture_output=True)
    if result.returncode:
        raise ValueError(f"cannot read {CAUSES} from the source revision {revision}")
    return result.stdout


def check_causes(path: Path, expected: bytes) -> None:
    if path.read_bytes() != expected:
        raise ValueError(f"{CAUSES} does not match the source revision byte for byte")


def stage(directory: Path) -> None:
    data = source_bytes()
    directory.mkdir()
    (directory / CAUSES).write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (directory / CAUSES_CHECKSUM).write_bytes(f"{digest}  {CAUSES}\n".encode("ascii"))


def probe(binary: Path, revision: str) -> None:
    expected = source_bytes(revision)
    result = subprocess.run([str(binary.absolute()), "--causes"], stdout=subprocess.PIPE)
    if result.returncode:
        raise ValueError(f"{binary.name} --causes exited with status {result.returncode}")
    if result.stdout != expected:
        raise ValueError(f"{binary.name} --causes does not match {CAUSES} byte for byte")


def main() -> int:
    args = sys.argv[1:]
    try:
        if len(args) == 2 and args[0] == "stage":
            stage(Path(args[1]))
        elif len(args) == 3 and args[0] == "probe":
            probe(Path(args[1]), args[2])
        else:
            print(f"usage: {sys.argv[0]} stage DIRECTORY | probe BINARY REVISION", file=sys.stderr)
            return 2
    except (OSError, ValueError) as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
