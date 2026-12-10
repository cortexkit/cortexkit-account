#!/usr/bin/env bash
# Check the tracked files, not just the ignore rules: a private file could
# already be in the index or be unignored by a stray rule.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

for path in .cortexkit/{internal-docs,scripts}/control; do
  if ! git check-ignore -q --no-index "$path"; then
    echo "Cannot verify layout: $path must be ignored" >&2
    exit 2
  fi
done
for path in .cortexkit/{skills,rules}/control; do
  git check-ignore -q --no-index "$path"
  if [ "$?" -ne 1 ]; then
    echo "Cannot verify layout: $path must not be ignored" >&2
    exit 2
  fi
done

if ! tracked=$(git ls-files -- .cortexkit); then
  echo 'Cannot verify layout: git ls-files failed' >&2
  exit 2
fi

status=0
while IFS= read -r path; do
  # Git may quote paths with unusual characters; the directory prefix is unchanged.
  case ${path#\"} in
    ''|.cortexkit/release-notes/*|.cortexkit/skills/*|.cortexkit/rules/*|.cortexkit/WORKER.md) continue ;;
  esac
  if [[ $path =~ ^\.cortexkit/[a-z0-9-]+\.jsonc$ ]]; then
    continue
  fi
  printf 'Disallowed tracked path: %s\n' "$path" >&2
  status=1
done <<< "$tracked"

if [ "$status" -eq 0 ]; then
  echo 'No disallowed files are tracked under .cortexkit/'
fi
exit "$status"
