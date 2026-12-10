#!/usr/bin/env bash
# Prints "true" when every changed path is under docs/ or ai/ or is a *.md
# file, else "false". Paths come from `git diff` between the two revisions
# given as arguments, or one per line on stdin when no arguments are given.
# An empty list or a failing diff prints "false": an unknown diff must never
# skip the smokes. --no-renames lists both sides of a rename, so moving a code
# file into docs/ is still seen as a change to the code path.
set -euo pipefail

if [ "$#" -eq 2 ]; then
  paths=$(git diff --no-renames --name-only "$1" "$2") || {
    echo false
    exit 0
  }
else
  paths=$(cat)
fi

seen=0
while IFS= read -r path; do
  [ -n "$path" ] || continue
  seen=1
  case "$path" in
    docs/* | ai/* | *.md) ;;
    *)
      echo false
      exit 0
      ;;
  esac
done <<<"$paths"
if [ "$seen" -eq 1 ]; then echo true; else echo false; fi
