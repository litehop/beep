#!/usr/bin/env bash
# Reads changed file paths (one per line) on stdin; prints "true" when every
# path is under docs/ or ai/ or is a *.md file, else "false". An empty list
# prints "false": an unknown diff must never skip the smokes.
set -euo pipefail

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
done
if [ "$seen" -eq 1 ]; then echo true; else echo false; fi
