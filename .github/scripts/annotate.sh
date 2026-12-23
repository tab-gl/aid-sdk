#!/usr/bin/env bash
# Runs a command and, when it fails, repeats the end of its output as an error
# annotation, so that the cause is readable from the check without the full log.
#
#   .github/scripts/annotate.sh "Title" command args...
set -uo pipefail
title=$1
shift
log=$(mktemp)
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
  message=$(sed 's/\x1b\[[0-9;]*m//g' "$log" | tail -n 60 | tail -c 6000)
  message=${message//'%'/'%25'}
  message=${message//$'\r'/}
  message=${message//$'\n'/'%0A'}
  echo "::error title=$title::$message"
fi
exit "$status"
