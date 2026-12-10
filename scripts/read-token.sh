#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# read-token.sh — mint a read token (DEPLOYMENT.md, "Read tokens"): what a script
# or an agent reads failures, builds and job logs with. The token is shown once
# and kept nowhere: with --out it goes into FILE (mode 600, replaced only when
# minting worked), otherwise alone on stdout.
#
#   scripts/read-token.sh NAME [--days N] [--communities a,b] [--out FILE]
#
# NAME is who the token is for; N is 1 to 90 (default 90); without --communities
# the token reads every community, as an overall admin does.

set -uo pipefail
usage() { echo "usage: $0 NAME [--days N] [--communities a,b] [--out FILE]" >&2; exit 2; }
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1

NAME="" DAYS=90 COMMUNITIES="*" OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --days)        [[ $# -ge 2 ]] || usage; DAYS="$2"; shift 2 ;;
    --communities) [[ $# -ge 2 ]] || usage; COMMUNITIES="$2"; shift 2 ;;
    --out)         [[ $# -ge 2 ]] || usage; OUT="$2"; shift 2 ;;
    -*)            usage ;;
    *)             [[ -z "$NAME" ]] || usage; NAME="$1"; shift ;;
  esac
done
[[ -n "$NAME" && "$DAYS" =~ ^[0-9]+$ ]] || usage
[[ -z "$OUT" || "$OUT" == /* ]] || OUT="$PWD/$OUT"     # as the caller meant it
cd "$DIR" || exit 1

# The values go in as arguments, not into the program's text.
TOKEN="$(docker compose exec -T bits-console-backend python3 - \
    "$NAME" "$DAYS" "$COMMUNITIES" "${SUDO_USER:-${USER:-unknown}}" <<'PY'
import sys
from console_backend import config
from console_backend.orch import db, read_tokens

name, days, communities, by = sys.argv[1:5]
settings = config.Settings()
try:
    conn = db.connect(settings.orch_db, create=False)
    token, payload = read_tokens.mint(conn, settings, name, communities.split(","),
                                      int(days), by)
except Exception as e:
    sys.exit("read-token: %s" % e)
print("for %s, communities %s, %d days (id %s)"
      % (name, communities, int(days), payload.get("jti")), file=sys.stderr)
print(token)
PY
)" || exit 1
[[ "$TOKEN" == bitsread.* ]] || { echo "read-token: no token came back" >&2; exit 1; }

if [[ -z "$OUT" ]]; then
  printf '%s\n' "$TOKEN"
else
  TMP="$OUT.$$.tmp"
  ( umask 077; printf '%s\n' "$TOKEN" > "$TMP" ) && mv "$TMP" "$OUT" \
    || { rm -f "$TMP"; echo "read-token: cannot write $OUT" >&2; exit 1; }
  echo "written to $OUT" >&2
fi
