#!/bin/sh
# Operator-only check. Open the database in place so SQLite includes any WAL.
set -eu
if [ "$#" != 1 ] || [ ! -f "$1" ] || [ -L "$1" ]; then
    echo "Usage: sh check-history.sh /absolute/path/to/wirehound.db" >&2
    exit 2
fi
case "$1" in /*) ;; *) echo "Use an absolute path." >&2; exit 2 ;; esac
command -v sqlite3 >/dev/null || { echo "SQLite CLI unavailable. History was not checked." >&2; exit 2; }
# No fixes, checkpoints, or raw row output. Both checks see the same snapshot.
result=$(sqlite3 -init /dev/null -readonly -batch -bail "$1" <<'SQL'
.timeout 5000
PRAGMA query_only=ON;
PRAGMA trusted_schema=OFF;
BEGIN;
SELECT count(*) FROM dashboard_minute;
SELECT count(*) FROM receipt;
SELECT count(*) FROM contribution;
SELECT count(*) FROM pragma_integrity_check WHERE integrity_check <> 'ok';
SELECT count(*) FROM pragma_foreign_key_check;
COMMIT;
SQL
) || { echo "History check incomplete. Stop maintenance." >&2; exit 1; }
printf '%s\n' "$result" | awk '
    !/^[0-9]+$/ {invalid=1}
    NR==1 {minutes=$1}
    END {
        if (invalid || NR!=5 || problems || $1!=0) {
            print "History check failed. Preserve the database and journals. Stop maintenance."
            exit 1
        }
        print "Integrity OK. No broken references. Minute records:",minutes
    }
    NR==4 {problems=$1}
'
