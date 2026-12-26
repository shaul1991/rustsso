#!/usr/bin/env bash
# Dumps the rustsso database of the compose stack.
#
#   deploy/backup.sh [directory]        # default: deploy/backups
#
# Writes, readable by their owner only:
#   rustsso-<UTC time>.dump         pg_dump -Fc of the whole database
#   rustsso-<UTC time>.counts       rows per table, in the snapshot the dump was taken in
#   rustsso-<UTC time>.globals.sql  the roles and their memberships, without passwords
#
# The dump is taken as the bootstrap superuser over the socket inside the database
# container: the tables are under forced row-level security, which no other role may dump
# through, and no password is needed or passed anywhere.
#
# BACKUP_ENCRYPT_CMD, if set, is a command that reads the dump on standard input and writes
# it encrypted to standard output, e.g. `age -r age1...` or `gpg --encrypt -r KEYID`. The
# dump is then kept only as rustsso-<UTC time>.dump.enc: the plain dump stays in a private
# temporary directory ($TMPDIR, which needs room for it) and is removed as soon as the
# command ends. If the command fails, nothing is written to the backup directory.
set -euo pipefail
umask 077

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${RUSTSSO_ENV_FILE:-$DIR/.env.auth}
export COMPOSE_FILE=${COMPOSE_FILE:-$DIR/docker-compose.auth.yml}
OUT=${1:-$DIR/backups}

in_postgres() {
    docker compose --env-file "$ENV_FILE" exec -T rustsso-postgres "$@"
}

mkdir -p "$OUT"
name=rustsso-$(date -u +%Y%m%dT%H%M%SZ)
# Everything is made in a private directory outside $OUT, and only finished files are moved
# in: whatever stops this script, $OUT holds either a whole backup or nothing of this run,
# and never a dump that was meant to be encrypted.
work=$(mktemp -d "${TMPDIR:-/tmp}/rustsso-backup.XXXXXX")
counts_in_container=/tmp/$name.$$.counts
published=()
finished=
cleanup() {
    rm -rf "$work"
    rm -f "$OUT/.$name".*.partial
    [[ -n $finished || ${#published[@]} -eq 0 ]] || rm -f "${published[@]}"
    in_postgres rm -f "$counts_in_container" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# publish <file in $work>: into $OUT under the same name, complete or not at all.
publish() {
    cp "$work/$1" "$OUT/.$1.partial"
    mv "$OUT/.$1.partial" "$OUT/$1"
    published+=("$OUT/$1")
}

# One transaction holds the snapshot: the counts are read in it and pg_dump is told to use
# it, so the two describe the same instant whatever is written meanwhile.
{
    cat <<SQL
BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY;
SELECT pg_export_snapshot() AS snapshot \gset
\setenv SNAPSHOT :snapshot
\o $counts_in_container
SQL
    cat "$DIR/table-counts.sql"
    cat <<'SQL'
\o
\! pg_dump -U postgres -d rustsso -Fc --snapshot="$SNAPSHOT"
\if :SHELL_ERROR
    DO $$ BEGIN RAISE EXCEPTION 'pg_dump failed'; END $$;
\endif
COMMIT;
SQL
} | in_postgres sh -c 'umask 077; exec psql -X -q -At -v ON_ERROR_STOP=1 -U postgres -d rustsso -f -' \
    >"$work/$name.dump"
in_postgres cat "$counts_in_container" >"$work/$name.counts"
in_postgres pg_dumpall -U postgres --globals-only --no-role-passwords |
    grep -v '^CREATE ROLE postgres;$' >"$work/$name.globals.sql"

# A dump whose table of contents cannot be read back is not a backup.
entries=$(in_postgres pg_restore --list <"$work/$name.dump" | grep -c ' TABLE DATA ' || true)
tables=$(wc -l <"$work/$name.counts")
[[ $entries -gt 0 && $entries -eq $tables ]] || {
    echo "backup: the dump lists $entries tables, the database has $tables" >&2
    exit 1
}

dump=$name.dump
if [[ -n ${BACKUP_ENCRYPT_CMD:-} ]]; then
    dump=$name.dump.enc
    bash -c "$BACKUP_ENCRYPT_CMD" <"$work/$name.dump" >"$work/$dump" || {
        echo "backup: BACKUP_ENCRYPT_CMD failed; nothing was written to $OUT" >&2
        exit 1
    }
    rm -f "$work/$name.dump"
    [[ -s $work/$dump ]] || { echo "backup: encryption wrote nothing" >&2; exit 1; }
fi
# The dump last: where there is one, its two companions are already there.
publish "$name.counts"
publish "$name.globals.sql"
publish "$dump"
finished=1
echo "$OUT/$dump"
