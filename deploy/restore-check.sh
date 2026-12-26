#!/usr/bin/env bash
# Proves that a backup restores: loads it into a throwaway PostgreSQL 16 and compares the
# rows of every table with the .counts file written next to it.
#
#   deploy/restore-check.sh deploy/backups/rustsso-<UTC time>.dump[.enc]
#
# Needs the .counts and .globals.sql files backup.sh wrote beside the dump. For a .dump.enc,
# BACKUP_DECRYPT_CMD must read it on standard input and write the dump to standard output,
# e.g. `age -d -i key.txt` or `gpg --decrypt`.
#
# The container has no network and no volume, and is removed whatever happens. It touches
# nothing of the running stack. Exits 0 only if every count matches.
set -euo pipefail
umask 077

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dump=${1:?usage: restore-check.sh <backup .dump or .dump.enc>}
base=${dump%.enc}
base=${base%.dump}
for file in "$dump" "$base.counts" "$base.globals.sql"; do
    [[ -f $file ]] || { echo "restore-check: $file not found" >&2; exit 1; }
done

[[ $dump != *.enc || -n ${BACKUP_DECRYPT_CMD:-} ]] || {
    echo "restore-check: set BACKUP_DECRYPT_CMD to read a .dump.enc" >&2
    exit 1
}

name=rustsso-restore-check-$$
trap 'docker rm -f -v "$name" >/dev/null 2>&1 || true' EXIT

# `trust` with no network: only `docker exec` on this host reaches the server.
docker run -d --name "$name" --network none --tmpfs /var/lib/postgresql/data \
    -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16-alpine >/dev/null
# The image starts a socket-only server first; the real one is the one that listens on TCP.
for _ in $(seq 60); do
    docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres && break
    sleep 1
done
docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres

sql() {
    docker exec -i "$name" psql -X -q -At -v ON_ERROR_STOP=1 -U postgres "$@"
}
sql -d postgres -f - <"$base.globals.sql"
sql -d postgres -c 'CREATE DATABASE rustsso OWNER rustsso_owner'
if [[ $dump == *.enc ]]; then
    bash -c "$BACKUP_DECRYPT_CMD" <"$dump"
else
    cat "$dump"
fi | docker exec -i "$name" pg_restore -U postgres -d rustsso --exit-on-error --single-transaction

if sql -d rustsso -f - <"$DIR/table-counts.sql" | diff "$base.counts" - >&2; then
    echo "ok: $(wc -l <"$base.counts" | tr -d ' ') tables restored with the recorded row counts"
else
    echo "restore-check: restored row counts differ from $base.counts (above: recorded < > restored)" >&2
    exit 1
fi
