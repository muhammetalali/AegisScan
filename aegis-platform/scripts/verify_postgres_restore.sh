#!/bin/sh
set -eu

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:=5432}"
: "${PGUSER:?PGUSER is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"

backup="${1:?usage: verify_postgres_restore.sh BACKUP.dump}"
restore_db="aegis_restore_verify_$(date -u +%Y%m%d%H%M%S)_$$"
stage=validate_backup
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    printf 'RESTORE_VERIFICATION=FAIL stage=%s\n' "$stage" >&2
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
      printf '::error::Restore verification failed at stage=%s\n' "$stage" >&2
    fi
    if [ "$stage" = "create_database" ]; then
      psql --tuples-only --no-align --set ON_ERROR_STOP=1 \
        --command="SELECT 'role=' || current_user || ' superuser=' || rolsuper || ' createdb=' || rolcreatedb FROM pg_roles WHERE rolname = current_user" \
        >&2 || true
    fi
  fi
  dropdb --if-exists "$restore_db" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

case "$restore_db" in (*[!a-zA-Z0-9_]*) echo 'unsafe restore database name' >&2; exit 2;; esac
test -f "$backup"
test -f "${backup}.sha256"
(cd "$(dirname "$backup")" && sha256sum -c "$(basename "$backup").sha256")

stage=create_database
createdb "$restore_db"
stage=pg_restore
pg_restore --exit-on-error --no-owner --no-acl --dbname="$restore_db" "$backup"

stage=required_tables
required="${AEGIS_RESTORE_REQUIRED_TABLES:-django_migrations,users_user}"
old_ifs="$IFS"; IFS=','
for table in $required; do
  IFS="$old_ifs"
  case "$table" in (*[!a-zA-Z0-9_]*) echo "unsafe required table: $table" >&2; exit 2;; esac
  exists="$(psql --dbname="$restore_db" --tuples-only --no-align --command="SELECT to_regclass('public.$table') IS NOT NULL")"
  test "$exists" = "t" || { echo "required restored table is missing: $table" >&2; exit 1; }
  IFS=','
done
IFS="$old_ifs"

if [ -n "${AEGIS_RESTORE_ASSERTION_SQL:-}" ]; then
  stage=authoritative_record
  : "${AEGIS_RESTORE_ASSERTION_EXPECTED:?AEGIS_RESTORE_ASSERTION_EXPECTED is required when assertion SQL is set}"
  actual="$(psql --dbname="$restore_db" --tuples-only --no-align --set ON_ERROR_STOP=1 --command="$AEGIS_RESTORE_ASSERTION_SQL")"
  test "$actual" = "$AEGIS_RESTORE_ASSERTION_EXPECTED" || {
    echo "restored authoritative-record assertion failed" >&2
    exit 1
  }
fi

stage=complete
printf 'RESTORE_VERIFICATION=PASS database=%s\n' "$restore_db"
