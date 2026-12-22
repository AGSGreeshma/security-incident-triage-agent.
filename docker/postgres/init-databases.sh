#!/bin/bash
# Creates the side databases the stack needs beyond POSTGRES_DB.
#   langfuse     - trace/observability store
#   litellm      - gateway key + spend tracking
#   triage_test  - target for the pytest `postgres` marker
#
# triage_test exists because the audit log is append-only by design: a test
# run against the main database writes entries that can never be removed, and
# a few hundred INC-pgtest rows in the real chain make it unreadable. The
# tests migrate it themselves on first use.
#
# Runs once, on first initialization of the data volume.
set -euo pipefail

for db in langfuse litellm triage_test; do
  echo "creating database ${db}"
  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" <<-SQL
    SELECT 'CREATE DATABASE ${db}'
    WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${db}')\gexec
    GRANT ALL PRIVILEGES ON DATABASE ${db} TO ${POSTGRES_USER};
SQL
done
