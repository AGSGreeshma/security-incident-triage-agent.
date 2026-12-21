#!/bin/bash
# Creates the side databases the stack needs beyond POSTGRES_DB.
#   langfuse  - trace/observability store
#   litellm   - gateway key + spend tracking
# Runs once, on first initialization of the data volume.
set -euo pipefail

for db in langfuse litellm; do
  echo "creating database ${db}"
  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" <<-SQL
    SELECT 'CREATE DATABASE ${db}'
    WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${db}')\gexec
    GRANT ALL PRIVILEGES ON DATABASE ${db} TO ${POSTGRES_USER};
SQL
done
