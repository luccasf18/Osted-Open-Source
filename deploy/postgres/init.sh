#!/bin/sh
# Creates the limited runtime role. Runs once, on first database start.
# The application connects as osted_app: it cannot change schema and cannot
# UPDATE/DELETE the audit log (grants are applied by migration 001).
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<EOSQL
CREATE ROLE osted_app LOGIN PASSWORD '${OSTED_APP_DB_PASSWORD}';
REVOKE ALL ON DATABASE ${POSTGRES_DB} FROM PUBLIC;
GRANT CONNECT ON DATABASE ${POSTGRES_DB} TO osted_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
EOSQL
