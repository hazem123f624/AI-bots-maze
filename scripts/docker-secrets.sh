#!/bin/sh
# Creates the secrets docker-compose.yml expects, without overwriting any.
# The certificate is self-signed and good only for trying the stack on this
# host: replace secrets/tls_cert and secrets/tls_key for anything else.
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets
[ -f secrets/database_password ] || openssl rand -hex 32 >secrets/database_password
[ -f secrets/database_url ] ||
	printf 'postgres://dsf:%s@database:5432/dsf?sslmode=disable\n' "$(cat secrets/database_password)" >secrets/database_url
[ -f secrets/secret_key ] || openssl rand -hex 32 >secrets/secret_key
[ -f secrets/tls_cert ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
	-subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
	-keyout secrets/tls_key -out secrets/tls_cert 2>/dev/null
# The containers run as other users. The directory above stays private to you,
# which is what protects these files on this host.
chmod 700 secrets
chmod 644 secrets/*
echo "secrets/ is ready. Keep secrets/secret_key: alert destinations cannot be read without it."
