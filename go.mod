module github.com/go-hypercube/hypercube-authorization

go 1.27.3

require (
	github.com/go-hypercube/go-hypercube v0.0.0-20261230120421-330120d09b00
	github.com/go-hypercube/hypercube-auth v0.4.1-0.20261231073008-85a275b8e439
	github.com/go-hypercube/hypercube-cache-memory v0.2.0
	github.com/go-hypercube/hypercube-mail v0.3.1-0.20261230120640-8539b164dbb9
	github.com/go-hypercube/hypercube-notification v0.3.1-0.20261231072852-78a6998e9179
	github.com/go-hypercube/hypercube-queue-memory v0.0.0-20261003003617-851cf943d034
	github.com/go-hypercube/hypercube-queue-sql v0.0.0
	github.com/go-hypercube/hypercube-ratelimiter-memory v0.1.1-0.20261230120640-5541abbc3ec7
	github.com/go-hypercube/hypercube-sms v0.3.1-0.20261230120641-34a64f44790c
	github.com/go-sql-driver/mysql v1.9.3
	github.com/google/uuid v1.6.0
	github.com/jackc/pgx/v5 v5.13.0
	github.com/mattn/go-sqlite3 v1.14.52
	github.com/stretchr/testify v1.12.1
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc // indirect
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/gabriel-vasile/mimetype v1.4.16 // indirect
	github.com/go-co-op/gocron/v2 v2.22.0 // indirect
	github.com/go-hypercube/hypercube-broadcast v0.2.2-0.20261230120639-c1aa62cfa069 // indirect
	github.com/go-jose/go-jose/v4 v4.1.4 // indirect
	github.com/go-playground/locales v0.14.2 // indirect
	github.com/go-playground/universal-translator v0.18.2 // indirect
	github.com/go-playground/validator/v10 v10.30.6 // indirect
	github.com/gorilla/csrf v1.7.3 // indirect
	github.com/gorilla/schema v1.4.1 // indirect
	github.com/gorilla/securecookie v1.1.2 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/leodido/go-urn v1.5.0 // indirect
	github.com/ngrok/sqlmw v0.0.0-20220520173518-97c9c04efc79 // indirect
	github.com/nicksnyder/go-i18n/v2 v2.7.0 // indirect
	github.com/pelletier/go-toml/v2 v2.4.3 // indirect
	github.com/pquerna/otp v1.5.0 // indirect
	github.com/robfig/cron/v3 v3.0.1 // indirect
	github.com/ugorji/go/codec v1.3.2 // indirect
	github.com/yuin/goldmark v1.8.7 // indirect
	go.mongodb.org/mongo-driver/v2 v2.10.1 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/go-hypercube/go-hypercube => ../go-hypercube

replace github.com/go-hypercube/hypercube-auth => ../hypercube-auth

replace github.com/go-hypercube/hypercube-ratelimiter-memory => ../hypercube-ratelimiter-memory

replace github.com/go-hypercube/hypercube-ratelimiter-sql => ../hypercube-ratelimiter-sql

replace github.com/go-hypercube/hypercube-ratelimiter-redis => ../hypercube-ratelimiter-redis

replace github.com/go-hypercube/hypercube-ratelimiter-valkey => ../hypercube-ratelimiter-valkey

replace github.com/go-hypercube/hypercube-notification => ../hypercube-notification

replace github.com/go-hypercube/hypercube-mail => ../hypercube-mail

replace github.com/go-hypercube/hypercube-sms => ../hypercube-sms

replace github.com/go-hypercube/hypercube-broadcast => ../hypercube-broadcast

replace github.com/go-hypercube/hypercube-queue-sql => ../hypercube-queue-sql

replace github.com/go-hypercube/hypercube-broadcast-memory => ../hypercube-broadcast-memory
