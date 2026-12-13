COMPOSE_LOCAL = docker compose -f docker-compose.local.yml

.PHONY: build test lint fmt run local-up local-down local-restart local-restart-worker local-logs local-shell createsuperuser

build:
	cargo build --release

# Integration tests need MongoDB (TEST_MONGODB_URI, default 127.0.0.1:27017);
# the Redis queue tests use TEST_REDIS_URL (default redis://127.0.0.1:6379/15).
test:
	cargo test

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

# Web server, worker and scheduler in one process.
run:
	cargo run -- all

local-up:
	$(COMPOSE_LOCAL) up -d --build

local-down:
	$(COMPOSE_LOCAL) down

local-restart:
	$(COMPOSE_LOCAL) restart

local-restart-worker:
	$(COMPOSE_LOCAL) restart worker beat

local-logs:
	$(COMPOSE_LOCAL) logs -f

local-shell:
	$(COMPOSE_LOCAL) exec -it backend sh

createsuperuser:
	$(COMPOSE_LOCAL) exec -it backend chitragupta createsuperuser
