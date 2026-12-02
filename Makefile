.PHONY: help spec-sync vet test test-race test-shell build validate

help:
	@echo "WaveTun (wave-tun) Makefile facade:"
	@echo "  make spec-sync   Sync published Axiloom knowledge specs into .spec/ and commit"
	@echo "  make vet         Run go vet across all Go packages"
	@echo "  make test        Run Go unit tests without cache (-count=1)"
	@echo "  make test-race   Run race-enabled Go conformance suite (-race -count=1)"
	@echo "  make test-shell  Run setup linkage and vpn-config skill regression tests"
	@echo "  make build       Build canonical wave-tun binary into /tmp/wave-tun-build"
	@echo "  make validate    Validate WaveTun Axiloom graph strictly (0/0)"

spec-sync:
	axiloom spec sync --commit

vet:
	go vet ./...

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

test-shell:
	bash scripts/tests/setup-openconnect-linkage-test.sh
	bash scripts/tests/vpn-config-skill-test.sh

build:
	@mkdir -p /tmp/wave-tun-build
	go build -o /tmp/wave-tun-build/wave-tun ./desktop/cmd/wave-tun

validate:
	axiloom validate --strict
