## Schild Gateway (`schild`, MVP-02, MVP-09 server side) and Schild Agent
## (`schild-agent`, MVP-11), both built from gateway/. Targets are prefixed
## "gateway-"; the root Makefile includes this file.
## gateway-test runs vet (dev and release tags) and all tests, those of whole gateways
## split across APP_TEST_PROCS processes; gateway-unit is the fast loop.

# Default fixture (set in the root Makefile); dbip downloads DB-IP Lite at build time (stage 3).
GATEWAY_GEO ?= fixture
# Use a local docker-driver builder so the image lands in the local image
# store (e.g. GATEWAY_BUILDER=desktop-linux when the default buildx builder is
# a remote or docker-container builder). Empty: docker's default.
GATEWAY_BUILDER ?= $(BUILDX_BUILDER) ## docker buildx builder for gateway-image (empty: docker's default)

.PHONY: gateway-smoke gateway-tarball gateway-deb gateway-pkgtest gateway-geo-pin
.PHONY: gateway-unit gateway-test gateway-race gateway-bench gateway-coraza gateway-run gateway-image gateway-agent gateway-agent-deps gateway-bot-snapshot bot-snapshot gateway-crowdsec-snapshot crowdsec-snapshot

# The packages whose tests run whole gateways: the folder test of internal/core and of a feature. The
# list comes from the folders, so a new one is picked up automatically. Their tests wait for real time and most
# of them cannot run in parallel inside one process (issue #57). So the tests of a package run as
# APP_TEST_PROCS processes side by side, from one test binary (internal/tools/splittest). The default fits the
# four cores of a hosted runner. `go test ./internal/core/test` works as well and runs them in one process.
WHOLE_GATEWAY = $$(ls -d ./internal/core/test ./internal/feature/*/test)
NOT_WHOLE_GATEWAY = grep -vE '/internal/(core|feature/[^/]+)/test$$'
APP_TEST_PROCS ?= 4 ## processes that run the tests of one whole-gateway package in parallel (splittest)
# The parallel tests of such a package run in processes of at most this many tests, one process after the
# other: a test process keeps memory of every test it ran (11 GiB for 112 under the race detector).
APP_TEST_BATCH ?= 32 ## tests per parallel whole-gateway process before the next process starts
# The limit of each run of splittest (the parallel or the sequential tests of one package), from its first test
# (the build does not count). It is well below the one of the CI jobs, so a test that hangs ends with its
# stacks in the log and not with a cancelled job.
APP_TEST_TIMEOUT ?= 15m ## limit of each whole-gateway run (parallel and sequential, per package)
# go test of the module, to run inside gateway/. $(1): the flags of go test.
#   1. The parallel tests that run whole gateways run at the same time as the other packages, one package
#      after the other.
#   2. The sequential ones run when both ended. Among them are the tests that measure (a count in a window of
#      real time, an upper bound): they fail when other packages take the CPU.
# splittest writes a line for every test that starts and ends, at once, so the log shows what ran when a job
# is cancelled, and the output of a test that failed in one piece. Every part runs to its end, also when one
# fails: the shell of make stops at the first command that fails (-e), so the status of a command that may
# fail is taken with && and ||, never with $$? on the next line. GO_TEST_TIMEOUT is the limit of every other
# package, APP_TEST_TIMEOUT the one of each run of splittest.
APP_SPLITTEST = $(GO) run ./internal/tools/splittest -procs $(APP_TEST_PROCS) -batch $(APP_TEST_BATCH) $(1) -timeout $(APP_TEST_TIMEOUT)
# $(1): the flags of go test, $(2): parallel or sequential. Names every package that failed.
WHOLE_GATEWAY_TEST = { failed=; for p in $(WHOLE_GATEWAY); do $(call APP_SPLITTEST,$(1)) -pkg $$p -only $(2) || failed="$$failed $$p"; done; \
	[ -z "$$failed" ] || { echo "gateway: $(2) tests FAILED in$$failed, see the lines of splittest above"; false; }; }
GATEWAY_GO_TEST = { $(call WHOLE_GATEWAY_TEST,$(1),parallel) & apppid=$$!; \
	$(GO) test -timeout $(GO_TEST_TIMEOUT) $(1) $$($(GO) list ./... | $(NOT_WHOLE_GATEWAY)) && others=0 || others=$$?; \
	wait $$apppid && par=0 || par=$$?; \
	$(call WHOLE_GATEWAY_TEST,$(1),sequential) && seq=0 || seq=$$?; \
	[ $$others = 0 ] || echo "gateway: a package that runs no whole gateway FAILED (status $$others), see go test above"; \
	[ $$others = 0 ] && [ $$par = 0 ] && [ $$seq = 0 ]; }

# Fast developer feedback: unit tests of every internal package except those that run whole gateways, in short
# mode (load and performance tests skip themselves). The packages come from `go list`, so new internal
# packages are picked up automatically.
gateway-unit: ## fast unit tests: go test -short on ./internal/... without the whole-gateway tests (< 15 s)
	cd gateway && $(GO) test -timeout $(GO_TEST_TIMEOUT) $(GO_TEST_FLAGS) $$($(GO) list ./internal/... | $(NOT_WHOLE_GATEWAY))

gateway-test: ## go vet (dev and release tags) + the full gateway test suite
	cd gateway && $(GO) vet ./... && $(GO) vet -tags release ./... && $(call GATEWAY_GO_TEST,$(GO_TEST_FLAGS)) && $(GO) test -timeout $(GO_TEST_TIMEOUT) $(GO_TEST_FLAGS) -tags release ./internal/core ./internal/core/test

gateway-race: ## tests with the race detector (needs cgo; short mode like make test)
	# 25 minutes for a package (GO_TEST_TIMEOUT) and 15 for a run of splittest (APP_TEST_TIMEOUT) stay below
	# the limit of the CI job (go-race, 30 minutes).
	cd gateway && export CGO_ENABLED=1 && $(call GATEWAY_GO_TEST,-race $(GO_TEST_FLAGS))

gateway-bench: ## B01-style overhead benchmarks (gate, WAF, full Caddy path)
	cd gateway && $(GO) test -run '^$$' -bench . -benchtime 3s ./internal/feature/hot_path/impl/request_path ./internal/feature/waf/impl/engine ./internal/core/caddymodule

gateway-coraza: ## Coraza conformance of all valid SecLang vectors
	cd gateway && $(GO) test -count=1 -run 'TestCoraza|TestCRSLoadsAndScores|TestArgumentsLimit' -v ./internal/feature/waf/impl/engine

GATEWAY_DEV_DIR := /tmp/schild-dev
gateway-run: ## run schild locally (proxy :8080 -> 127.0.0.1:8081, dashboard 127.0.0.1:8788), test profile
	mkdir -p $(GATEWAY_DEV_DIR)/geo $(GATEWAY_DEV_DIR)/rules.d
	mkdir -p -m 700 $(GATEWAY_DEV_DIR)/data
	cp gateway/deploy/rules.d/*.conf $(GATEWAY_DEV_DIR)/rules.d/
	cd gateway && $(GO) run ./cmd/schild geo-fixture -out $(GATEWAY_DEV_DIR)/geo/geo.mmdb
	cd gateway && $(GO) run ./cmd/schild adapt --config deploy/dev.schild.yaml > $(GATEWAY_DEV_DIR)/adapted.json
	python3 -c 'import json, sys; cfg, modules = (json.load(open(p)) for p in sys.argv[1:]); cfg["apps"]["schild"]["modules"].update(modules); print(json.dumps(cfg))' $(GATEWAY_DEV_DIR)/adapted.json gateway/deploy/dev.modules.json > $(GATEWAY_DEV_DIR)/caddy.json
	cd gateway && SCHILD_LOG_FORMAT=text $(GO) run ./cmd/schild run --config $(GATEWAY_DEV_DIR)/caddy.json

gateway-agent: ## bin/schild-agent only (GOOS/GOARCH as usual, e.g. GOOS=linux GOARCH=arm64)
	@mkdir -p $(BIN_DIR)
	cd gateway && $(GO) build -trimpath $(if $(TAGS),-tags $(TAGS)) -ldflags "-s -w" -o ../$(BIN_DIR)/schild-agent ./cmd/schild-agent
	@ls -l $(BIN_DIR)/schild-agent

gateway-bot-snapshot bot-snapshot: ## rebuild internal/feature/bots/impl/catalogue.json (MVP-22) from the network (ai.robots.txt, bot ranges)
	cd gateway && $(GO) run ./internal/feature/bots/gen -out internal/feature/bots/impl/catalogue.json

gateway-crowdsec-snapshot crowdsec-snapshot: ## rebuild internal/feature/waf_crowdsec/snapshot.json (MVP-26) from the public CrowdSec Hub (network)
	cd gateway && $(GO) run ./internal/feature/waf_crowdsec/gen -out internal/feature/waf_crowdsec/snapshot.json

gateway-agent-deps: ## prove schild-agent links no Caddy, Coraza, WAF or dashboard (TestNoProxyDependencies)
	cd gateway && $(GO) test -count=1 -run TestNoProxyDependencies -v ./cmd/schild-agent

gateway-image: ## docker build of schild:$(TAG), a dev build (test keys/profile allowed, never published); GATEWAY_GEO=dbip|fixture, TAGS=release, AGENT=1 adds schild-agent
	$(DOCKER) build $(if $(GATEWAY_BUILDER),--builder $(GATEWAY_BUILDER)) -f gateway/Dockerfile --build-arg GEO=$(GATEWAY_GEO) --build-arg VERSION=$(VERSION) --build-arg TAGS=$(TAGS) $(if $(AGENT),--build-arg AGENT=$(AGENT)) -t schild:$(TAG) .

gateway-smoke: ## the quickstart (deploy/quickstart) against schild:$(TAG): hardened start, health, dashboard on 127.0.0.1:8788
	SMOKE_TMPDIR=$${SMOKE_TMPDIR:-$(CURDIR)/$(BIN_DIR)} gateway/deploy/release/smoke.sh schild:$(TAG)

gateway-tarball: ## the release tarball of the builder's platform into bin/ (as the release workflow builds it)
	$(if $(GATEWAY_BUILDER),BUILDX_BUILDER=$(GATEWAY_BUILDER) )gateway/deploy/release/tarball.sh $(VERSION) $$($(DOCKER) version -f '{{.Server.Arch}}') $(BIN_DIR) --build-arg GEO=$(GATEWAY_GEO)

gateway-deb: ## the Debian package of that tarball into bin/ (needs make gateway-tarball first)
	arch=$$($(DOCKER) version -f '{{.Server.Arch}}'); gateway/deploy/release/deb.sh $(VERSION) $$arch $(BIN_DIR)/schild_$(VERSION)_linux_$$arch.tar.gz $(BIN_DIR)

gateway-pkgtest: ## package, apt repo (TEST ONLY key) and installer in Debian 12/13 and Ubuntu 22.04/24.04 containers
	arch=$$($(DOCKER) version -f '{{.Server.Arch}}'); PKGTEST_TMPDIR=$${PKGTEST_TMPDIR:-$(CURDIR)/$(BIN_DIR)} gateway/deploy/release/pkgtest.sh $(BIN_DIR)/schild_$(VERSION)_linux_$$arch.tar.gz

GEO_MONTH ?= ## YYYY-MM for gateway-geo-pin (DB-IP Lite release month)
gateway-geo-pin: ## print the sha256 of DB-IP Lite GEO_MONTH=YYYY-MM for the pins in gateway/Dockerfile
	@if [ -z "$(GEO_MONTH)" ]; then echo "gateway-geo-pin: set GEO_MONTH=YYYY-MM"; exit 1; fi
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	for k in country asn; do \
	  curl -fsSL -o "$$tmp/$$k.mmdb.gz" "https://download.db-ip.com/free/dbip-$$k-lite-$(GEO_MONTH).mmdb.gz" && gunzip "$$tmp/$$k.mmdb.gz" || exit 1; \
	done; \
	echo "ARG GEO_MONTH=$(GEO_MONTH)"; \
	echo "ARG GEO_COUNTRY_SHA256=$$(shasum -a 256 "$$tmp/country.mmdb" | cut -d' ' -f1)"; \
	echo "ARG GEO_ASN_SHA256=$$(shasum -a 256 "$$tmp/asn.mmdb" | cut -d' ' -f1)"

TEST_TARGETS += gateway-test
