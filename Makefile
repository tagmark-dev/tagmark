GITLEAKS_VERSION ?= 8.30.1

.PHONY: build test test-short speed update-rules

build:
	go build -o bin/tagmark ./cmd/tagmark

# Everything, including the 1,000-session speed test (writes ~500 MB to a temp folder).
test:
	go test ./...

test-short:
	go test -short ./...

speed:
	go test -run TestScanSpeed -v ./internal/scan

# Re-vendor the Gitleaks rules at a pinned tag, without generic-api-key.
# Needs the network; development only. Update UpstreamVersion in
# internal/rules/rules.go to match.
update-rules:
	scripts/update-rules.sh $(GITLEAKS_VERSION)
