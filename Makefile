GITLEAKS_VERSION ?= 8.30.1

.PHONY: build test test-short speed update-rules release release-snapshot

build:
	go build -o bin/tagmark ./cmd/tagmark

# Everything, including the 1,000-session speed test (writes ~500 MB to a temp folder).
test:
	go test ./...

test-short:
	go test -short ./...

speed:
	go test -run TestScanSpeed -v ./internal/scan

# Local signed & notarized release from macOS (run from the public tagmark repo
# at a tagged commit):
#   GITHUB_TOKEN=$$(gh auth token) HOMEBREW_TAP_TOKEN=$$(gh auth token) \
#   MACOS_SIGN_IDENTITY="Developer ID Application: ..." \
#   MACOS_NOTARY_PROFILE="..." make release
release:
	@command -v goreleaser >/dev/null 2>&1 || { echo "install goreleaser first: brew install goreleaser"; exit 1; }
	goreleaser release --clean

release-snapshot:
	@command -v goreleaser >/dev/null 2>&1 || { echo "install goreleaser first: brew install goreleaser"; exit 1; }
	goreleaser release --snapshot --clean

# Re-vendor the Gitleaks rules at a pinned tag, without generic-api-key.
# Needs the network; development only. Update UpstreamVersion in
# internal/rules/rules.go to match.
update-rules:
	scripts/update-rules.sh $(GITLEAKS_VERSION)
