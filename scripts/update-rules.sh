#!/bin/sh
# Vendor the Gitleaks default rules at a pinned tag, without generic-api-key.
#
#   scripts/update-rules.sh 8.30.1            fetch from GitHub
#   scripts/update-rules.sh 8.30.1 FILE       use an already downloaded gitleaks.toml
#
# The generic rule is written to testdata/ only, where one test uses it as a
# control. It is never embedded in the binary. After changing the version,
# update the go:embed path and UpstreamVersion in internal/rules/rules.go.
set -eu

version="${1:?usage: update-rules.sh VERSION [FILE]}"
cd "$(dirname "$0")/.."
src="${2:-}"
tmp=""
if [ -z "$src" ]; then
    tmp="$(mktemp)"
    curl -sSfL -o "$tmp" "https://raw.githubusercontent.com/gitleaks/gitleaks/v${version}/config/gitleaks.toml"
    src="$tmp"
fi

mkdir -p internal/rules/data testdata/rules
python3 - "$src" "internal/rules/data/gitleaks-${version}.toml" "testdata/rules/generic-api-key.toml" "$version" <<'EOF'
import sys
src, kept_path, generic_path, version = sys.argv[1:5]
text = open(src).read()
head, *blocks = text.split("[[rules]]\n")
kept, generic = [], []
for block in blocks:
    (generic if block.startswith('id = "generic-api-key"') else kept).append(block)
if len(generic) != 1:
    sys.exit("expected exactly one generic-api-key rule, found %d" % len(generic))
note = ("# Vendored from Gitleaks v%s (config/gitleaks.toml), MIT License.\n"
        "# See THIRD_PARTY_NOTICES.md. Changed by Tagmark: the generic-api-key rule is removed.\n"
        "# Regenerate with scripts/update-rules.sh; do not edit by hand.\n#\n" % version)
with open(kept_path, "w") as f:
    f.write(note + head + "".join("[[rules]]\n" + b for b in kept))
with open(generic_path, "w") as f:
    f.write("# Test control only: the Gitleaks v%s generic-api-key rule that Tagmark never ships.\n" % version)
    f.write("[[rules]]\n" + generic[0])
print("kept %d rules, removed generic-api-key" % len(kept))
EOF
[ -n "$tmp" ] && rm -f "$tmp"
exit 0
