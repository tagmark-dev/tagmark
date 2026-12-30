package clientaudit

import (
	"fmt"
	"sort"
	"strings"
)

// DiffSnapshots compares prev (the saved baseline) against curr and returns
// deterministic, severity-ranked findings for high-signal additions and changes.
func DiffSnapshots(prev, curr *Snapshot, firstParty []string) []Finding {
	if prev == nil || curr == nil {
		return nil
	}
	var out []Finding

	// 1. Artifacts (opaque high-entropy blobs, Wasm, native modules).
	for p, curArt := range curr.Artifacts {
		if curArt.Kind == "binary" || curArt.Benign {
			continue
		}
		prevArt, existed := prev.Artifacts[p]
		// If a previously benign or different-kind file (e.g. .dat -> disguised wasm)
		// becomes a tracked high-signal artifact, grade it as an addition so
		// severity and "disguised extension" notes are not downgraded.
		if !existed || prevArt.Benign || prevArt.Kind != curArt.Kind {
			if f, ok := artifactAddedFinding(curArt); ok {
				out = append(out, f)
			}
			continue
		}
		if prevArt.SHA256 != curArt.SHA256 {
			if f, ok := artifactModifiedFinding(prevArt, curArt); ok {
				out = append(out, f)
			}
		}
	}

	// 2. macOS code signature and entitlements.
	if prev.Signature.Evaluated && !curr.Signature.Evaluated {
		out = append(out, Finding{
			Severity: SeverityMedium,
			Category: "signature-not-evaluated",
			Scope:    "diff",
			Target:   curr.DisplayName,
			Detail:   "code signature was evaluated in baseline but could not be evaluated now",
		})
	} else if prev.Signature.Evaluated && curr.Signature.Evaluated {
		switch {
		case prev.Signature.Signed && !curr.Signature.Signed:
			out = append(out, Finding{
				Severity: SeverityHigh,
				Category: "signature-changed",
				Scope:    "diff",
				Target:   curr.DisplayName,
				Detail:   "client is no longer code-signed (was signed by team " + nonEmpty(prev.Signature.TeamID, "unknown") + ")",
			})
		case prev.Signature.TeamID != "" && curr.Signature.TeamID == "":
			out = append(out, Finding{
				Severity: SeverityHigh,
				Category: "signature-changed",
				Scope:    "diff",
				Target:   curr.DisplayName,
				Detail:   fmt.Sprintf("downgraded from team %s to ad-hoc/no TeamIdentifier", prev.Signature.TeamID),
			})
		case prev.Signature.TeamID != "" && curr.Signature.TeamID != "" && prev.Signature.TeamID != curr.Signature.TeamID:
			out = append(out, Finding{
				Severity: SeverityHigh,
				Category: "signature-changed",
				Scope:    "diff",
				Target:   curr.DisplayName,
				Detail:   fmt.Sprintf("TeamIdentifier changed: %s -> %s", prev.Signature.TeamID, curr.Signature.TeamID),
			})
		}

		// Detect app-sandbox removal/disabling.
		const sandboxKey = "com.apple.security.app-sandbox"
		if prevSandbox, ok := prev.Signature.Entitlements[sandboxKey]; ok && isActiveEntitlementValue(prevSandbox) {
			if curSandbox, curOK := curr.Signature.Entitlements[sandboxKey]; !curOK || !isActiveEntitlementValue(curSandbox) {
				out = append(out, Finding{
					Severity: SeverityHigh,
					Category: "entitlement-removed",
					Scope:    "diff",
					Target:   sandboxKey,
					Detail:   "App Sandbox entitlement was removed or disabled",
				})
			}
		}

		for k, v := range curr.Signature.Entitlements {
			prevVal, existed := prev.Signature.Entitlements[k]
			wasActive := existed && isActiveEntitlementValue(prevVal)
			isActive := isActiveEntitlementValue(v)
			if !wasActive && isActive {
				sev := SeverityMedium
				if isHighRiskEntitlement(k, v) {
					sev = SeverityHigh
				}
				out = append(out, Finding{
					Severity: sev,
					Category: "entitlement-added",
					Scope:    "diff",
					Target:   k,
					Detail:   formatEntitlementDetail(v),
				})
			} else if wasActive && isActive && prevVal != v {
				sev := SeverityMedium
				if isHighRiskEntitlement(k, v) {
					sev = SeverityHigh
				}
				out = append(out, Finding{
					Severity: sev,
					Category: "entitlement-changed",
					Scope:    "diff",
					Target:   k,
					Detail:   fmt.Sprintf("value changed (%s -> %s)", truncateRunes(prevVal, 45), truncateRunes(v, 45)),
				})
			}
		}
	}

	// 3. Info.plist privacy usage strings.
	for k, v := range curr.PlistPrivacy {
		prevVal, existed := prev.PlistPrivacy[k]
		if !existed {
			sev := SeverityLow
			if highSensitivityPrivacyKeys[k] {
				sev = SeverityMedium
			}
			out = append(out, Finding{
				Severity: sev,
				Category: "plist-privacy-added",
				Scope:    "diff",
				Target:   k,
				Detail:   truncateRunes(v, 100),
			})
		} else if prevVal != v {
			out = append(out, Finding{
				Severity: SeverityLow,
				Category: "plist-privacy-changed",
				Scope:    "diff",
				Target:   k,
				Detail:   "usage description updated",
			})
		}
	}

	// 4. Newly introduced URLs and relative API paths (diff-only for low noise).
	prevEndpoints := make(map[string]bool, len(prev.Endpoints))
	prevHosts := make(map[string]bool)
	for _, ep := range prev.Endpoints {
		prevEndpoints[ep.Kind+"\x00"+ep.Value] = true
		if ep.Host != "" {
			prevHosts[ep.Host] = true
		}
	}
	for _, ep := range curr.Endpoints {
		if prevEndpoints[ep.Kind+"\x00"+ep.Value] {
			continue
		}
		sev := endpointDiffSeverity(ep, firstParty, prevHosts)
		out = append(out, Finding{
			Severity: sev,
			Category: "endpoint-added",
			Scope:    "diff",
			Target:   ep.Value,
			Detail:   formatEndpointDetail(ep),
		})
	}

	sortFindings(out)
	return out
}

// ObserveBaseline inspects a single snapshot without a prior baseline and
// surfaces notable standalone client-layer artifacts (high-entropy opaque
// blobs, disguised/present Wasm modules, high-risk entitlements, sensitive
// privacy strings, and high-signal API paths).
func ObserveBaseline(curr *Snapshot) []Finding {
	if curr == nil {
		return nil
	}
	var out []Finding

	for _, art := range curr.Artifacts {
		if art.Benign {
			continue
		}
		switch art.Kind {
		case "blob":
			if art.Size >= MinBlobBytes && art.Entropy > HighEntropyThreshold {
				out = append(out, Finding{
					Severity: SeverityHigh,
					Category: "baseline-blob",
					Scope:    "baseline",
					Target:   art.Path,
					Detail:   formatArtifactDetail(art),
				})
			}
		case "wasm":
			sev := SeverityMedium
			detail := formatArtifactDetail(art)
			if artifactEntryExt(art.Path) != ".wasm" {
				sev = SeverityHigh
				detail += ", disguised extension"
			}
			out = append(out, Finding{
				Severity: sev,
				Category: "baseline-wasm",
				Scope:    "baseline",
				Target:   art.Path,
				Detail:   detail,
			})
		}
	}

	if curr.Signature.Evaluated {
		for k, v := range curr.Signature.Entitlements {
			if !isHighRiskEntitlement(k, v) {
				continue
			}
			sev := SeverityMedium
			if k == "com.apple.security.cs.disable-library-validation" ||
				k == "com.apple.security.cs.allow-dyld-environment-variables" ||
				k == "com.apple.security.files.all" {
				sev = SeverityHigh
			}
			out = append(out, Finding{
				Severity: sev,
				Category: "baseline-entitlement",
				Scope:    "baseline",
				Target:   k,
				Detail:   formatEntitlementDetail(v),
			})
		}
	}

	for k, v := range curr.PlistPrivacy {
		if !highSensitivityPrivacyKeys[k] {
			continue
		}
		out = append(out, Finding{
			Severity: SeverityLow,
			Category: "baseline-privacy",
			Scope:    "baseline",
			Target:   k,
			Detail:   truncateRunes(v, 100),
		})
	}

	for _, ep := range curr.Endpoints {
		if !isHighSignalPath(ep.Value) {
			continue
		}
		out = append(out, Finding{
			Severity: SeverityMedium,
			Category: "baseline-endpoint",
			Scope:    "baseline",
			Target:   ep.Value,
			Detail:   formatEndpointDetail(ep),
		})
	}

	sortFindings(out)
	return out
}

func artifactAddedFinding(art Artifact) (Finding, bool) {
	switch art.Kind {
	case "blob":
		sev := SeverityMedium
		if art.Entropy > HighEntropyThreshold {
			sev = SeverityHigh
		}
		return Finding{
			Severity: sev,
			Category: "blob-added",
			Scope:    "diff",
			Target:   art.Path,
			Detail:   formatArtifactDetail(art),
		}, true
	case "wasm":
		detail := formatArtifactDetail(art)
		if artifactEntryExt(art.Path) != ".wasm" {
			detail += ", disguised extension"
		}
		return Finding{
			Severity: SeverityHigh,
			Category: "wasm-added",
			Scope:    "diff",
			Target:   art.Path,
			Detail:   detail,
		}, true
	case "native":
		return Finding{
			Severity: SeverityMedium,
			Category: "native-added",
			Scope:    "diff",
			Target:   art.Path,
			Detail:   formatArtifactDetail(art),
		}, true
	default:
		return Finding{}, false
	}
}

func artifactModifiedFinding(prev, cur Artifact) (Finding, bool) {
	switch cur.Kind {
	case "blob":
		sev := SeverityMedium
		if cur.Entropy > HighEntropyThreshold {
			sev = SeverityHigh
		}
		return Finding{
			Severity: sev,
			Category: "blob-modified",
			Scope:    "diff",
			Target:   cur.Path,
			Detail:   fmt.Sprintf("%s (was %s, sha256:%s -> %s)", formatArtifactDetail(cur), humanBytes(prev.Size), shortHash(prev.SHA256), shortHash(cur.SHA256)),
		}, true
	case "wasm":
		return Finding{
			Severity: SeverityMedium,
			Category: "wasm-modified",
			Scope:    "diff",
			Target:   cur.Path,
			Detail:   fmt.Sprintf("%s (sha256:%s -> %s)", formatArtifactDetail(cur), shortHash(prev.SHA256), shortHash(cur.SHA256)),
		}, true
	case "native":
		return Finding{
			Severity: SeverityLow,
			Category: "native-modified",
			Scope:    "diff",
			Target:   cur.Path,
			Detail:   fmt.Sprintf("%s (sha256:%s -> %s)", formatArtifactDetail(cur), shortHash(prev.SHA256), shortHash(cur.SHA256)),
		}, true
	default:
		return Finding{}, false
	}
}

func endpointDiffSeverity(ep Endpoint, firstParty []string, prevHosts map[string]bool) Severity {
	if isHighSignalPath(ep.Value) {
		return SeverityHigh
	}
	if ep.Kind == "path" {
		return SeverityMedium
	}
	if isBenignThirdPartyHost(ep.Host) {
		return SeverityLow
	}
	if isFirstPartyHost(ep.Host, firstParty) || prevHosts[ep.Host] {
		return SeverityMedium
	}
	if len(firstParty) == 0 {
		return SeverityMedium
	}
	return SeverityHigh
}

func formatArtifactDetail(art Artifact) string {
	parts := []string{humanBytes(art.Size)}
	if art.Entropy > 0 {
		parts = append(parts, fmt.Sprintf("entropy %.2f", art.Entropy))
	}
	if art.Magic != "" {
		if art.Magic == "unknown" {
			parts = append(parts, "unknown binary")
		} else {
			parts = append(parts, art.Magic)
		}
	}
	if art.SHA256 != "" {
		parts = append(parts, "sha256:"+shortHash(art.SHA256))
	}
	return strings.Join(parts, ", ")
}

func formatEntitlementDetail(v string) string {
	if v == "true" {
		return "enabled"
	}
	return truncateRunes(v, 100)
}

func formatEndpointDetail(ep Endpoint) string {
	if len(ep.Sources) == 0 {
		return ep.Kind
	}
	if len(ep.Sources) == 1 {
		return ep.Sources[0]
	}
	return fmt.Sprintf("%s (+%d more)", ep.Sources[0], len(ep.Sources)-1)
}

func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func sortFindings(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Severity.Rank() != fs[j].Severity.Rank() {
			return fs[i].Severity.Rank() > fs[j].Severity.Rank()
		}
		if fs[i].Category != fs[j].Category {
			return fs[i].Category < fs[j].Category
		}
		return fs[i].Target < fs[j].Target
	})
}
