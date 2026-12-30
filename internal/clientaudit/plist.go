package clientaudit

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// parseXMLPlist parses an Apple XML property list (Info.plist or codesign
// --entitlements --xml) into a flat map of key -> canonical string value.
func parseXMLPlist(raw []byte) (map[string]string, error) {
	if idx := bytes.Index(raw, []byte("<?xml")); idx > 0 {
		raw = raw[idx:]
	} else if idx := bytes.Index(raw, []byte("<plist")); idx > 0 {
		raw = raw[idx:]
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil, errors.New("plist: no top-level <dict> element found")
		}
		if err != nil {
			return nil, fmt.Errorf("plist: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "dict" {
			out := map[string]string{}
			if err := readPlistDict(dec, "", out, 0); err != nil {
				return nil, err
			}
			return out, nil
		}
	}
}

func readPlistDict(dec *xml.Decoder, prefix string, out map[string]string, depth int) error {
	if depth > 16 {
		return errors.New("plist: nesting too deep")
	}
	var currentKey string
	hasKey := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return nil
			}
		case xml.StartElement:
			if t.Name.Local == "key" {
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return err
				}
				currentKey = strings.TrimSpace(k)
				hasKey = true
				continue
			}
			if !hasKey {
				if err := skipElement(dec, t.Name.Local); err != nil {
					return err
				}
				continue
			}
			fullKey := currentKey
			if prefix != "" {
				fullKey = prefix + "." + currentKey
			}
			hasKey = false
			val, handled, err := readPlistValue(dec, t, fullKey, out, depth)
			if err != nil {
				return err
			}
			if !handled {
				out[fullKey] = val
			}
		}
	}
}

func readPlistValue(dec *xml.Decoder, start xml.StartElement, fullKey string, out map[string]string, depth int) (string, bool, error) {
	switch start.Name.Local {
	case "string", "integer", "real", "date":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return "", false, err
		}
		return strings.TrimSpace(s), false, nil
	case "true":
		if err := skipElement(dec, "true"); err != nil {
			return "", false, err
		}
		return "true", false, nil
	case "false":
		if err := skipElement(dec, "false"); err != nil {
			return "", false, err
		}
		return "false", false, nil
	case "data":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return "", false, err
		}
		return fmt.Sprintf("<data:%d-b64>", len(strings.TrimSpace(s))), false, nil
	case "array":
		vals, err := readPlistArray(dec, depth+1)
		if err != nil {
			return "", false, err
		}
		sort.Strings(vals)
		return strings.Join(vals, ", "), false, nil
	case "dict":
		if err := readPlistDict(dec, fullKey, out, depth+1); err != nil {
			return "", false, err
		}
		return "", true, nil
	default:
		if err := skipElement(dec, start.Name.Local); err != nil {
			return "", false, err
		}
		return "", true, nil
	}
}

func readPlistArray(dec *xml.Decoder, depth int) ([]string, error) {
	if depth > 16 {
		return nil, errors.New("plist: array nesting too deep")
	}
	var vals []string
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "array" {
				return vals, nil
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "string", "integer", "real", "date":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				vals = append(vals, strings.TrimSpace(s))
			case "true":
				_ = skipElement(dec, "true")
				vals = append(vals, "true")
			case "false":
				_ = skipElement(dec, "false")
				vals = append(vals, "false")
			case "array":
				sub, err := readPlistArray(dec, depth+1)
				if err != nil {
					return nil, err
				}
				vals = append(vals, sub...)
			default:
				if err := skipElement(dec, t.Name.Local); err != nil {
					return nil, err
				}
			}
		}
	}
}

func skipElement(dec *xml.Decoder, name string) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == name {
				depth++
			}
		case xml.EndElement:
			if t.Name.Local == name {
				depth--
			}
		}
	}
	return nil
}

// highSensitivityPrivacyKeys are macOS Info.plist privacy usage descriptions
// associated with input capture, screen capture, UI automation, or local
// network/filesystem access.
var highSensitivityPrivacyKeys = map[string]bool{
	"NSInputMonitoringUsageDescription":      true,
	"NSListenEventUsageDescription":          true,
	"NSAccessibilityUsageDescription":        true,
	"NSScreenCaptureUsageDescription":        true,
	"NSAppleEventsUsageDescription":          true,
	"NSLocalNetworkUsageDescription":         true,
	"NSSystemAdministrationUsageDescription": true,
	"NSDesktopFolderUsageDescription":        true,
	"NSDocumentsFolderUsageDescription":      true,
	"NSDownloadsFolderUsageDescription":      true,
}

func extractPrivacyKeys(plist map[string]string, redact func(string) string) map[string]string {
	out := map[string]string{}
	for k, v := range plist {
		if !isPrivacyUsageKey(k) {
			continue
		}
		safeKey := k
		if redact != nil {
			safeKey = redact(safeKey)
			v = redact(v)
		}
		safeKey = truncateRunes(safeKey, 120)
		v = truncateRunes(v, 240)
		out[safeKey] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isPrivacyUsageKey(key string) bool {
	if highSensitivityPrivacyKeys[key] {
		return true
	}
	return strings.HasPrefix(key, "NS") && strings.HasSuffix(key, "UsageDescription")
}

// highRiskEntitlements are macOS entitlements that weaken hardened runtime,
// library validation, or grant broad automation/device/filesystem access.
var highRiskEntitlements = map[string]bool{
	"com.apple.security.cs.disable-library-validation":         true,
	"com.apple.security.cs.allow-unsigned-executable-memory":   true,
	"com.apple.security.cs.allow-dyld-environment-variables":   true,
	"com.apple.security.cs.disable-executable-page-protection": true,
	"com.apple.security.cs.debugger":                           true,
	"com.apple.security.get-task-allow":                        true,
	"com.apple.security.files.all":                             true,
	"com.apple.security.automation.apple-events":               true,
	"com.apple.security.device.audio-input":                    true,
	"com.apple.security.device.camera":                         true,
}

func isHighRiskEntitlement(key, val string) bool {
	if !isActiveEntitlementValue(val) {
		return false
	}
	if highRiskEntitlements[key] {
		return true
	}
	return strings.HasPrefix(key, "com.apple.security.temporary-exception.")
}

func isActiveEntitlementValue(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	return v != "" && v != "false" && v != "0"
}

// parseCodesignTextEntitlements parses modern macOS `codesign -d --entitlements -`
// DER text output ([Dict] / [Key] / [Value] / [Bool]/[String]/[Array]), preserving
// nested [Dict] prefixes (`parent.child`) to stay consistent with parseXMLPlist.
func parseCodesignTextEntitlements(raw string) map[string]string {
	type container struct {
		kind   string // "dict" or "array"
		indent int
		prefix string
		curKey string
		items  []string
	}
	out := map[string]string{}
	var stack []*container

	flushTop := func() {
		if len(stack) == 0 {
			return
		}
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if top.kind == "array" && top.prefix != "" {
			sort.Strings(top.items)
			out[top.prefix] = strings.Join(top.items, ", ")
		}
	}

	indentOf := func(line string) int {
		n := 0
		for i := 0; i < len(line); i++ {
			if line[i] == '\t' {
				n++
			} else if line[i] == ' ' {
				n++
			} else {
				break
			}
		}
		return n
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "[Value]" {
			continue
		}
		ind := indentOf(line)

		// Pop containers whose body has ended (items inside a container are
		// strictly deeper than the container header line).
		for len(stack) > 0 && ind <= stack[len(stack)-1].indent {
			flushTop()
		}

		if trimmed == "[Dict]" {
			prefix := ""
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				if parent.kind == "dict" && parent.curKey != "" {
					prefix = joinKey(parent.prefix, parent.curKey)
				}
			}
			stack = append(stack, &container{kind: "dict", indent: ind, prefix: prefix})
			continue
		}
		if trimmed == "[Array]" {
			prefix := ""
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				if parent.kind == "dict" && parent.curKey != "" {
					prefix = joinKey(parent.prefix, parent.curKey)
				}
			}
			stack = append(stack, &container{kind: "array", indent: ind, prefix: prefix})
			continue
		}
		if len(stack) == 0 {
			continue
		}
		top := stack[len(stack)-1]
		if strings.HasPrefix(trimmed, "[Key] ") && top.kind == "dict" {
			top.curKey = strings.TrimSpace(strings.TrimPrefix(trimmed, "[Key] "))
			continue
		}
		var val string
		var ok bool
		for _, tag := range []string{"[Bool] ", "[String] ", "[Int] ", "[Integer] ", "[Real] "} {
			if strings.HasPrefix(trimmed, tag) {
				val = strings.TrimSpace(strings.TrimPrefix(trimmed, tag))
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		switch top.kind {
		case "array":
			top.items = append(top.items, val)
		case "dict":
			if top.curKey != "" {
				out[joinKey(top.prefix, top.curKey)] = val
			}
		}
	}
	for len(stack) > 0 {
		flushTop()
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func joinKey(prefix, k string) string {
	if prefix == "" {
		return k
	}
	return prefix + "." + k
}

// truncateRunes truncates s to at most max runes without splitting multi-byte UTF-8.
func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}
