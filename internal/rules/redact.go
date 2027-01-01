package rules

import (
	"sort"
	"strings"
)

// Redacted stands in a name for anything a rule matched there.
const Redacted = "[redacted]"

// minNameSecret is shorter than any key a rule knows.
// maxNameSecret and maxNameParts bound the joined-word scan in NameSpans so a
// long delimiter-rich name stays linear in length.
const (
	minNameSecret = 12
	maxNameSecret = 512
	maxNameParts  = 24

	// PathDelims are path and key-path separators that SpaceDelims replaces
	// with spaces so boundary-anchored rules can see keys adjacent to them.
	PathDelims = `/\.[]:`
	// tokenDelims splits joined-word tokens without breaking dots inside
	// dotted credentials (JWTs, SendGrid, Airtable).
	tokenDelims = `/\[]:`
	wrapDelims  = "()[]{}<>,;@&?#!~\"'`\\|"
)

// RedactName returns a short name (a folder, a branch, a server name) with
// every span a rule matches replaced. A name is not running text: a secret
// in one is often followed by a path or word separator where a rule expects
// a space or a quote, so the name is also read with those as spaces.
//
// Only what a rule knows is found. A password in a name stays.
func (sc *Scanner) RedactName(s string) string { return Cut(s, sc.NameSpans(s)) }

// NameSpans returns the spans of s that RedactName replaces.
func (sc *Scanner) NameSpans(s string) [][2]int {
	if len(s) < minNameSecret {
		return nil
	}
	var out [][2]int
	add := func(text string) {
		for _, m := range sc.Find(text, "") {
			out = append(out, [2]int{m.Start, m.End})
		}
	}
	add(s)
	wrapped := SpaceDelims(s, wrapDelims)
	if wrapped != s {
		add(wrapped)
	}
	// Keep dots intact in this pass so dotted keys (JWTs, SendGrid, Airtable)
	// adjacent to / \ [ ] : still match whole.
	tokSrc := SpaceDelims(wrapped, tokenDelims)
	if tokSrc != wrapped {
		add(tokSrc)
	}
	spaced := SpaceDelims(tokSrc, PathDelims)
	if spaced != tokSrc {
		add(spaced)
	}

	// "x_sk_live_…_old", "sk-ant-…-retry", "x.SG.….git": a key can hold a
	// dash, underscore or dot itself, so no separator can simply be turned
	// into a space. Scan bounded word-run slices only inside tokens that hold
	// both a keyword and one of those separators.
	if len(sc.set.keywords.hitSpans(s)) == 0 {
		return out
	}
	for tokStart := 0; tokStart < len(tokSrc); {
		for tokStart < len(tokSrc) && tokSrc[tokStart] == ' ' {
			tokStart++
		}
		tokEnd := tokStart
		for tokEnd < len(tokSrc) && tokSrc[tokEnd] != ' ' {
			tokEnd++
		}
		tok := s[tokStart:tokEnd]
		if len(tok) >= minNameSecret && strings.ContainsAny(tok, "_-.") {
			if hits := sc.set.keywords.hitSpans(tok); len(hits) > 0 {
				starts, ends := []int{tokStart}, []int{}
				for i := tokStart; i < tokEnd; i++ {
					if s[i] == '_' || s[i] == '-' || s[i] == '.' {
						ends = append(ends, i)
						starts = append(starts, i+1)
					}
				}
				ends = append(ends, tokEnd)
				for i, from := range starts {
					jMax := i + maxNameParts
					if jMax > len(ends) {
						jMax = len(ends)
					}
					for j := i; j < jMax; j++ {
						to := ends[j]
						if to-from < minNameSecret || to-from > maxNameSecret || (from == 0 && to == len(s)) {
							continue
						}
						if !sliceHasHit(hits, from-tokStart, to-tokStart) {
							continue
						}
						for _, m := range sc.Find(s[from:to], "") {
							out = append(out, [2]int{from + m.Start, from + m.End})
						}
					}
				}
			}
		}
		tokStart = tokEnd
	}
	return out
}

func sliceHasHit(hits [][2]int, from, to int) bool {
	// hits is sorted by end offset (h[1]); find the first hit ending after from.
	idx := sort.Search(len(hits), func(i int) bool { return hits[i][1] > from })
	for i := idx; i < len(hits) && hits[i][1] <= to; i++ {
		if hits[i][0] >= from {
			return true
		}
	}
	return false
}

// SpaceDelims replaces each byte of s that is in delims with a space, so
// every other byte keeps its offset.
func SpaceDelims(s, delims string) string {
	if !strings.ContainsAny(s, delims) {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if strings.IndexByte(delims, c) >= 0 {
			b[i] = ' '
		}
	}
	return string(b)
}

// Cut replaces the given spans of s, which may overlap, with Redacted.
func Cut(s string, spans [][2]int) string {
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	at := 0
	for i, sp := range spans {
		if i == 0 || sp[0] > at {
			b.WriteString(s[at:sp[0]])
			b.WriteString(Redacted)
		}
		if sp[1] > at {
			at = sp[1]
		}
	}
	b.WriteString(s[at:])
	return b.String()
}
