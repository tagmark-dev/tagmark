package rules

// acMatcher finds which of a fixed set of lowercase keywords occur in a text,
// in one pass and without allocating (Aho-Corasick with a dense table).
// Input is folded to lowercase ASCII as it is read, matching Gitleaks, which
// lowercases the text before its keyword check.
type acMatcher struct {
	next   [][256]int32
	out    [][]int32
	kwLens []int
}

func newAC(patterns []string) *acMatcher {
	m := &acMatcher{
		next:   make([][256]int32, 1),
		out:    make([][]int32, 1),
		kwLens: make([]int, len(patterns)),
	}
	// State 0 is the root and is never a child, so 0 also means "no edge"
	// while the trie is being built.
	for id, p := range patterns {
		m.kwLens[id] = len(p)
		s := int32(0)
		for i := 0; i < len(p); i++ {
			c := p[i]
			if m.next[s][c] == 0 {
				m.next = append(m.next, [256]int32{})
				m.out = append(m.out, nil)
				m.next[s][c] = int32(len(m.next) - 1)
			}
			s = m.next[s][c]
		}
		if s != 0 {
			m.out[s] = append(m.out[s], int32(id))
		}
	}
	fail := make([]int32, len(m.next))
	var queue []int32
	for c := 0; c < 256; c++ {
		if t := m.next[0][c]; t != 0 {
			queue = append(queue, t)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for c := 0; c < 256; c++ {
			t := m.next[s][c]
			if t != 0 {
				fail[t] = m.next[fail[s]][c]
				m.out[t] = append(m.out[t], m.out[fail[t]]...)
				queue = append(queue, t)
			} else {
				m.next[s][c] = m.next[fail[s]][c]
			}
		}
	}
	return m
}

// scan sets seen[i] for every keyword i found in text and reports whether
// there was any.
func (m *acMatcher) scan(text string, seen []bool) bool {
	found := false
	s := int32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		s = m.next[s][c]
		if o := m.out[s]; o != nil {
			for _, id := range o {
				seen[id] = true
			}
			found = true
		}
	}
	return found
}

// hitSpans returns the [start, end) byte span of every keyword occurrence in
// text. Used by NameSpans to skip inputs and delimiter slices that hold no
// keyword at all.
func (m *acMatcher) hitSpans(text string) [][2]int {
	var hits [][2]int
	s := int32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		s = m.next[s][c]
		if o := m.out[s]; o != nil {
			end := i + 1
			for _, id := range o {
				hits = append(hits, [2]int{end - m.kwLens[id], end})
			}
		}
	}
	return hits
}
