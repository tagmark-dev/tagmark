package report

import (
	"io"
	"os"
	"strings"
)

// styler emits restrained ANSI styling only when writing to an interactive
// terminal and NO_COLOR is unset. Plain buffers, pipes, and NO_COLOR runs
// receive unstyled text with identical column alignment.
type styler struct {
	color bool
}

func newStyler(w io.Writer) styler {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return styler{}
	}
	if force := os.Getenv("CLICOLOR_FORCE"); force != "" && force != "0" {
		return styler{color: true}
	}
	f, ok := w.(*os.File)
	if !ok {
		return styler{}
	}
	info, err := f.Stat()
	if err != nil {
		return styler{}
	}
	return styler{color: info.Mode()&os.ModeCharDevice != 0}
}

func (s styler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) bold(text string) string      { return s.wrap("1", text) }
func (s styler) dim(text string) string       { return s.wrap("2", text) }
func (s styler) amber(text string) string     { return s.wrap("33", text) }
func (s styler) amberBold(text string) string { return s.wrap("1;33", text) }
func (s styler) cyan(text string) string      { return s.wrap("36", text) }
func (s styler) cyanBold(text string) string  { return s.wrap("1;36", text) }
func (s styler) redBold(text string) string   { return s.wrap("1;31", text) }

// highlightRedacted emphasizes [REDACTED] placeholders inside a context snippet
// when color is enabled, using cyanBold (active redaction confirmation, distinct
// from warning amber or critical red).
func (s styler) highlightRedacted(snippet string) string {
	if !s.color || !strings.Contains(snippet, "[REDACTED]") {
		return snippet
	}
	return strings.ReplaceAll(snippet, "[REDACTED]", s.cyanBold("[REDACTED]"))
}

// padRight pads plain text to visible width (in runes) with trailing spaces.
// Padding is computed on unstyled text so ANSI codes never distort columns.
func padRight(plain string, width int) string {
	n := len([]rune(plain))
	if n >= width {
		return plain
	}
	return plain + strings.Repeat(" ", width-n)
}

// wrapWords wraps plain text at firstWidth runes on the first line and
// contWidth runes on continuation lines, indenting continuation lines with
// contIndent.
func wrapWords(text string, firstWidth, contWidth int, contIndent string) string {
	if firstWidth <= 0 || len([]rune(text)) <= firstWidth {
		return text
	}
	if contWidth < 20 {
		contWidth = 20
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	lineLen := 0
	limit := firstWidth
	for i, w := range words {
		wl := len([]rune(w))
		if i == 0 {
			b.WriteString(w)
			lineLen = wl
			continue
		}
		if lineLen+1+wl > limit {
			b.WriteByte('\n')
			b.WriteString(contIndent)
			b.WriteString(w)
			lineLen = wl
			limit = contWidth
		} else {
			b.WriteByte(' ')
			b.WriteString(w)
			lineLen += 1 + wl
		}
	}
	return b.String()
}
