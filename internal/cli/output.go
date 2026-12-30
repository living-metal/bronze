package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf16"

	"github.com/living-metal/bronze/internal/db"
)

// writeHeading writes one line such as "◎ Bronze  sandbox  keys create". An empty env is left out.
func writeHeading(w io.Writer, env db.Environment, command string) error {
	parts := []string{"◎ Bronze"}
	if env != "" {
		parts = append(parts, string(env))
	}
	_, err := fmt.Fprintln(w, strings.Join(append(parts, command), "  "))
	return err
}

// safeText replaces every rune that could control or reorder a terminal line with U+FFFD.
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, s)
}

// writeTable writes aligned columns. Cells go through safeText, so none can add a column or a row.
func writeTable(w io.Writer, header []string, rows [][]string) error {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, row := range append([][]string{header}, rows...) {
		cells := make([]string, len(row))
		for i, cell := range row {
			cells[i] = safeText(cell)
		}
		if _, err := fmt.Fprintln(table, strings.Join(cells, "\t")); err != nil {
			return err
		}
	}
	return table.Flush()
}

// writeJSON writes an API answer as one line, without the top-level fields named in omit.
// JSON allows raw bidi and C1 characters, so it escapes every rune that is not printable. The value stays the same.
func writeJSON(w io.Writer, body json.RawMessage, omit ...string) error {
	var out any = body
	if len(omit) > 0 {
		var fields map[string]json.RawMessage // raw values keep numbers exact
		if err := json.Unmarshal(body, &fields); err != nil {
			return fmt.Errorf("decode the server's answer: %w", err)
		}
		for _, name := range omit {
			delete(fields, name)
		}
		out = fields
	}
	var encoded, line strings.Builder
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return err
	}
	for _, r := range strings.TrimSuffix(encoded.String(), "\n") {
		if unicode.IsPrint(r) {
			line.WriteRune(r)
			continue
		}
		for _, unit := range utf16.AppendRune(nil, r) {
			fmt.Fprintf(&line, `\u%04x`, unit)
		}
	}
	_, err := fmt.Fprintln(w, line.String())
	return err
}
