package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/fecailabs/bounce/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
}

func New(target io.Writer, color, asJSON bool) *Writer {
	return &Writer{target: target, color: color, json: asJSON}
}

func (w *Writer) Report(findings []scan.Finding) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(findings)
	}
	for _, item := range findings {
		fmt.Fprintf(w.target, "%s %s\n", w.tag(item.Kind), item.URL)
		fmt.Fprintf(w.target, "    param %s (%s) via %s redirect\n", item.Param, item.Where, item.Kind)
		fmt.Fprintf(w.target, "    vector %s\n", item.Vector)
	}
	return nil
}

func (w *Writer) Summary(count, targets int) {
	fmt.Fprintf(w.target, "%d finding(s) across %d target(s)\n", count, targets)
}

func (w *Writer) tag(kind string) string {
	code := "31"
	if kind == "client-side" {
		code = "33"
	}
	if !w.color {
		return "[REDIRECT]"
	}
	return "\x1b[" + code + "m[REDIRECT]\x1b[0m"
}
