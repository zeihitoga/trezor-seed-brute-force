package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// ReportFormat selects how a ScanResult is rendered for the operator.
type ReportFormat string

const (
	FormatText ReportFormat = "text"
	FormatJSON ReportFormat = "json"
	FormatCSV  ReportFormat = "csv"
)

// ParseReportFormat validates a user supplied format name.
func ParseReportFormat(s string) (ReportFormat, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "text", "txt":
		return FormatText, nil
	case "json":
		return FormatJSON, nil
	case "csv":
		return FormatCSV, nil
	default:
		return "", fmt.Errorf("unsupported format %q, expected text, json or csv", s)
	}
}

// SortHits orders hits by descending balance then by address for stable output.
func SortHits(hits []Hit) []Hit {
	out := append([]Hit(nil), hits...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Balance != out[j].Balance {
			return out[i].Balance > out[j].Balance
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// RenderReport writes a ScanResult to w using the requested format.
func RenderReport(w io.Writer, res ScanResult, format ReportFormat) error {
	hits := SortHits(res.Hits)
	switch format {
	case FormatJSON:
		payload := struct {
			Checked int   `json:"checked"`
			Derived int   `json:"derived"`
			Hits    []Hit `json:"hits"`
		}{
			Checked: res.Checked,
			Derived: res.Derived,
			Hits:    hits,
		}
		if payload.Hits == nil {
			payload.Hits = []Hit{}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	case FormatCSV:
		cw := csv.NewWriter(w)
		if err := cw.Write([]string{"fingerprint", "address", "balance", "passphrase", "mnemonic"}); err != nil {
			return err
		}
		for _, h := range hits {
			row := []string{h.Fingerprint, h.Address, fmt.Sprintf("%d", h.Balance), h.Passphrase, h.Mnemonic}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()
	case FormatText:
		if _, err := fmt.Fprintf(w, "checked=%d derived=%d hits=%d\n", res.Checked, res.Derived, len(hits)); err != nil {
			return err
		}
		for _, h := range hits {
			line := fmt.Sprintf("hit fingerprint=%s address=%s balance=%d", h.Fingerprint, h.Address, h.Balance)
			if h.Passphrase != "" {
				line += fmt.Sprintf(" passphrase=%q", h.Passphrase)
			}
			if _, err := fmt.Fprintln(w, line); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}
