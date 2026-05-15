package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMaskExpansionAndScan(t *testing.T) {
	sample := []string{"abandon", "ability", "able", "about"}
	cands, err := MaskStrategy{Template: "abandon ? about", Wordlist: sample}.ExpandMask()
	if err != nil {
		t.Fatalf("expand mask: %v", err)
	}
	if len(cands) != len(sample) {
		t.Fatalf("expected %d candidates, got %d", len(sample), len(cands))
	}
	if cands[0].Mnemonic != "abandon abandon about" {
