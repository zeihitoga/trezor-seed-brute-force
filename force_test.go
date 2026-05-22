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
		t.Fatalf("unexpected first candidate %q", cands[0].Mnemonic)
	}
	if cands[3].Mnemonic != "abandon about about" {
		t.Fatalf("unexpected last candidate %q", cands[3].Mnemonic)
	}

	target := cands[1]
	seed := DeriveSeed(target.Mnemonic, target.Passphrase)
	addr := DeriveAddressPreview(seed, 0)
	src := StaticBalances{Table: map[string]uint64{addr: 4200}}
