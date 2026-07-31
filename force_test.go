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
	res := ScanCandidates(cands, src, 1)
	if res.Checked != len(cands) {
		t.Fatalf("checked=%d want %d", res.Checked, len(cands))
	}
	if len(res.Hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(res.Hits))
	}
	if res.Hits[0].Balance != 4200 || res.Hits[0].Address != addr {
		t.Fatalf("unexpected hit %+v", res.Hits[0])
	}
}

func TestPassphraseExpansionAndReport(t *testing.T) {
	mnemonic := "abandon ability able about abandon ability able about abandon ability able about"
	if err := ValidateMnemonicShape(mnemonic); err != nil {
		t.Fatalf("shape validation failed: %v", err)
	}
	cands, err := PassphraseStrategy{Mnemonic: mnemonic, Wordlist: []string{"vault", "vault"}}.ExpandPassphrases()
	if err != nil {
		t.Fatalf("expand passphrases: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("expected empty passphrase plus one unique word, got %d", len(cands))
	}
	if cands[0].Passphrase != "" || cands[1].Passphrase != "vault" {
		t.Fatalf("unexpected passphrase order %+v", cands)
	}

	seedA := DeriveSeed(mnemonic, "")
	seedB := DeriveSeed(mnemonic, "vault")
	if bytes.Equal(seedA, seedB) {
		t.Fatal("passphrase must change the derived seed")
	}
	addr := DeriveAddressPreview(seedB, 0)
	res := ScanCandidates(cands, StaticBalances{Table: map[string]uint64{addr: 7}}, 1)
	var buf bytes.Buffer
	if err := RenderReport(&buf, res, FormatJSON); err != nil {
		t.Fatalf("render report: %v", err)
	}
	if !strings.Contains(buf.String(), addr) {
		t.Fatalf("json report missing address %s: %s", addr, buf.String())
	}
	if _, err := ParseReportFormat("yaml"); err == nil {
		t.Fatal("expected unsupported format error")
	}
}
