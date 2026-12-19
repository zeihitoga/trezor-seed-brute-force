package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Candidate is one concrete mnemonic plus optional BIP39 passphrase.
type Candidate struct {
	Mnemonic   string
	Passphrase string
}

// MaskStrategy expands a phrase template such as "word1 ? word3" into a list
// of candidate mnemonics. A question mark is a single unknown word slot.
type MaskStrategy struct {
	Template string
	Wordlist []string
}

// PassphraseStrategy enumerates an unknown BIP39 passphrase from a wordlist.
type PassphraseStrategy struct {
	Mnemonic string
	Wordlist []string
}

// WordlistStrategy repairs a phrase where one or more positions are unknown and
// draws replacement words from a caller supplied BIP39 wordlist.
type WordlistStrategy struct {
	Phrase   []string
	Wordlist []string
}

func normalizeWords(raw string) []string {
	fields := strings.Fields(strings.ToLower(raw))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, strings.TrimSpace(f))
	}
	return out
}

func isUnknownWord(w string) bool {
	return w == "?" || w == "*" || w == "_"
}

func cleanWordlist(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, w := range list {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		if _, ok := seen[w]; ok {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	return out
}

// ExpandMask returns every mnemonic produced by filling each unknown slot of
// the template with each word from the supplied wordlist.
func (s MaskStrategy) ExpandMask() ([]Candidate, error) {
	parts := normalizeWords(s.Template)
	if len(parts) == 0 {
		return nil, errors.New("mask template is empty")
	}
	words := cleanWordlist(s.Wordlist)
	if len(words) == 0 {
		return nil, errors.New("mask strategy needs a non-empty wordlist")
	}
	slots := make([]int, 0, len(parts))
	for i, p := range parts {
		if isUnknownWord(p) {
			slots = append(slots, i)
		}
	}
	if len(slots) == 0 {
		return []Candidate{{Mnemonic: strings.Join(parts, " ")}}, nil
	}
	if len(slots) > 4 {
		return nil, fmt.Errorf("mask has %d unknown slots, at most 4 supported", len(slots))
	}
	total := 1
	for range slots {
		total *= len(words)
	}
	out := make([]Candidate, 0, total)
	idx := make([]int, len(slots))
	for {
		cur := append([]string(nil), parts...)
		for j, slot := range slots {
			cur[slot] = words[idx[j]]
		}
		out = append(out, Candidate{Mnemonic: strings.Join(cur, " ")})
		carry := len(slots) - 1
		for carry >= 0 {
			idx[carry]++
			if idx[carry] < len(words) {
				break
			}
			idx[carry] = 0
			carry--
		}
		if carry < 0 {
			break
		}
	}
	return out, nil
}

// ExpandPassphrases pairs a fixed mnemonic with every passphrase candidate.
func (s PassphraseStrategy) ExpandPassphrases() ([]Candidate, error) {
	mnemonic := strings.Join(normalizeWords(s.Mnemonic), " ")
	if mnemonic == "" {
		return nil, errors.New("passphrase strategy needs a mnemonic")
	}
	words := cleanWordlist(s.Wordlist)
	if len(words) == 0 {
		return nil, errors.New("passphrase strategy needs a non-empty wordlist")
	}
	out := make([]Candidate, 0, len(words)+1)
	out = append(out, Candidate{Mnemonic: mnemonic, Passphrase: ""})
	for _, w := range words {
		out = append(out, Candidate{Mnemonic: mnemonic, Passphrase: w})
	}
	return out, nil
}

// ExpandRepairs fills unknown phrase positions from the wordlist and returns
// the resulting candidate mnemonics in deterministic order.
func (s WordlistStrategy) ExpandRepairs() ([]Candidate, error) {
	parts := normalizeWords(strings.Join(s.Phrase, " "))
	if len(parts) == 0 {
		return nil, errors.New("wordlist strategy needs a phrase")
	}
	words := cleanWordlist(s.Wordlist)
	if len(words) == 0 {
		return nil, errors.New("wordlist strategy needs a non-empty wordlist")
	}
	slots := make([]int, 0, len(parts))
	for i, p := range parts {
		if isUnknownWord(p) {
			slots = append(slots, i)
		}
	}
	if len(slots) == 0 {
		return []Candidate{{Mnemonic: strings.Join(parts, " ")}}, nil
	}
	if len(slots) > 4 {
		return nil, fmt.Errorf("phrase has %d unknown slots, at most 4 supported", len(slots))
	}
	out := make([]Candidate, 0, len(words))
	idx := make([]int, len(slots))
	for {
		cur := append([]string(nil), parts...)
		for j, slot := range slots {
			cur[slot] = words[idx[j]]
		}
		out = append(out, Candidate{Mnemonic: strings.Join(cur, " ")})
		carry := len(slots) - 1
		for carry >= 0 {
			idx[carry]++
			if idx[carry] < len(words) {
				break
			}
			idx[carry] = 0
			carry--
		}
		if carry < 0 {
			break
		}
	}
	return out, nil
}

// NormalizeMnemonic applies BIP39 normalization: NFKD-style whitespace folding
// and lower casing, which is what Trezor expects for seed derivation.
func NormalizeMnemonic(m string) string {
	return strings.Join(normalizeWords(m), " ")
}

// ValidateMnemonicShape rejects phrases whose word count is not one of the
// BIP39 lengths. It does not check the checksum, since brute force candidates
// are frequently partial.
func ValidateMnemonicShape(m string) error {
	n := len(normalizeWords(m))
	switch n {
	case 12, 15, 18, 21, 24:
		return nil
	default:
		return fmt.Errorf("mnemonic has %d words, expected 12, 15, 18, 21 or 24", n)
	}
}

func pbkdf2SHA512(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha512.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		prf.Write(buf)
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// DeriveSeed computes the 64 byte BIP39 seed for a mnemonic/passphrase pair.
func DeriveSeed(mnemonic, passphrase string) []byte {
	m := NormalizeMnemonic(mnemonic)
	salt := "mnemonic" + passphrase
	return pbkdf2SHA512([]byte(m), []byte(salt), 2048, 64)
}

// SeedFingerprint is a short, stable identifier for a derived seed. It is used
// in reports instead of printing raw seed material.
func SeedFingerprint(seed []byte) string {
	sum := sha256.Sum256(seed)
	return fmt.Sprintf("%x", sum[:8])
}

// DeriveAddressPreview produces deterministic pseudo addresses from a seed so
// the scanner can be exercised offline without any network dependency. Each
// index mimics a receive-chain derivation step.
func DeriveAddressPreview(seed []byte, index int) string {
	mac := hmac.New(sha256.New, seed)
	mac.Write([]byte("trezor-seed-preview"))
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(index))
	mac.Write(b[:])
	sum := mac.Sum(nil)
	return "ts1" + fmt.Sprintf("%x", sum[:10])
}

// DeriveAddresses returns count preview addresses for a seed.
func DeriveAddresses(seed []byte, count int) []string {
	if count < 1 {
		count = 1
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, DeriveAddressPreview(seed, i))
	}
	return out
}

// BalanceSource reports a balance for an address. Implementations may be
// offline fixtures or a user supplied lookup table.
type BalanceSource interface {
	Balance(address string) (uint64, error)
}

// StaticBalances is an in-memory balance table keyed by address.
type StaticBalances struct {
	Table map[string]uint64
}

// Balance implements BalanceSource.
func (s StaticBalances) Balance(address string) (uint64, error) {
	if s.Table == nil {
		return 0, nil
	}
	return s.Table[address], nil
}

// Hit records a candidate whose derived address carries a non-zero balance.
type Hit struct {
	Mnemonic    string
	Passphrase  string
	Address     string
	Balance     uint64
	Fingerprint string
}

// ScanResult aggregates the outcome of scanning a candidate batch.
type ScanResult struct {
	Checked int
	Derived int
	Hits    []Hit
}

// ScanCandidates derives addresses for every candidate and checks them against
// the balance source. It never stops early so the caller sees a full report.
func ScanCandidates(cands []Candidate, src BalanceSource, addressesPerSeed int) ScanResult {
	res := ScanResult{}
	if addressesPerSeed < 1 {
		addressesPerSeed = 1
	}
	for _, c := range cands {
		res.Checked++
		seed := DeriveSeed(c.Mnemonic, c.Passphrase)
		fp := SeedFingerprint(seed)
		for _, addr := range DeriveAddresses(seed, addressesPerSeed) {
			res.Derived++
			bal, err := src.Balance(addr)
			if err != nil {
				continue
			}
			if bal > 0 {
				res.Hits = append(res.Hits, Hit{
					Mnemonic:    c.Mnemonic,
					Passphrase:  c.Passphrase,
					Address:     addr,
					Balance:     bal,
					Fingerprint: fp,
				})
			}
		}
	}
	return res
}

// ValidUTF8 reports whether a passphrase candidate is well formed UTF-8. BIP39
// passphrases are arbitrary strings, so this guards against corrupted input.
func ValidUTF8(s string) bool {
	return utf8.ValidString(s)
}
