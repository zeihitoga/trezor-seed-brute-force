package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

const usageText = `trezor-seed-brute - offline seed passphrase and mask scanner

Usage:
  trezor-seed-brute mask        --template "w1 ? w3" --wordlist FILE [--format text|json|csv]
  trezor-seed-brute passphrase  --mnemonic "..." --wordlist FILE [--format text|json|csv]
  trezor-seed-brute repair      --phrase "w1 ? w3" --wordlist FILE [--format text|json|csv]
  trezor-seed-brute derive      --mnemonic "..." [--passphrase "..."]

Flags:
  --addresses N   receive addresses derived per candidate (default 1)
  --balances FILE optional address,balance pairs used as an offline balance table
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "trezor-seed-brute: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, out *os.File) error {
	if len(args) == 0 {
		fmt.Fprint(out, usageText)
		return nil
	}
	sub := args[0]
	switch sub {
	case "help", "-h", "--help":
		fmt.Fprint(out, usageText)
		return nil
	case "mask":
		return runMask(args[1:], out)
	case "passphrase":
		return runPassphrase(args[1:], out)
	case "repair":
		return runRepair(args[1:], out)
	case "derive":
		return runDerive(args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func loadWordlist(path string) ([]string, error) {
	if path == "" {
		return nil, errors.New("--wordlist is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open wordlist: %w", err)
	}
	defer f.Close()
	var words []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read wordlist: %w", err)
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("wordlist %s contains no words", path)
	}
	return words, nil
}

func loadBalances(path string) (StaticBalances, error) {
	table := map[string]uint64{}
	if path == "" {
		return StaticBalances{Table: table}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return StaticBalances{}, fmt.Errorf("open balances: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			return StaticBalances{}, fmt.Errorf("malformed balance line %q", line)
		}
		var bal uint64
		if _, err := fmt.Sscanf(strings.TrimSpace(parts[1]), "%d", &bal); err != nil {
			return StaticBalances{}, fmt.Errorf("malformed balance value in %q", line)
		}
		table[strings.TrimSpace(parts[0])] = bal
	}
	if err := sc.Err(); err != nil {
		return StaticBalances{}, fmt.Errorf("read balances: %w", err)
	}
	return StaticBalances{Table: table}, nil
}

func runMask(args []string, out *os.File) error {
	fs := flag.NewFlagSet("mask", flag.ContinueOnError)
	template := fs.String("template", "", "mnemonic template with ? for unknown words")
	wordlist := fs.String("wordlist", "", "path to a BIP39 wordlist")
	format := fs.String("format", "text", "report format: text, json or csv")
	addresses := fs.Int("addresses", 1, "addresses derived per candidate")
	balances := fs.String("balances", "", "optional address,balance fixture file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	words, err := loadWordlist(*wordlist)
	if err != nil {
		return err
	}
	cands, err := MaskStrategy{Template: *template, Wordlist: words}.ExpandMask()
	if err != nil {
		return err
	}
	return finishScan(out, cands, *format, *addresses, *balances)
}

func runPassphrase(args []string, out *os.File) error {
	fs := flag.NewFlagSet("passphrase", flag.ContinueOnError)
	mnemonic := fs.String("mnemonic", "", "fixed mnemonic phrase")
	wordlist := fs.String("wordlist", "", "path to a passphrase wordlist")
	format := fs.String("format", "text", "report format: text, json or csv")
	addresses := fs.Int("addresses", 1, "addresses derived per candidate")
	balances := fs.String("balances", "", "optional address,balance fixture file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	words, err := loadWordlist(*wordlist)
	if err != nil {
		return err
	}
	cands, err := PassphraseStrategy{Mnemonic: *mnemonic, Wordlist: words}.ExpandPassphrases()
	if err != nil {
		return err
	}
	return finishScan(out, cands, *format, *addresses, *balances)
}

func runRepair(args []string, out *os.File) error {
	fs := flag.NewFlagSet("repair", flag.ContinueOnError)
	phrase := fs.String("phrase", "", "phrase with ? for unknown words")
	wordlist := fs.String("wordlist", "", "path to a BIP39 wordlist")
	format := fs.String("format", "text", "report format: text, json or csv")
	addresses := fs.Int("addresses", 1, "addresses derived per candidate")
	balances := fs.String("balances", "", "optional address,balance fixture file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	words, err := loadWordlist(*wordlist)
	if err != nil {
		return err
	}
	cands, err := WordlistStrategy{Phrase: strings.Fields(*phrase), Wordlist: words}.ExpandRepairs()
	if err != nil {
		return err
	}
	return finishScan(out, cands, *format, *addresses, *balances)
}

func runDerive(args []string, out *os.File) error {
	fs := flag.NewFlagSet("derive", flag.ContinueOnError)
	mnemonic := fs.String("mnemonic", "", "mnemonic phrase")
	passphrase := fs.String("passphrase", "", "BIP39 passphrase")
	addresses := fs.Int("addresses", 1, "addresses to preview")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*mnemonic) == "" {
		return errors.New("--mnemonic is required")
	}
	if err := ValidateMnemonicShape(*mnemonic); err != nil {
		return err
	}
	if !ValidUTF8(*passphrase) {
		return errors.New("passphrase is not valid UTF-8")
	}
	seed := DeriveSeed(*mnemonic, *passphrase)
	fmt.Fprintf(out, "fingerprint=%s\n", SeedFingerprint(seed))
	for _, addr := range DeriveAddresses(seed, *addresses) {
		fmt.Fprintf(out, "address=%s\n", addr)
	}
	return nil
}

func finishScan(out *os.File, cands []Candidate, format string, addresses int, balancesPath string) error {
	parsed, err := ParseReportFormat(format)
	if err != nil {
		return err
	}
	src, err := loadBalances(balancesPath)
	if err != nil {
		return err
	}
	res := ScanCandidates(cands, src, addresses)
	return RenderReport(out, res, parsed)
}
