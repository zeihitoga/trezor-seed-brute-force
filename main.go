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
