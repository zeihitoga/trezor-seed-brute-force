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
