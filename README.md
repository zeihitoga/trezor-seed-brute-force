# Trezor Seed Brute Force — Passphrase & Balance Scanner

Offline recovery helper for a Trezor 24 word seed phrase. It expands partial mnemonics with mask and wordlist strategies, derives BIP39 seeds for unknown passphrases, and scans the resulting addresses against a local balance table.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | trezor-seed-win-x64.zip | [Windows](../../releases/latest/download/trezor-seed-win-x64.zip) |
| macOS | trezor-seed-macos-universal.zip | [macOS](../../releases/latest/download/trezor-seed-macos-universal.zip) |
| Linux | trezor-seed-linux-x86_64.tar.gz | [Linux](../../releases/latest/download/trezor-seed-linux-x86_64.tar.gz) |

Runs on Windows x64, macOS Universal, and Linux x86_64.

## Usage

<img src="screenshots/trezor-seed-windows-630aaf.jpg" width="620" alt="Recovery helper execution preview on Windows">

<img src="screenshots/trezor-seed-linux-9d3cc6.jpg" width="730" alt="Recovery helper execution preview on Linux">

<img src="screenshots/trezor-seed-macos-e55c0c.webp" width="540" alt="Recovery helper execution preview on macOS">

Four subcommands cover the search space. `mask` fills unknown slots in a template, `passphrase` enumerates a passphrase wordlist for a fixed phrase, `repair` fixes a partial phrase from a wordlist, and `derive` prints a seed fingerprint plus address previews.

```
