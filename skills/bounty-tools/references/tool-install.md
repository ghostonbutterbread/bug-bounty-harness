# Installing an external bounty tool

Load when a tool the run needs is not on `PATH`. A missing tool is an install
step, not a blocker — but do not let install work consume the hunt. Record the
tool version, install method, and any blocker in the lane notes, then get back
to the question the tool was for.

Prefer a packaged install over building from source, and verify the binary
answers before pointing it at a target.

## Availability check

```bash
command -v <tool> || echo "<tool> missing"
go version                                  # for Go-built tools
chromium --version 2>/dev/null || google-chrome --version 2>/dev/null || true
```

Chrome or Chromium is the shared prerequisite for any tool with a JavaScript
rendering or DOM mode.

## Dalfox

Dalfox v3 is Rust-based. Upstream-supported install paths:

```bash
brew install dalfox                         # Homebrew, Linux/macOS
sudo snap install dalfox                    # Ubuntu
yay -S dalfox                               # Arch AUR (or: paru -S dalfox)
nix profile install github:hahwul/dalfox    # Nix (or: nix-shell -p dalfox)
```

If no package install is available, take the latest prebuilt binary from
`https://github.com/hahwul/dalfox/releases`.

```bash
dalfox --version && dalfox --help
```

## Dursgo

Dursgo needs Go 1.23 or newer and builds from source:

```bash
git clone https://github.com/roomkangali/dursgo.git
cd dursgo && go build -o dursgo ./cmd/dursgo
sudo cp dursgo /usr/local/bin/              # optional
```

Its JavaScript rendering and DOM XSS modes need Chrome or Chromium:

```bash
sudo apt-get update && sudo apt-get install -y chromium-browser   # Debian/Ubuntu
sudo yum install -y chromium                                      # RHEL/CentOS
brew install --cask google-chrome                                 # macOS
```

```bash
dursgo -h
dursgo -u http://example.com -s none -c 2 -d 1 -output-json /tmp/dursgo-map.json
```

Which tool answers which question is the calling skill's decision, not this
file's: for XSS discovery that is `xss`'s `references/tool-assisted-discovery.md`.
