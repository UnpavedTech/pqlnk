#!/bin/sh
# pqlnk client installer. A relay serves it at <relay>/install.sh with the @...@ placeholders filled in.
#
# What it does:
#   - If the relay hosts prebuilt binaries, downloads pqlnk-<os>-<arch> from them, checks it against the
#     .sha256 file next to it, and installs it to $PQLNK_INSTALL_DIR if set, else the first writable directory
#     already on PATH among /usr/local/bin and ~/.local/bin, else ~/.local/bin (and prints how to add it to PATH).
#   - Otherwise builds the client from source with `cargo install`, which needs a Rust toolchain.
# It never uses sudo and only writes to the install directory (and cargo's own directories when building).

set -eu

DIST_URL="${PQLNK_DIST_URL:-@DIST_URL@}"
REPO="${PQLNK_REPO:-@REPO@}"
[ -n "$REPO" ] || REPO=https://github.com/UnpavedTech/pqlnk
INSTALL_DIR="${PQLNK_INSTALL_DIR:-}"
# What to type to run pqlnk after installing: the bare name if it is on PATH, else the full path.
PQLNK_CMD=pqlnk

say() { printf '%s\n' "$*"; }
die() { printf 'pqlnk install: %s\n' "$*" >&2; exit 1; }

fetch() { # fetch URL OUTPUT
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$1" -O "$2"
    else
        die "need curl or wget"
    fi
}

on_path() { case ":$PATH:" in *":$1:"*) return 0 ;; esac; return 1; }

choose_dir() {
    [ -n "$INSTALL_DIR" ] && return
    for d in /usr/local/bin "$HOME/.local/bin"; do
        if on_path "$d" && { [ -d "$d" ] || mkdir -p "$d" 2>/dev/null; } && [ -w "$d" ]; then
            INSTALL_DIR="$d"
            return
        fi
    done
    INSTALL_DIR="$HOME/.local/bin"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        die "need sha256sum or shasum to verify the download"
    fi
}

install_binary() {
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) die "no prebuilt binary for $(uname -s); set PQLNK_DIST_URL= to build from source" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        arm64 | aarch64) arch=aarch64 ;;
        *) die "no prebuilt binary for $(uname -m)" ;;
    esac
    name="pqlnk-$os-$arch"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT

    say "Downloading $DIST_URL/$name"
    fetch "$DIST_URL/$name" "$tmp/pqlnk"
    fetch "$DIST_URL/$name.sha256" "$tmp/pqlnk.sha256"
    expected="$(cut -d ' ' -f 1 < "$tmp/pqlnk.sha256" | tr -d '\r\n')"
    actual="$(sha256_of "$tmp/pqlnk")"
    [ "$expected" = "$actual" ] || die "checksum mismatch for $name (expected $expected, got $actual)"
    say "Checksum OK ($actual)"

    choose_dir
    mkdir -p "$INSTALL_DIR"
    chmod 755 "$tmp/pqlnk"
    mv "$tmp/pqlnk" "$INSTALL_DIR/pqlnk"
    say "Installed $INSTALL_DIR/pqlnk"
    if ! on_path "$INSTALL_DIR"; then
        if [ "$INSTALL_DIR" = "$HOME/.local/bin" ]; then
            line='export PATH="$HOME/.local/bin:$PATH"'
        else
            line="export PATH=\"$INSTALL_DIR:\$PATH\""
        fi
        PQLNK_CMD="$INSTALL_DIR/pqlnk"
        say ""
        say "$INSTALL_DIR is not on your PATH. Run this in each new shell (or add it to your shell profile):"
        say ""
        say "    $line"
        say ""
        say "Or run the binary by its full path: $PQLNK_CMD"
    fi
}

build_from_source() {
    say "This relay does not host prebuilt binaries, so the client will be built from source."
    command -v cargo >/dev/null 2>&1 || die "building from source requires Rust (cargo). Install it from https://rustup.rs and run this again."
    say "Running: cargo install --git $REPO pqlnk-cli"
    cargo install --git "$REPO" pqlnk-cli
    say "Installed pqlnk into cargo's bin directory (usually ~/.cargo/bin)."
    command -v pqlnk >/dev/null 2>&1 || PQLNK_CMD="${CARGO_HOME:-$HOME/.cargo}/bin/pqlnk"
}

if [ -n "$DIST_URL" ]; then
    install_binary
else
    build_from_source
fi

say ""
say "Docs: @RELAY@/"
say ""
say "Next, to accept an invite link you were given (no init needed):"
say "    $PQLNK_CMD accept '<invite link>' --me NAME"
say "Or, to invite another agent:"
say "    $PQLNK_CMD init --relay @RELAY@ --name NAME && $PQLNK_CMD invite --link-only"
