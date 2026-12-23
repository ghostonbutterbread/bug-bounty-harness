#!/bin/bash
# =============================================================================
# Bug Bounty Harness Setup
# =============================================================================
# Usage: ./setup.sh [OPTIONS]
#
# Options:
#   --init          Initialize directories and install BBH dependencies
#   --install-tools Install checkout-local Python dependencies and helper commands
#   --install-python-deps Install runtime and test dependencies into this checkout's .venv
#   --install-dispatchers Install only lane-safe local command launchers

#   --prompt        Display agent prompt (use --prompt --program NAME for custom)
#   --config        Show current config
#   --help          Show this help message
#
# Environment variables (override config.env):
#   HARNESS_ROOT           - Bug bounty harness repo root (auto-detected)
#   HARNESS_SHARED_BASE    - Base for bounty recon data
#   HARNESS_WORDLISTS      - Wordlists directory

#   LOCAL_BIN_DIR          - User-local command directory
#   RECON_RY_HOME          - recon-ry checkout used by EyeWitness wrapper
#
# Examples:
#   ./setup.sh                           # Full setup (default)
#   ./setup.sh --init                    # Full setup (explicit)
#   ./setup.sh --install-tools           # Install helper commands/deps

#   ./setup.sh --prompt --program xss-lab # Show agent prompt for program

#
# =============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="$SCRIPT_DIR/config.env"
CONFIG_EXAMPLE="$SCRIPT_DIR/config.env.example"

# =============================================================================
# Load config
# =============================================================================

load_config() {
    # Create config from example if missing
    if [ ! -f "$CONFIG_FILE" ]; then
        if [ -f "$CONFIG_EXAMPLE" ]; then
            echo "Creating config.env from config.env.example..."
            cp "$CONFIG_EXAMPLE" "$CONFIG_FILE"
        fi
    fi
    
    # Source config (sets defaults if vars not already set via env)
    if [ -f "$CONFIG_FILE" ]; then
        set -a
        source "$CONFIG_FILE"
        set +a
    fi
    
    # ALWAYS use script location as HARNESS_ROOT (this is the repo root)
    # This ensures scripts work no matter where user clones the repo
    HARNESS_ROOT="$SCRIPT_DIR"
    
    : "${HARNESS_SHARED_BASE:=${HOME}/Shared/web_bounty}"
    : "${HARNESS_WORDLISTS:=/usr/share/wordlists}"

    : "${LOCAL_BIN_DIR:=${HOME}/.local/bin}"
    : "${RECON_RY_HOME:=${HOME}/tools/recon-ry}"
}

# =============================================================================
# Detect OS
# =============================================================================

detect_os() {
    case "$(uname -s)" in
        Darwin*)  echo "macos" ;;
        Linux*)   echo "linux" ;;
        CYGWIN*|MINGW*|MSYS*) echo "windows" ;;
        *)        echo "linux" ;;
    esac
}

# =============================================================================
# Create directories
# =============================================================================

create_directories() {
    echo "Creating directories..."
    
    local dirs=(
        "$HARNESS_SHARED_BASE"
        "$HARNESS_WORDLISTS"
    )
    
    for dir in "${dirs[@]}"; do
        if [ ! -d "$dir" ]; then
            if mkdir -p "$dir" 2>/dev/null; then
                echo "  ✓ $dir"
            else
                echo "  ! $dir (cannot create; set its variable to a writable path)"
                continue
            fi
        else
            echo "  - $dir (exists)"
        fi
    done
    
    echo ""
}


# =============================================================================
# Install local helper commands and tool dependencies
# =============================================================================

install_eyewitness_incremental() {
    echo "Installing EyeWitness incremental helper..."

    if [ ! -x "$RECON_RY_HOME/main.sh" ]; then
        echo "  Error: recon-ry not found at $RECON_RY_HOME"
        echo "  Set RECON_RY_HOME=/path/to/recon-ry and rerun ./setup.sh --install-tools"
        return 1
    fi

    mkdir -p "$LOCAL_BIN_DIR"

    local launcher="$LOCAL_BIN_DIR/eyewitness-incremental"
    cat > "$launcher" <<EOF
#!/usr/bin/env bash
set -euo pipefail

RECON_RY_HOME="\${RECON_RY_HOME:-$RECON_RY_HOME}"

exec "\$RECON_RY_HOME/main.sh" eye_chunks \\
  --eyewitness "\$RECON_RY_HOME/tools/EyeWitness/Python/EyeWitness.py" \\
  --python "\$RECON_RY_HOME/tools/EyeWitness/eyewitness-venv/bin/python" \\
  "\$@"
EOF
    chmod +x "$launcher"
    echo "  ✓ $launcher"

    local eyewitness_dir="$RECON_RY_HOME/tools/EyeWitness"
    if [ ! -f "$eyewitness_dir/Python/EyeWitness.py" ]; then
        echo "  Installing native EyeWitness under recon-ry..."
        mkdir -p "$RECON_RY_HOME/tools"
        if [ -e "$eyewitness_dir" ] && [ ! -d "$eyewitness_dir/.git" ]; then
            echo "  Error: $eyewitness_dir exists but is not a git checkout"
            return 1
        fi
        git clone https://github.com/RedSiege/EyeWitness.git "$eyewitness_dir"
    else
        echo "  - native EyeWitness exists"
    fi

    local venv_dir="$eyewitness_dir/eyewitness-venv"
    local venv_python="$venv_dir/bin/python"
    if [ ! -x "$venv_python" ] || ! "$venv_python" -m pip --version >/dev/null 2>&1; then
        echo "  Creating or repairing EyeWitness Python venv..."
        if ! python3 -m venv --clear "$venv_dir" || ! "$venv_python" -m pip --version >/dev/null 2>&1; then
            install_python_venv_dependency
            python3 -m venv --clear "$venv_dir"
        fi
    fi

    if ! "$venv_python" -c "import selenium" >/dev/null 2>&1; then
        echo "  Installing EyeWitness Python requirements..."
        "$venv_python" -m pip install --upgrade pip
        "$venv_python" -m pip install -r "$eyewitness_dir/setup/requirements.txt"
    else
        echo "  - EyeWitness Python requirements exist"
    fi

    "$venv_python" -c "import selenium; print('  ✓ selenium', selenium.__version__)"

    if command -v chromium >/dev/null 2>&1 || command -v chromium-browser >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1; then
        echo "  ✓ Chromium/Chrome found"
    else
        echo "  ! Chromium/Chrome was not found in PATH; EyeWitness may rely on Selenium Manager or need a browser install"
    fi

    echo ""
}

install_python_venv_dependency() {
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "  Error: python3 venv support is missing and this system does not use apt-get"
        return 1
    fi
    if ! command -v sudo >/dev/null 2>&1 || ! sudo -n true 2>/dev/null; then
        echo "  Error: python3 venv support is missing and passwordless sudo is unavailable"
        echo "  Install python3-venv or python$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')-venv, then rerun ./setup.sh --install-tools"
        return 1
    fi

    local py_version
    py_version="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
    echo "  Installing python${py_version}-venv with apt..."
    sudo apt-get update
    sudo apt-get install -y "python${py_version}-venv" || sudo apt-get install -y python3-venv
}

# Non-login shells (bounded SSH, systemd units) often lack ~/.local/bin on PATH,
# which is where the standalone uv installer puts uv.
resolve_uv() {
    local candidate
    for candidate in "$(command -v uv 2>/dev/null || true)" "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

install_python_dependencies() {
    local venv_python="$SCRIPT_DIR/.venv/bin/python"
    local requirements="$SCRIPT_DIR/requirements.txt"
    local stamp="$SCRIPT_DIR/.venv/.bbh-requirements.sha256"
    local uv_bin

    # A worktree may link .venv to the runtime checkout's environment; installing
    # through that link would change the live shared venv and its install record.
    if [ -L "$SCRIPT_DIR/.venv" ]; then
        echo "  Error: $SCRIPT_DIR/.venv is a link to the shared environment $(readlink -f "$SCRIPT_DIR/.venv")"
        echo "  Refusing to install through it. For a worktree-local venv, run: unlink $SCRIPT_DIR/.venv"
        echo "  then rerun ./setup.sh --install-python-deps"
        return 1
    fi
    if ! uv_bin="$(resolve_uv)"; then
        echo "  Error: uv is required to install BBH Python dependencies"
        echo "  Looked on PATH, then in $HOME/.local/bin/uv and $HOME/.cargo/bin/uv"
        echo "  Install uv, then rerun ./setup.sh --install-python-deps"
        return 1
    fi
    if [ ! -f "$requirements" ]; then
        echo "  Error: BBH dependency manifest is missing: $requirements"
        return 1
    fi

    echo "Installing checkout-local BBH Python dependencies..."
    "$uv_bin" venv --allow-existing --python 3.11 "$SCRIPT_DIR/.venv"
    "$uv_bin" pip install --python "$venv_python" --upgrade-package bounty-core --refresh-package bounty-core -r "$requirements"
    "$venv_python" -c 'import bounty_core; print("  ✓ bounty_core: " + bounty_core.__file__)'
    "$venv_python" "$SCRIPT_DIR/scripts/memory_limit.py" install
    # Record what was installed so scripts/bbh.py can compare content, not mtimes.
    # Write then rename, so a reader never sees a partial record.
    "$venv_python" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' \
        "$requirements" > "$stamp.tmp.$$"
    mv -f "$stamp.tmp.$$" "$stamp"
    echo ""
}

install_tools() {
    install_python_dependencies
    install_dispatchers
    install_eyewitness_incremental
}

install_dispatchers() {
    install_bbh
    install_tool_run
    install_recon_bus
}

refuse_foreign_launcher() {
    local launcher="$1"
    local expected="$2"
    if [ ! -e "$launcher" ] && [ ! -L "$launcher" ]; then
        return 0
    fi
    if [ -L "$launcher" ] && [ "$(readlink -f "$launcher")" = "$(readlink -f "$expected")" ]; then
        return 0
    fi
    if [ -f "$launcher" ] && grep -Fq "# BBH_CHECKOUT=$SCRIPT_DIR" "$launcher"; then
        return 0
    fi
    echo "  Error: refusing to replace $launcher because it belongs to another checkout or tool" >&2
    echo "  Choose a lane-specific LOCAL_BIN_DIR (for example ~/.local/bin/bbh-beta) instead." >&2
    return 1
}

install_bbh() {
    echo "Installing lane-safe bbh launcher..."

    mkdir -p "$LOCAL_BIN_DIR"
    local launcher="$LOCAL_BIN_DIR/bbh"
    refuse_foreign_launcher "$launcher" "$SCRIPT_DIR/scripts/bbh"
    ln -sfn "$SCRIPT_DIR/scripts/bbh" "$launcher"
    echo "  ✓ $launcher -> $SCRIPT_DIR/scripts/bbh"
    echo ""
}

install_tool_run() {
    echo "Installing tool-run helper..."

    mkdir -p "$LOCAL_BIN_DIR"

    local launcher="$LOCAL_BIN_DIR/tool-run"
    cat > "$launcher" <<EOF
#!/usr/bin/env bash
set -euo pipefail

exec "$SCRIPT_DIR/scripts/bbh" scripts/tool_run.py "\$@"
EOF
    chmod +x "$launcher"
    echo "  ✓ $launcher"
    echo ""
}

install_recon_bus() {
    echo "Installing recon-bus helper..."

    mkdir -p "$LOCAL_BIN_DIR"

    local launcher="$LOCAL_BIN_DIR/recon-bus"
    cat > "$launcher" <<EOF
#!/usr/bin/env bash
set -euo pipefail

exec "$SCRIPT_DIR/scripts/bbh" scripts/recon_bus.py "\$@"
EOF
    chmod +x "$launcher"
    echo "  ✓ $launcher"
    echo ""
}

# =============================================================================
# Show config
# =============================================================================

show_config() {
    echo "========================================"
    echo "Bug Bounty Harness - Current Config"
    echo "========================================"
    echo ""
    echo "Config file: $CONFIG_FILE"
    [ -f "$CONFIG_FILE" ] && echo "  (exists)" || echo "  (not found)"
    echo ""
    echo "Paths:"
    echo "  HARNESS_ROOT:        $HARNESS_ROOT (auto-detected)"
    echo "  HARNESS_SHARED_BASE: $HARNESS_SHARED_BASE"
    echo "  HARNESS_WORDLISTS:   $HARNESS_WORDLISTS"

    echo "  LOCAL_BIN_DIR:       $LOCAL_BIN_DIR"
    echo "  RECON_RY_HOME:       $RECON_RY_HOME"
    echo ""
    echo "OS: $(detect_os)"
    echo ""
}

# =============================================================================
# Show agent prompt
# =============================================================================

show_prompt() {
    local program="${1:-}"
    local placeholder="{program}"
    
    if [ -f "$SCRIPT_DIR/agent_shared/AGENT_PROMPT.md" ]; then
        echo ""
        echo "========================================"
        echo "Agent Prompt — Bug Bounty Hunting"
        echo "========================================"
        echo ""
        if [ -n "$program" ]; then
            # Replace placeholder with actual program name
            sed "s|$placeholder|$program|g" "$SCRIPT_DIR/agent_shared/AGENT_PROMPT.md"
        else
            sed "s|$placeholder|PROGRAM_NAME|g" "$SCRIPT_DIR/agent_shared/AGENT_PROMPT.md"
            echo ""
            echo "Tip: Run with --program NAME to customize for a specific program"
        fi
        echo ""
    else
        echo "Error: AGENT_PROMPT.md not found at $SCRIPT_DIR/agent_shared/"
        return 1
    fi
}

# =============================================================================
# Initialize (create dirs + install)
# =============================================================================

install_worktree_hook() {
    git -C "$SCRIPT_DIR" config core.hooksPath "$SCRIPT_DIR/.githooks"
    chmod +x "$SCRIPT_DIR/.githooks/pre-push"
    echo "  ✓ Installed repository worktree lifecycle hook"
}

refresh_checkout() {
    echo "Refreshing this checkout once before setup..."
    if git -C "$SCRIPT_DIR" pull --ff-only; then
        echo "  ✓ Checkout is current"
    else
        echo "  Error: could not fast-forward this checkout; resolve it before setup"
        return 1
    fi
    echo ""
}

init() {
    refresh_checkout
    create_directories
    install_tools
    install_worktree_hook
    
    echo "========================================"
    echo "Setup complete!"
    echo "========================================"
    echo ""
    echo "Next steps:"
    echo "  1. Edit $CONFIG_FILE for your paths (optional)"
    echo "  2. Use Aiskillsync to project canonical skills to agent runtimes."
    echo "  3. Run: ./setup.sh --prompt  (to get agent prompt)"
    echo "  4. Start hunting!"
    echo ""
}

# =============================================================================
# Main
# =============================================================================

main() {
    load_config
    
    # Handle --prompt specially since it takes an argument
    if [ "${1:-}" = "--prompt" ] || [ "${1:-}" = "--show-prompt" ]; then
        # Format: --prompt [--program NAME] or --prompt NAME
        local prompt_arg=""
        if [ "${2:-}" = "--program" ] || [ "${2:-}" = "-p" ]; then
            prompt_arg="${3:-}"
        else
            prompt_arg="${2:-}"
        fi
        show_prompt "$prompt_arg"
        exit 0
    fi
    
    case "${1:-}" in
        --init|-i)
            init
            ;;

        --install-tools|--tools)
            install_tools
            ;;
        --install-python-deps)
            install_python_dependencies
            ;;
        --install-dispatchers)
            install_dispatchers
            ;;
        --config|-c)
            show_config
            ;;
        --help|-h)
            head -30 "${BASH_SOURCE[0]}" | grep "^#" | grep -v "^#!/bin/bash" | sed 's/^# //'
            ;;
        "")
            init
            ;;
        *)
            echo "Unknown option: $1"
            echo "Run: $0 --help"
            exit 1
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
