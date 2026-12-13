#!/usr/bin/env bash
set -Eeuo pipefail

HERMES_COMMIT="2e0157dd930767521e3f9ed1a7f61a7b59a0576d"
HERMES_BRANCH="main"
INSTALL_DIR="$HOME/.hermes/hermes-agent"
INSTALLER_URL="https://hermes-agent.nousresearch.com/install.sh"

export PATH="$HOME/.local/bin:$PATH"

echo "Installing Hermes Agent v1.0.0..."

if [ -x "$HOME/.local/bin/hermes" ] && [ -d "$INSTALL_DIR/.git" ]; then
    CURRENT_COMMIT="$(git -C "$INSTALL_DIR" rev-parse HEAD)"

    if [ "$CURRENT_COMMIT" = "$HERMES_COMMIT" ]; then
        echo "Hermes v1.0.0 is already installed."
        "$HOME/.local/bin/hermes" --version
        exit 0
    fi
fi

curl -fsSL "$INSTALLER_URL" | bash -s -- \
    --branch "$HERMES_BRANCH" \
    --commit "$HERMES_COMMIT" \
    --non-interactive \
    --no-gateway-service

export PATH="$HOME/.local/bin:$PATH"

INSTALLED_COMMIT="$(git -C "$INSTALL_DIR" rev-parse HEAD)"

if [ "$INSTALLED_COMMIT" != "$HERMES_COMMIT" ]; then
    echo "ERROR: Hermes version verification failed."
    exit 1
fi

echo "Hermes installation verified!"
"$HOME/.local/bin/hermes" --version
