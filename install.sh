#!/bin/bash

echo "=========================================="
echo " SubRecon - Установка зависимостей"
echo "=========================================="
echo ""

USE_VENV=false

if [ -n "$VIRTUAL_ENV" ]; then
    echo "[✓] Virtual environment is already activated: $VIRTUAL_ENV"
    USE_VENV=true
elif [ -d ".venv" ]; then
    echo "[*] Found existing .venv, activating..."
    source .venv/bin/activate
    USE_VENV=true
else
    echo "[*] No virtual environment found. Will install packages globally."
fi

echo "[*] Upgrading pip..."
if [ "$USE_VENV" = true ]; then
    pip install --upgrade pip > /dev/null 2>&1
else
    pip install --upgrade pip --user > /dev/null 2>&1 || pip install --upgrade pip > /dev/null 2>&1
fi

REQUIRED_PACKAGES=("requests")
MISSING_PACKAGES=()

for package in "${REQUIRED_PACKAGES[@]}"; do
    if ! python -c "import ${package}" 2>/dev/null; then
        MISSING_PACKAGES+=("$package")
    fi
done

if [ ${#MISSING_PACKAGES[@]} -eq 0 ]; then
    echo "[✓] All required Python packages are already installed."
else
    echo "[*] Missing Python packages: ${MISSING_PACKAGES[*]}. Installing..."
    if [ "$USE_VENV" = true ]; then
        pip install "${MISSING_PACKAGES[@]}"
    else
        pip install --user "${MISSING_PACKAGES[@]}" || sudo pip install "${MISSING_PACKAGES[@]}"
    fi
    
    if [ $? -eq 0 ]; then
        echo "[✓] Python packages installation complete."
    else
        echo "[!] Error: Failed to install Python packages."
        exit 1
    fi
fi

echo ""
echo "=========================================="
echo " Проверка системных утилит"
echo "=========================================="
echo ""

if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    if command -v apt-get &> /dev/null; then
        PKG_MANAGER="apt"
    elif command -v yum &> /dev/null; then
        PKG_MANAGER="yum"
    elif command -v dnf &> /dev/null; then
        PKG_MANAGER="dnf"
    else
        echo "[!] Unsupported Linux package manager."
        PKG_MANAGER=""
    fi
elif [[ "$OSTYPE" == "darwin"* ]]; then
    if command -v brew &> /dev/null; then
        PKG_MANAGER="brew"
    else
        echo "[!] Homebrew not found."
        PKG_MANAGER=""
    fi
else
    echo "[!] Unsupported operating system."
    exit 1
fi

if ! command -v dig &> /dev/null; then
    echo "[!] 'dig' not found. Installing..."
    if [ "$PKG_MANAGER" == "apt" ]; then
        sudo apt-get update > /dev/null 2>&1 && sudo apt-get install -y dnsutils
    elif [ "$PKG_MANAGER" == "yum" ] || [ "$PKG_MANAGER" == "dnf" ]; then
        sudo $PKG_MANAGER install -y bind-utils
    elif [ "$PKG_MANAGER" == "brew" ]; then
        brew install bind
    fi
else
    echo "[✓] 'dig' is already installed."
fi

if ! command -v whois &> /dev/null; then
    echo "[!] 'whois' not found. Installing..."
    if [ "$PKG_MANAGER" == "apt" ]; then
        sudo apt-get install -y whois
    elif [ "$PKG_MANAGER" == "yum" ] || [ "$PKG_MANAGER" == "dnf" ]; then
        sudo $PKG_MANAGER install -y whois
    elif [ "$PKG_MANAGER" == "brew" ]; then
        brew install whois
    fi
else
    echo "[✓] 'whois' is already installed."
fi

if ! command -v subfinder &> /dev/null; then
    echo "[!] 'subfinder' not found. Installing via package manager..."
    if [ "$PKG_MANAGER" == "apt" ]; then
        sudo apt-get update > /dev/null 2>&1 && sudo apt-get install -y subfinder
    elif [ "$PKG_MANAGER" == "brew" ]; then
        brew install subfinder
    else
        echo "[!] Please install 'subfinder' manually."
    fi
else
    echo "[✓] 'subfinder' is already installed."
fi

echo ""
echo "=========================================="
echo " Установка завершена!"
echo "=========================================="
echo ""
if [ "$USE_VENV" = true ]; then
    echo "Virtual environment is active. To run SubRecon:"
else
    echo "To run SubRecon:"
fi
echo "  python subrecon.py example.com"
echo ""
