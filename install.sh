#!/bin/sh
# Install or re-install the firewall on CentOS / Rocky / Alma / RHEL 9+ or Ubuntu 22.04+ / Debian, as root:
#   curl -fsSL https://raw.githubusercontent.com/nicholasykp88/firewall/main/install.sh | bash
# Installs git, nftables and PyYAML, clones (or updates) /scripts/firewall, then runs `firewall.py install`,
# which asks about every port and installs the services only after you type yes.
set -eu
REPO=https://github.com/nicholasykp88/firewall.git
DIR=/scripts/firewall

too_old() {
    echo "Python $(python3 -V 2>&1) is too old: the firewall needs 3.9 or newer (CentOS 7 and Ubuntu 20.04 cannot run it)."
    exit 1
}

[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
if command -v python3 >/dev/null; then
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || too_old
fi

. /etc/os-release
case " $ID ${ID_LIKE:-} " in
    *" debian "* | *" ubuntu "*) family=debian; yaml_package=python3-yaml ;;
    *" rhel "* | *" centos "* | *" fedora "*) family=rhel; yaml_package=python3-pyyaml ;;
    *)
        echo "Unknown system '$ID': install git, nftables, Python 3.9+ and PyYAML, clone $REPO to $DIR,"
        echo "then run: python3 $DIR/firewall.py install"
        exit 1 ;;
esac

# Only what is missing is installed; packages already on the server are never upgraded.
missing=""
command -v git >/dev/null || missing="$missing git"
command -v nft >/dev/null || missing="$missing nftables"
command -v python3 >/dev/null || missing="$missing python3"
python3 -c 'import yaml' 2>/dev/null || missing="$missing $yaml_package"
if [ -n "$missing" ]; then
    echo "Installing:$missing"
    if [ "$family" = debian ]; then
        apt-get update -q
        apt-get install -y -q $missing
    else
        dnf install -y -q $missing
    fi
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || too_old

if [ -d "$DIR/.git" ]; then
    git -C "$DIR" pull --ff-only
else
    mkdir -p "$(dirname "$DIR")"
    git clone "$REPO" "$DIR"
fi
# curl | bash makes the script the input; the questions must come from the keyboard.
exec python3 "$DIR/firewall.py" install < /dev/tty
