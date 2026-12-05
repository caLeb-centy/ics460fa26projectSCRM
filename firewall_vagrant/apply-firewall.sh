set -e

if [ $# -ne 1 ]; then
    echo "Usage: $0 <firewall-config-file>"
    exit 1
fi

CONFIG_FILE="$1"

if [ ! -f "$CONFIG_FILE" ]; then
    echo "Firewall config file not found: $CONFIG_FILE"
    exit 1
fi

echo "Resetting firewall before applying new configuration..."
/usr/local/bin/reset-firewall

echo "Applying firewall configuration..."

iptables-restore < "$CONFIG_FILE"

echo "Firewall configuration applied successfully."