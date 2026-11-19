#!/bin/bash

set -e

echo "Updating package list..."
apt-get update

echo "Installing firewall testing dependencies..."
apt-get install -y \
    iptables \
    nmap \
    openssh-server \
    python3 \
    curl

echo "Enabling SSH..."
systemctl enable ssh
systemctl start ssh

echo "Resetting firewall..."
iptables -F
iptables -X

iptables -t nat -F
iptables -t nat -X

iptables -t mangle -F
iptables -t mangle -X

iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT

cp /vagrant/reset-firewall.sh /usr/local/bin/reset-firewall
chmod +x /usr/local/bin/reset-firewall

cp /vagrant/apply-firewall.sh /usr/local/bin/apply-firewall
chmod +x /usr/local/bin/apply-firewall

echo "Firewall worker provisioning complete."