#!/usr/bin/env bash
# The server's public IPv4 for client configurations (0.38).
#  1. An address of the server's own interfaces that is public: no outside service is asked at all.
#  2. Behind NAT (a cloud with a private address on the interface): several services in turn, the first
#     valid answer wins, so one service that is down or blocked does not leave the field empty.
# Usage: source it and call awg31_public_ipv4 [uplink]; prints the address or nothing.

AWG31_IP_SOURCES="${AWG31_IP_SOURCES:-https://ipv4.icanhazip.com https://checkip.amazonaws.com https://api.ipify.org https://ifconfig.me/ip}"

awg31_ipv4_is_public() {
    python3 -c 'import ipaddress,sys
try: a=ipaddress.IPv4Address(sys.argv[1])
except ValueError: sys.exit(1)
sys.exit(0 if a.is_global else 1)' "$1" 2>/dev/null
}

awg31_public_ipv4() {
    local uplink="${1:-}" address source answer
    # The uplink first, then every other interface: some servers carry the public address on a second one.
    for address in $( { [[ -n "$uplink" ]] && ip -4 -o addr show dev "$uplink" scope global 2>/dev/null; ip -4 -o addr show scope global 2>/dev/null; } |
                      awk '{split($4,a,"/"); print a[1]}'); do
        if awg31_ipv4_is_public "$address"; then printf '%s\n' "$address"; return 0; fi
    done
    for source in $AWG31_IP_SOURCES; do
        answer="$(curl -4fsS --connect-timeout 3 --max-time 5 "$source" 2>/dev/null | tr -d '[:space:]')" || continue
        if awg31_ipv4_is_public "$answer"; then printf '%s\n' "$answer"; return 0; fi
    done
    return 1
}
