#!/usr/bin/env bash
# Uninstall packages that Fluxion installed, without touching pre-existing ones.
set -euo pipefail
cat << 'EOF' > ~/scapy_lab_inspect.py
#!/usr/bin/env python3
import sys
from collections import Counter
from scapy.all import IP, TCP, UDP, rdpcap


def analyze_pcap(pcap_path: str) -> None:
    packets = rdpcap(pcap_path)
    proto_counts = Counter()
    endpoints = Counter()

    for pkt in packets:
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            if TCP in pkt:
                proto_counts["TCP"] += 1
                endpoints[(src, pkt[TCP].sport, dst, pkt[TCP].dport, "TCP")] += 1
            elif UDP in pkt:
                proto_counts["UDP"] += 1
                endpoints[(src, pkt[UDP].sport, dst, pkt[UDP].dport, "UDP")] += 1
            else:
                proto_counts["IP-OTHER"] += 1
        else:
            proto_counts["NON-IP"] += 1

    print(f"File: {pcap_path} | Total packets: {len(packets)}")
    print("Protocol counts:", dict(proto_counts))
    print("Top endpoints (src:sport -> dst:dport proto):")
    for (src, sport, dst, dport, proto), cnt in endpoints.most_common(10):
        print(f"  {src}:{sport} -> {dst}:{dport} [{proto}] : {cnt} pkts")


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python3 ~/scapy_lab_inspect.py <capture.pcap>", file=sys.stderr)
        sys.exit(1)
    analyze_pcap(sys.argv[1])


if __name__ == "__main__":
    main()
EOF
chmod +x ~/scapy_lab_inspect.py
readonly FLUXIONPath=$(dirname "$(readlink -f "$0")")
readonly FLUXIONLibPath="$FLUXIONPath/lib"
readonly InstallerUtilsInstalledPackagesFile="$FLUXIONPath/preferences/installed_packages.list"

if [ $EUID -ne 0 ]; then
  echo "Please run as root to uninstall packages." >&2
  exit 1
fi

if [ ! -s "$InstallerUtilsInstalledPackagesFile" ]; then
  echo "No recorded Fluxion-installed packages to uninstall." >&2
  exit 0
fi

# Load installer utils and managers to detect package manager and helpers.
source "$FLUXIONLibPath/installer/InstallerUtils.sh"

# If no manager was set via sourcing, try to detect.
if [ -z "${PackageManagerCLT:-}" ]; then
  for manager in "$FLUXIONLibPath"/installer/managers/*; do
    source "$manager"
    [ -n "${PackageManagerCLT:-}" ] && break
  done
fi

if [ -z "${PackageManagerCLT:-}" ]; then
  echo "No supported package manager detected; cannot uninstall." >&2
  exit 2
fi

if ! type -t installer_utils_package_installed &>/dev/null; then
  echo "Package detection helper unavailable; aborting." >&2
  exit 3
fi

while IFS= read -r entry; do
  [ -z "$entry" ] && continue
  manager="${entry%%:*}"
  pkg="${entry#*:}"

  # Only attempt removal if the current manager matches the recorded one.
  if [ "$manager" != "$PackageManagerCLT" ]; then
    continue
  fi

  if installer_utils_package_installed "$pkg"; then
    echo "Removing $pkg (installed by Fluxion)" >&2
    $PackageManagerCLT $PackageManagerCLTRemoveOptions "$pkg" || true
  fi

done < "$InstallerUtilsInstalledPackagesFile"

# Cleanup record so repeated runs don't keep trying the same packages.
> "$InstallerUtilsInstalledPackagesFile"

echo "Fluxion uninstall process finished." >&2

# FLUXSCRIPT END
