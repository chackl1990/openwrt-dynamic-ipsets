# Dynamic IP Sets for OpenWrt

**Restrict a port forward to trusted source IPs, even when those IPs change.** This LuCI app for OpenWrt 25.12+ uses DynDNS names to maintain a source IP allowlist (whitelist) for firewall4.

For example, you want to reach a service at home from your office. Your office ISP changes your public IP periodically. Point a DynDNS name such as `office.example.net` at the **office's public IP** and add that name to a set on your home router. When the DNS record changes, the router updates the allowed sources automatically. The port forward and its destination stay the same.

The app reads DNS records. Your remote network needs its own DynDNS updater. Anyone sharing an allowed public IP can pass the source check, so keep authentication enabled on the forwarded service.

## Install or update over SSH

Connect to your OpenWrt router as root and paste this single line. It downloads both APKs from the latest stable GitHub release, checks their SHA-256 sums and installs them together.

```sh
(set -e; d=$(mktemp -d /tmp/dynsets.XXXXXX); cd "$d"; get() { wget -T 15 -O "$1" "https://github.com/chackl1990/openwrt-dynamic-ipsets/releases/latest/download/$1" || { echo "Download failed: $1. Installation stopped." >&2; exit 1; }; }; get SHA256SUMS; while read -r hash file; do case "$file" in */*|*[!a-zA-Z0-9._-]*) exit 1;; *.apk) get "$file";; esac; done < SHA256SUMS; sha256sum -c SHA256SUMS; apk add --allow-untrusted ./dynamic-ipsets-*.apk ./luci-app-dynamic-ipsets-*.apk)
```

**After installation, press Shift + F5 once to fully reload LuCI.** Open **Network → Dynamic IP Sets**. The service starts automatically.

The APKs are unsigned. Only run this command if you trust this repository. The checksums verify the downloads. Your router needs access to its OpenWrt package feeds for missing dependencies such as `ucode-mod-socket`.

### If wget stops at “Connecting”

Press **Ctrl+C** if the old command is still running. Test the download on the router without installing anything. OpenWrt's wget uses a 15-second connection/request timeout here. A successful request prints two checksums and exits with status 0.

```sh
wget -T 15 -O - https://github.com/chackl1990/openwrt-dynamic-ipsets/releases/latest/download/SHA256SUMS; echo "wget exit code: $?"
```

If GitHub is unreachable from the router, download the latest release ZIP on your computer, extract it and copy both APKs and `SHA256SUMS` to a new directory on the router. Run the following in that directory over SSH:

```sh
sha256sum -c SHA256SUMS && apk add --allow-untrusted ./dynamic-ipsets-*.apk ./luci-app-dynamic-ipsets-*.apk
```

## Set up DynDNS whitelisting in LuCI

1. Open **Network → Dynamic IP Sets**. Under **Source sets**, enter `trustedext` and click **Add**. Names must start with a lowercase letter and contain 1–21 lowercase ASCII letters, digits or underscores.
2. Enable the set. Add `office.example.net` and any other trusted sources, one per row. Use **+** to add and **×** to remove entries. Click **Save**, then **Save & Apply**.
3. Check **Live status** for the expected public addresses. If the forwarding editor was already open, reload it after the firewall reload completes.
4. Go to **Network → Firewall → Port Forwards → Edit → Advanced Settings → Use ipset**. Choose **one** technical name from the suggestions. If you type it, enter the exact name without the comment. Leave **Source IP address** empty unless you need an additional restriction.
5. Click **Save & Apply**. Test a new connection from the allowed network and another from an unlisted network.

| Forward | Use ipset | DNS records |
| --- | --- | --- |
| IPv4 | `trustedext_v4_dyn` | A |
| IPv6 | `trustedext_v6_dyn` | AAAA |

Both sets carry the comment `trustedext [dyn]`. Use separate forwards for each family. Never enter both names as a comma-separated list or invert the match. Any matching entry in the selected set passes the source check. Other rule conditions still apply. Make sure a second unrestricted rule does not expose the same service. Existing connections may stay open after an address is removed.

## Uninstall over SSH

First disable or delete the affected forwards. Removing a source restriction from an enabled forward can expose the service to everyone. Remove all references to the managed sets, then delete the sets in **Network → Dynamic IP Sets** and click **Save & Apply**. This lets the running service remove its firewall definitions.

Run this one-liner in the router's SSH session:

```sh
apk del luci-app-dynamic-ipsets dynamic-ipsets
```

## Supported entries

```text
10.1.0.1
10.0.0.1/24
10.0.0.1-10.0.1.253
2001:db8::1
2001:db8:1::/64
2001:db8::a-2001:db8::ff
any.dyndns.example
```

CIDRs are masked to the network boundary, so `10.0.0.1/24` permits all of `10.0.0.0/24`. Ranges are inclusive. A /0 permits the entire family. Active entries count distinct submitted values before nftables merges intervals. A range counts as one entry.

## DNS behavior

Global settings live in `/etc/config/dynamic_ipsets`. The two record types are independent. Identical host queries are shared across sets. Use only DNS names and resolvers you trust, as a DNS answer can grant access.

| Setting | Default | Behavior |
| --- | --- | --- |
| Primary | 127.0.0.1 | Numeric resolver address, UDP port 53 |
| Backup | 1.1.1.1 | Used only on no response or transport failure. This may disclose internal names to the backup. Set both addresses equal to avoid external fallback. |
| Timeout | 5 seconds | Per resolver |
| Refresh | Automatic | Earliest TTL among returned addresses and CNAME chain, without a floor. A zero TTL can cause high query volume. Custom mode uses whole minutes instead. |
| Retry | 60 seconds | Per failed name and record type |
| Keep stale addresses | 3600 seconds | From the first failed lookup in an uninterrupted failure period. Zero removes immediately. |

A successful answer replaces the entire previous address list for that family. Negative answers, including empty AAAA results on IPv4-only hosts, enter retry mode without contacting the backup. The client requests EDNS responses up to 1232 bytes. Truncated replies count as failures. There is no TCP retry. The in-memory cache is lost on service restart or reboot.

## Firewall lifecycle

The daemon owns named UCI sections such as `dips_trustedext_v4_dyn` with the matching name and comment. Keep those reserved for the app. It uses `src_net` interval sets. Leave their firewall entries empty and do not edit the generated definitions manually. Definition changes require a firewall reload. Address updates use an atomic nft batch per set. Every five seconds the service checks for sets emptied by a firewall reload and restores them from memory.

Disabled and empty sets remain defined with no members. At boot the definitions start empty until populated. Deleting a referenced set is blocked by LuCI. If the app configuration is removed externally, the daemon keeps any referenced managed definition empty. Remove references before deleting sets. Delete unused sets in LuCI before uninstalling. A normal service stop flushes members. If the daemon crashes, kernel entries can persist until procd restarts it. Monitor service and firewall errors.

```sh
/etc/init.d/dynamic-ipsets status
cat /var/run/dynamic-ipsets/status.json
nft list set inet fw4 trustedext_v4_dyn
nft list set inet fw4 trustedext_v6_dyn
fw4 print | grep -F '@trustedext_v'
logread -e dynamic-ipsets
```

## Build and tests

Run `./build.sh` with apk-tools 3.0.5 on Linux. Override `VERSION` to build a new package revision. Outputs are under `dist/`. The GitHub Actions workflow builds pinned host tools, runs tests, and uploads both packages and their checksums.

```sh
ucode tests/model.uc
sh tests/smoke.sh
python3 tests/dns.py
sh tests/firewall.sh /path/to/firewall4
```

Tests use host ucode with fs, socket and UCI, isolated UCI files, recording nft and fw4 stubs, two loopback DNS servers and the upstream firewall4 template test harness. They do not exercise a live router, browser or kernel packet path.
