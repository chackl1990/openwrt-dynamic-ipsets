# Dynamic IP Sets for OpenWrt

English LuCI app and procd service for OpenWrt 25.12+ with firewall4. Each logical set supplies two source address sets in the existing **Use ipset** selector. The app does not patch LuCI or create port forwards.

## Install

Download both noarch APKs and SHA256SUMS from the same GitHub Actions artifact or local build. Back up your router and use a local management connection for the first test. Copy the three files to a dedicated directory on the router, then run there:

```sh
sha256sum -c SHA256SUMS &&
apk add --allow-untrusted ./dynamic-ipsets-*.apk ./luci-app-dynamic-ipsets-*.apk
```

These local packages are unsigned. Only install artifacts from a trusted source. Checksums check the transfer, not the identity of the builder. The router needs access to its matching OpenWrt package feeds for missing dependencies, particularly **ucode-mod-socket**. The app uses ucode, UCI, fs, socket, nftables, rpcd-mod-file and LuCI. No Lua, Python, dig or cron is needed on the router.

Sign back in to LuCI or refresh the page after installation. The init script is enabled and started automatically.

## Use

1. Open **Network → Dynamic IP Sets**. Create a set such as `home` (1–21 lowercase ASCII letters, digits or underscores, starting with a letter). Enter a description if desired. Add one value per row with **+** and remove a row with **×**.
2. Select **Save & Apply**. Verify the live status. The service creates `home_v4_dyn` and `home_v6_dyn` with comment `home [dyn]`. Allow the firewall reload to complete before opening the forwarding editor.
3. Open **Network → Firewall → Port Forwards**, edit a forward, and select **Advanced Settings → Use ipset**. Choose the set matching the forward's address family. Save and apply. Use separate forwards for each family. Do not invert the match.
4. Check new connections from both a listed source and an unlisted source. Membership in any entry of the selected set satisfies the source check. Other rule conditions still apply. Other matching forwards or rules can independently allow traffic. Existing conntrack sessions are not terminated by a set change.

Example entries:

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

The daemon owns named UCI sections such as `dips_home_v4_dyn` with the matching name and comment. Keep those reserved for the app. It uses `src_net` interval sets. Leave their firewall entries empty and do not edit the generated definitions manually. Definition changes require a firewall reload. Address updates use an atomic nft batch per set. Every five seconds the service checks for sets emptied by a firewall reload and restores them from memory.

Disabled and empty sets remain defined with no members. At boot the definitions start empty until populated. Deleting a referenced set is blocked by LuCI. If the app configuration is removed externally, the daemon keeps any referenced managed definition empty. Remove references before deleting sets. Delete unused sets in LuCI before uninstalling. A normal service stop flushes members. If the daemon crashes, kernel entries can persist until procd restarts it. Monitor service and firewall errors.

```sh
/etc/init.d/dynamic-ipsets status
cat /var/run/dynamic-ipsets/status.json
nft list set inet fw4 home_v4_dyn
nft list set inet fw4 home_v6_dyn
fw4 print | grep -F '@home_v'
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
