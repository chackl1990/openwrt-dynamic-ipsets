# Dynamic IP Sets for OpenWrt

**Restrict a port forward to trusted source IPs, DynDNS names or networks registered in selected countries.** This LuCI app for OpenWrt 25.12+ maintains IPv4 and IPv6 source allowlists for firewall4. It tracks changing DynDNS addresses and refreshes country networks daily. A source only needs to match one entry, so adding a country allows all its listed networks alongside your individual entries.

> **Consider using banIP alongside Dynamic IP Sets**, especially when allowing entire countries. Check that the relevant banIP feeds cover inbound forwarded traffic (WAN-Forward). If banIP drops a connection, it stays blocked even when the source matches this app’s allowlist. Check banIP’s own allowlist for exceptions.

For example, you want to reach a service at home from your office. Your office ISP changes your public IP periodically. Point a DynDNS name such as `office.example.net` at the **office's public IP** and add that name to a set on your home router. When the DNS record changes, the router updates the allowed sources automatically. The port forward and its destination stay the same.

The app reads DNS records. Your remote network needs its own DynDNS updater. Anyone sharing an allowed public IP can pass the source check, so keep authentication enabled on the forwarded service.

## Install over SSH

Run this one-liner as root on OpenWrt 25.12+. It downloads the public signing key from GitHub Pages over HTTPS, verifies the signed index, registers a dedicated feed and installs both packages. Only add the key if you trust this publisher. APK trusts keys in its key directory system-wide.

```sh
(set -e; f=https://chackl1990.github.io/openwrt-dynamic-ipsets; k=dynamic-ipsets.pem; i=$f/25.12/packages.adb; mkdir -p /etc/apk/keys /etc/apk/repositories.d; if [ ! -s /etc/apk/keys/$k ]; then d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; wget -T 15 -O "$d/$k" "$f/$k"; wget -T 15 -O "$d/packages.adb" "$i"; apk --keys-dir "$d" verify "$d/packages.adb"; cp "$d/$k" /etc/apk/keys/; fi; echo "$i" > /etc/apk/repositories.d/dynamic-ipsets.list; apk -U add dynamic-ipsets luci-app-dynamic-ipsets)
```

**After installing or updating, wait a few seconds, then press Shift + F5 to fully reload LuCI.** Sign in again if prompted and open **Network → Dynamic IP Sets**. The first installation clears the LuCI menu cache and restarts running rpcd and uhttpd services after APK finishes. This briefly interrupts web access and may end existing LuCI sessions.

The Dynamic IP Sets service starts automatically. Your router also needs its standard OpenWrt feeds for dependencies such as `ucode-mod-socket` and `usign`.

If you installed local APKs previously, run the same command once to register both package names with the feed. The command keeps an existing key. A key change will cause signature verification to fail. Verify the change with the maintainer before replacing a trusted key.

## Update

Upgrades restart Dynamic IP Sets and clear the LuCI menu cache. They leave uhttpd running and preserve LuCI sessions when the app permissions are unchanged. If permissions change or the previous permissions cannot be verified, the upgrade restarts rpcd and you may need to sign in again.

Refresh the package lists under **System → Software** in LuCI to see available upgrades, or run this over SSH:

```sh
apk -U upgrade dynamic-ipsets luci-app-dynamic-ipsets
```

## Signed configuration and recovery

**Before upgrading from 1.2.x or earlier, check your existing sets and DNS settings.** The first upgrade trusts the installed configuration and signs it automatically. Upgrading to 1.3.1 from 1.3.0 also changes LuCI permissions, so rpcd restarts once and you may need to sign in again.

The router generates its own Ed25519 key pair with OpenWrt's `usign`. These keys are separate from the public APK feed key. Each signature covers a named UCI section, including its type and all static options. This includes DNS names, addresses, ranges, selected country codes, enabled state, description and failure policy. Global DNS settings have a separate signature. Resolved addresses, DNS TTLs and downloaded country networks remain dynamic.

Edit the configuration in **Network → Dynamic IP Sets**. **Save** stages changes in LuCI. The pending changes indicator at the top right shows them, including an automatically generated `approval` value. Use **Revert** to discard them or **Save & Apply** to commit. The app signs edited sections when you save and activates the signatures only if the committed configuration matches the signed draft. Direct SSH or UCI edits do not create signatures. Draft signatures live in RAM until Apply or reboot. LuCI's automatic rollback can restore the previous signed configuration for 90 seconds after a normal commit.

**Live status** loads once when you open the page. Select **Refresh status** to read the latest router snapshot. Times and warnings reflect that snapshot. DNS refreshes and firewall updates continue in the background.

- A missing or invalid set signature blocks both address families of the affected set. Invalid global settings block every set. This takes precedence over **Allow all**, including watchdog takeover.
- The worker verifies signatures at startup and when signed configuration, keys, signatures or block records change. LuCI Apply triggers a reload. Unchanged reloads and opening the page skip verification. The worker also compares files every 60 seconds, so changes outside LuCI can take up to a minute to detect. A detected failure stays blocked across restarts even if the old configuration is copied back.
- On a signature warning, reload the page, correct the settings and click **Save & Apply**. Review the proposed configuration and any deletions before choosing **Confirm and re-sign**. Restore missing keys from a trusted backup. Do not approve unexpected changes.

**Protect your backups.** The sysupgrade backup includes `/etc/dynamic-ipsets/` with the private key, public key, signatures and any active block record. Restore it together with `/etc/config/dynamic_ipsets`. The key directory stays on the router after uninstall. Keep backups private.

This protects against changes to the configuration without signing authority. It cannot stop root, an administrator with access to the signing RPC, replacement of the trusted key store or rollback of a complete backup. It does not authenticate answers from DNS or the country data provider. Keep access to LuCI, SSH and backups restricted.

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

## Allow sources by country

Open **Network → Dynamic IP Sets → Edit → Countries**. Select one or more countries, for example **Austria (AT)**, **Germany (DE)** and **Italy (IT)**. Click **Save**, then **Save & Apply**. Check **Live status** for the IPv4 and IPv6 network counts and the last successful download. Use the same family-specific set in the port forward as above.

**Every selected country expands the allowlist.** Any listed network in any selected country can pass, as can any separately entered IP, range or DynDNS address. Leave the address list empty for a country-only set. Leave the country selector empty to restrict access to your individual entries.

The router trusts the aggregated IPverse `country-ip-blocks` data (CC0 1.0), based on regional Internet registry allocations. Registration can differ from physical location. VPNs and proxies can also change the apparent source. Keep authentication enabled.

- The router downloads only selected countries via HTTPS from `raw.githubusercontent.com` using the standard OpenWrt `wget`. Each country is shared across enabled sets and refreshed every 24 hours, independently of DNS TTL.
- Failed or invalid downloads retry hourly. Cached networks expire 72 hours after the last success. The cache lives in RAM. After a service restart, country networks are absent until downloaded and validated again. Other sources remain eligible.
- Large lists can contain tens of thousands of prefixes. Check free RAM on small routers, especially when using the same country in multiple firewall sets.

## Failure policy

Open **Network → Dynamic IP Sets → Edit → Failure policy**. Each set has one policy, evaluated independently for IPv4 and IPv6. Existing and new sets default to **Block all**.

- **Block all** leaves the affected family empty when all usable sources are gone.
- **Allow all** temporarily inserts `0.0.0.0/0` or `::/0` if a source failure leaves that family empty. **Every port forward using that set may become reachable from the entire Internet.** Other firewall restrictions still apply. Keep Block all unless you accept this risk.

A single failing source cannot widen access while another address, network or retained result still matches that family. The service waits for pending sources and their retention periods. DNS failures use **Keep stale addresses** (one hour by default). Country data expires 72 hours after the last success, or 72 hours after the first failure if no download has succeeded. Disabled, deliberately empty and invalid sets stay closed. Initial loading does not trigger Allow all. A successful DNS response without AAAA records leaves an IPv4-only host with no IPv6 access.

The service removes the fallback as soon as normal results return. **Live status** shows the affected IP version and highlights active Allow all in red. The system log records activation and recovery. Changes affect new connections. Established connections can persist.

### Worker watchdog

A separate procd instance checks the worker heartbeat every 60 seconds. After at least 90 seconds without a heartbeat it requests a worker restart. If the worker has not recovered by the next check, the watchdog takes over the managed sets once the worker releases its lock. This service failure follows its own timer, independent of DNS and country retention.

The watchdog permits Allow all only for a previously populated family with unchanged sources and explicit Allow all still enabled. Otherwise it empties the managed set. A normal service stop flushes both families. The watchdog needs working procd, UCI and nftables. If the firewall cannot accept updates, previous kernel entries may persist.

## Uninstall over SSH

First disable or delete the affected forwards. Removing a source restriction from an enabled forward can expose the service to everyone. Remove all references to the managed sets, then delete the sets in **Network → Dynamic IP Sets** and click **Save & Apply**. This lets the running service remove its firewall definitions.

Run this one-liner in the router's SSH session:

```sh
apk del luci-app-dynamic-ipsets dynamic-ipsets && rm -f /etc/apk/repositories.d/dynamic-ipsets.list /etc/apk/keys/dynamic-ipsets.pem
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

CIDRs are masked to the network boundary, so `10.0.0.1/24` permits all of `10.0.0.0/24`. Ranges are inclusive. A /0 permits the entire family. Active entries count submitted values before nftables merges intervals. A range counts as one entry.

## DNS behavior

Global settings live in `/etc/config/dynamic_ipsets`. The two record types are independent. Identical host queries are shared across sets. Use only DNS names and resolvers you trust, as a DNS answer can grant access.

| Setting | Default | Behavior |
| --- | --- | --- |
| Primary | 127.0.0.1 | Numeric resolver address, UDP port 53 |
| Backup | 1.1.1.1 | Used only on no response or transport failure. This may disclose internal names to the backup. Set both addresses equal to avoid external fallback. |
| Timeout | 5 seconds | Per resolver |
| Refresh | Automatic | Earliest TTL among returned addresses and CNAME chain, without a floor. Zero TTL can cause high query volume except for verified local hostnames. Custom mode uses whole minutes instead. |
| Retry | 60 seconds | Per failed name and record type |
| Keep stale addresses | 3600 seconds | From the first failed lookup in an uninterrupted failure period. Zero removes immediately. |

**Local hostnames.** In Automatic mode, the router checks static entries under **Network → DHCP and DNS → Hostnames** (UCI `domain` and `hostrecord`). When a loopback resolver (`127.0.0.1` or `::1`) returns the configured addresses with TTL 0, **Next attempt** shows **On config change**. The same applies to a successful empty answer for a family with no configured address. Each family is queried at service startup and on configuration reload, including **Save & Apply** for DHCP and DNS. After manual UCI edits, reload dnsmasq and then Dynamic IP Sets.

A loopback resolver alone does not identify a static record. Other names follow their DNS TTL. Errors still retry, and a custom refresh interval overrides this behavior.

A successful answer replaces the entire previous address list for that family. A successful empty response (NODATA) clears that family and is checked again after the retry interval or custom refresh interval. NXDOMAIN and other DNS errors enter failure handling without contacting the backup. The client requests EDNS responses up to 1232 bytes. Truncated replies count as failures. There is no TCP retry. The in-memory cache is lost on service restart or reboot.

## Firewall lifecycle

The daemon owns named UCI sections such as `dips_trustedext_v4_dyn` with the matching name and comment. Keep those reserved for the app. It uses `src_net` interval sets. Leave their firewall entries empty and do not edit the generated definitions manually. Definition changes require a firewall reload. Address updates use an atomic nft batch per set. Every 60 seconds the service checks for sets emptied by a firewall reload and restores them from memory.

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

Run `./build.sh` with apk-tools 3.0.5 on Linux. Tests also require `usign` on PATH. Override `VERSION` to build a new package revision. Outputs are under `dist/`. The GitHub Actions workflow builds pinned host tools, runs tests, and uploads both packages and their checksums.

```sh
ucode tests/model.uc
sh tests/smoke.sh
python3 tests/dns.py
python3 tests/watchdog.py
python3 tests/signatures.py
sh tests/countries.sh
sh tests/firewall.sh /path/to/firewall4
```

Tests use host ucode with fs, socket and UCI, isolated UCI files, recording nft and fw4 stubs, two loopback DNS servers and the upstream firewall4 template test harness. They do not exercise a live router, browser or kernel packet path.

## GitHub Pages setup (maintainers only)

From a trusted checkout of `main` on your computer, sign in with GitHub CLI as a repository administrator. With OpenSSL installed, run:

```sh
sh packaging/setup-pages.sh
```

The script generates a private key under `~/.config/openwrt-dynamic-ipsets/` if the Actions secret is missing, sets `APK_PRIVATE_KEY`, enables GitHub Pages with GitHub Actions as its source and starts the feed workflow. Keep the key backed up offline. Never commit it or share it in chat. The script reuses an existing secret and refuses to change an existing branch-based Pages site.

### Publishing a stable release

Publishing a stable release or promoting a pre-release to stable starts **Stable APK release**. GitHub sends both `published` and `released` for direct stable publications, so the workflow listens only for `released`. Pre-releases leave the feed unchanged.

On success, GitHub starts **Signed OpenWrt APK feed** on the default branch (`main`). Keep the `github-pages` environment restricted to `main`. The trigger has no token permissions. The feed workflow uses the scripts on `main` and downloads the latest stable release directly from GitHub.

Upload both versioned APKs and their matching `SHA256SUMS` to the release draft before publishing. The workflow verifies the checksums, signs copies of both APKs and the index, then verifies and fetches both packages before deployment. Original GitHub release assets stay unchanged. Compare the public key fingerprint in the run summary with your local fingerprint on first deployment.

To test the handoff without creating a release, run **Stable APK release** manually on `main`. To retry a deployment, run **Signed OpenWrt APK feed** on `main`. If another workflow publishes with the built-in `GITHUB_TOKEN`, GitHub suppresses the release event. In that case, explicitly dispatch `feed.yml` on `main` after publication.
