#!/bin/sh
set -eu
root=$(mktemp -d)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" || true; fi; rm -rf "$root"' EXIT
export PATH="$root:$PATH"
cp dynamic-ipsets/usr/share/dynamic-ipsets/*.uc "$root/"
cd "$root"
mkdir run
sed -i "s|/etc/config|$root|g; s|/etc/dynamic-ipsets|$root/trust|g; s|/var/run/dynamic-ipsets|$root/run|g" ./*.uc
echo 'config defaults' > firewall
cat > dynamic_ipsets <<'UCI'
config settings 'global'
config set 'office'
 list entry '10.0.0.1'
 list country 'AT'
 list country 'DE'
 list country 'IT'
config set 'other'
 option country 'AT'
config set 'disabled'
 option enabled '0'
 list country 'FR'
UCI
cat > wget <<'SH'
#!/bin/sh
echo "$5" >> requests
case "$5" in
 */at/aggregated.json) echo '{"countryCode":"AT","exportMode":"aggregated","prefixes":{"ipv4":["192.0.2.0/24"],"ipv6":["2001:db8::/32"]}}' > "$4";;
 */de/aggregated.json) echo '{"countryCode":"DE","exportMode":"aggregated","prefixes":{"ipv4":["0.0.0.0/0"],"ipv6":[]}}' > "$4";;
 *) exit 1;;
esac
SH
echo '#!/bin/sh
if [ "$1" = list ]; then echo "elements ="; else cat >> batch; fi' > nft
echo '#!/bin/sh
exit 0' > fw4
chmod +x wget nft fw4
ucode "$root/sign.uc" init
resign() {
	ucode "$root/sign.uc" call read | jq '{base,data:(.base|fromjson|.[0]|tojson),confirm:true}' |
		ucode "$root/sign.uc" call save | jq -e .ok
}
ucode main.uc &
pid=$!
sleep 6
cat run/status.json
test "$(wc -l < requests)" -eq 3
grep -q 'office_v4_dyn { 10.0.0.1, 192.0.2.0/24 }' batch
grep -q 'other_v6_dyn { 2001:db8::/32 }' batch
grep -q 'Invalid country data' run/status.json
grep -q 'Download failed' run/status.json
if grep -q '0.0.0.0/0' batch; then exit 1; fi
sed -i '/list country/d' dynamic_ipsets
echo reconfigure >> batch
resign
kill -HUP "$pid"
sleep 2
sed -n '/reconfigure/,$p' batch > after
grep -q 'office_v4_dyn { 10.0.0.1 }' after
grep -q 'other_v4_dyn { 192.0.2.0/24 }' after
test "$(wc -l < requests)" -eq 3
kill "$pid"
wait "$pid"
pid=
echo 'Country downloads, sharing, validation, mixed sources and removal passed'
cat > expiry.uc <<'UC'
import { refresh, tick } from './countries.uc';
let c = { code: 'AT' };
refresh(c, { '4': { count: 1 } }, 0);
assert(c.due == 86400);
refresh(c, null, 86400, 'Invalid country data');
assert(c.blocks && c.error && c.due == 90000);
refresh(c, null, 259199, 'Download failed');
tick({ AT: c }, 259199, 'unused');
assert(c.blocks);
tick({ AT: c }, 259200, 'unused');
assert(!c.blocks);
UC
ucode expiry.uc
cat > policy.uc <<'UC'
import { failedEmpty } from './model.uc';
import { refresh } from './countries.uc';
let c = { code: 'AT' };
let g = { enabled: true, countries: [c], queries: [] };
assert(!failedEmpty(g, 4, 1));
refresh(c, null, 10, 'Download failed');
refresh(c, null, 3610, 'Download failed');
assert(!failedEmpty(g, 4, 259209));
assert(failedEmpty(g, 4, 259210));
g.enabled = false;
assert(!failedEmpty(g, 4, 259210));
g.enabled = true;
refresh(c, { '4': { count: 1 }, '6': { count: 0 } }, 259220);
assert(!failedEmpty(g, 6, 259221));
UC
ucode policy.uc
