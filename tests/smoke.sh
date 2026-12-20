#!/bin/sh
set -eu
root=$(mktemp -d)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" || true; fi; rm -rf "$root"' EXIT
export PATH="$root:$PATH" R="$root"
cp dynamic-ipsets/usr/share/dynamic-ipsets/*.uc "$root/"
sed -i "s|/etc/config|$root|g; s|/etc/dynamic-ipsets|$root/trust|g; s|/var/run/dynamic-ipsets|$root/run|g" "$root/"*.uc
mkdir "$root/run"
cp dynamic-ipsets/etc/config/dynamic_ipsets "$root"
cat >> "$root/dynamic_ipsets" <<'EOT'
config set 'home'
	list entry '10.0.0.1/24'
	list entry '2001:db8::1'
	list entry '10.0.2.1-10.0.3.15'
EOT
echo "config defaults
config ipset 'other'
	option name 'outside_v4_dyn'
	option family 'ipv4'
	list match 'src_ip'" > "$root/firewall"
echo '#!/bin/sh
echo reload >> "$R/log"' > "$root/fw4"
echo '#!/bin/sh
if [ "$1" = list ]; then exit 0; fi
if [ "$1" = destroy ]; then echo "$*" >> "$R/log"; exit 0; fi
cat > "$R/command"
if grep -q "^get element" "$R/command"; then exit 1; fi
cat "$R/command" >> "$R/log"' > "$root/nft"
chmod +x "$root/fw4" "$root/nft"
sed -i 's/check = t+60/check = t+5/' "$root/main.uc"
ucode "$root/sign.uc" init
save_config() {
	ucode "$root/sign.uc" call read | jq --arg action "$1" '
		{base,data:(.base|fromjson|.[0]|
			if $action == "disable" then .home.enabled = "0" else del(.home) end|tojson),confirm:false}' |
		ucode "$root/sign.uc" call save
}
ucode "$root/main.uc" &
pid=$!
sleep 2
cat "$root/firewall" "$root/run/status.json" "$root/log"
grep -q 'src_net' "$root/firewall"
grep -q 'home_v4_dyn { 10.0.0.0/24, 10.0.2.1-10.0.3.15 }' "$root/log"
grep -q 'home_v6_dyn { 2001:db8::1 }' "$root/log"
# The nft stub models an empty set after a firewall reload.
sleep 5
test "$(grep -c 'add element' "$root/log")" = 4
save_config disable | jq -e .ok
kill -HUP "$pid"
sleep 2
test "$(grep -c 'add element' "$root/log")" = 4
test "$(grep -c 'flush set' "$root/log")" = 6
echo "config rule
	option ipset '!home_v4_dyn src'" >> "$root/firewall"
save_config delete | jq -e '.error == "Remove the firewall reference first"'
grep -q 'dips_home_v4_dyn' "$root/firewall"
grep -q 'dips_home_v6_dyn' "$root/firewall"
sed -i '/^config rule/,$d' "$root/firewall"
save_config delete | jq -e .ok
kill -HUP "$pid"
sleep 2
! grep -q 'dips_home_v4_dyn' "$root/firewall" || exit 1
! grep -q 'dips_home_v6_dyn' "$root/firewall" || exit 1
grep -q "destroy set inet fw4 home_v6_dyn" "$root/log"
grep -q 'outside_v4_dyn' "$root/firewall"
if grep -q 'outside_v4_dyn' "$root/log"; then exit 1; fi
kill "$pid"
wait "$pid"
pid=
echo 'Service smoke test passed'
