#!/bin/sh
# Pass the path to the upstream firewall4 checkout for the target release.
set -eu
cd "$1"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/uci" "$tmp/fs"
for dev in eth0 eth1; do echo 0x1003 > "$tmp/fs/open~_sys_class_net_${dev}_flags.txt"; done
echo 'Linux version 6.12.0 (builder)' > "$tmp/fs/open~_proc_version.txt"
echo '{}' > "$tmp/uci/helpers.json"
cat > "$tmp/uci/firewall.json" <<'JSON'
{
  "zone": [{"name":"wan","device":["eth0"]},{"name":"lan","device":["eth1"]}],
  "ipset": [
    {"name":"home_v4_dyn","comment":"home [dyn]","family":"ipv4","match":["src_net"]},
    {"name":"home_v6_dyn","comment":"home [dyn]","family":"ipv6","match":["src_net"]}
  ],
  "redirect": [
    {"name":"v4","family":"ipv4","target":"DNAT","src":"wan","dest":"lan","src_dport":"4443","proto":"tcp","dest_ip":"192.168.10.3","ipset":"home_v4_dyn","reflection":"0"},
    {"name":"v6","family":"ipv6","target":"DNAT","src":"wan","dest":"lan","src_dport":"4443","proto":"tcp","dest_ip":"2001:db8::3","ipset":"home_v6_dyn","reflection":"0"}
  ]
}
JSON
ucode -S -T, -L./tests/lib -L./root/usr/share/ucode \
	-D MOCK_SEARCH_PATH='["'"$tmp"'", "./tests/mocks"]' -l mocklib -l fw4 - > "$tmp/output" <<'EOF_UC'
{%
	include("./root/usr/share/firewall4/main.uc", {
		getenv: function(key) { if (key == 'ACTION') return 'print'; }
	})
%}
EOF_UC
grep -E 'ip saddr @home_v4_dyn.*dnat' "$tmp/output"
grep -E 'ip6 saddr @home_v6_dyn.*dnat' "$tmp/output"
test "$(grep -c 'auto-merge' "$tmp/output")" -eq 2
