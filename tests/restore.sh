#!/bin/sh
# Model the sysupgrade keep.d archive and first boot without touching the host.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
cdroot="$root/router"
mkdir -p "$cdroot/etc/init.d" "$cdroot/etc/rc.d" "$cdroot/etc/config" \
	"$cdroot/etc/dynamic-ipsets" "$cdroot/etc/apk/keys" "$cdroot/etc/apk/repositories.d"
for item in config/dynamic_ipsets dynamic-ipsets/public dynamic-ipsets/private \
	dynamic-ipsets/signatures.json dynamic-ipsets/blocked.json apk/keys/dynamic-ipsets.pem \
	apk/repositories.d/dynamic-ipsets.list; do
	echo saved > "$cdroot/etc/$item"
done
cp luci-app-dynamic-ipsets/root/usr/share/dynamic-ipsets/restore.init "$cdroot/etc/init.d/dynamic-ipsets-restore"
chmod +x "$cdroot/etc/init.d/dynamic-ipsets-restore"
ln -s ../init.d/dynamic-ipsets-restore "$cdroot/etc/rc.d/S99dynamic-ipsets-restore"
cat dynamic-ipsets/lib/upgrade/keep.d/* luci-app-dynamic-ipsets/root/lib/upgrade/keep.d/* | sed 's|^/||' > "$root/items"
mkdir "$root/restored"
(cd "$cdroot"; find $(cat "$root/items") \( -type f -o -type l \) | tar cf "$root/backup" -T -)
cd "$root/restored"
tar xf "$root/backup"
test -x etc/rc.d/S99dynamic-ipsets-restore
test -s etc/dynamic-ipsets/blocked.json
sed 's|/etc/|./etc/|g;s|/www/|./www/|g' etc/init.d/dynamic-ipsets-restore > hook
. ./hook
logger() { echo "$*" >> messages; }
sleep() { echo "$1" >> waits; }
apk() {
	echo "$*" >> calls
	case "$*" in
		'info --installed dynamic-ipsets luci-app-dynamic-ipsets') test -f installed ;;
		'-U add dynamic-ipsets luci-app-dynamic-ipsets') test "$(wc -l < waits)" -gt 1 ;;
		*) exit 42 ;;
	esac
}
restore_packages
test "$(wc -l < calls)" = 4
grep -q 'Restored' messages
touch installed
restore_packages
test "$(wc -l < calls)" = 5
mv etc/apk/keys/dynamic-ipsets.pem missing
if restore_packages; then exit 1; fi
test "$(wc -l < calls)" = 5
test "$(cat etc/config/dynamic_ipsets)" = saved
echo 'Backup, signed installation retries and missing-key handling passed'
