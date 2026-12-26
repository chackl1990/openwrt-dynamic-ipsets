#!/bin/sh
# Exercise the packaged hooks with recording stand-ins for OpenWrt services.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export root
unset IPKG_INSTROOT
extract_hook() {
	apk adbdump "$1" > "$root/dump"
	awk -v hook="$2:" '
		$1 == hook { active=1; next }
		active && !/^    / { exit }
		active { print substr($0, 5) }
	' "$root/dump" | sed -e "s|/usr/share/dynamic-ipsets/restore.init|$root/restore.init|g" \
		-e "s|/etc/init.d/|$root/|g" \
		-e "s|/usr/bin/ucode /usr/share/dynamic-ipsets/sign.uc|$root/bootstrap|g" \
		-e "s|/var/run/dynamic-ipsets-acl.previous|$root/previous|g" \
		-e "s|/usr/share/rpcd/acl.d/luci-app-dynamic-ipsets.json|$root/acl|g" \
		-e "s|/tmp/luci-indexcache|$root/luci-indexcache|g" \
		-e "s|/proc/[^/]*/comm|$root/comm|g" > "$root/$3"
	grep -q '^#!/bin/sh' "$root/$3"
}

echo '#!/bin/sh
echo "$1" >> "$root/migration"' > "$root/bootstrap"
chmod +x "$root/bootstrap"
cat > "$root/restore.init" <<'STUB'
#!/bin/sh
echo "$1" >> "$root/restore-actions"
STUB
for service in dynamic-ipsets rpcd uhttpd; do
	cat > "$root/$service" <<'STUB'
#!/bin/sh
name=${0##*/}
if [ "$1" = running ]; then
	test -f "$root/$name.up"
	exit $?
fi
echo "$name $1" >> "$root/log"
STUB
	chmod +x "$root/$service"
done

version=${VERSION:-$(sed -n 's/^version=.*:-\(.*\)}/\1/p' build.sh)}
acl=luci-app-dynamic-ipsets/root/usr/share/rpcd/acl.d/luci-app-dynamic-ipsets.json
extract_hook "dist/luci-app-dynamic-ipsets-$version.apk" pre-upgrade before
for scenario in install identical reordered changed missing; do
	action=post-upgrade
	if [ "$scenario" = install ]; then action=post-install; fi
	export APK_SCRIPT="$action"
	extract_hook "dist/dynamic-ipsets-$version.apk" "$action" backend
	extract_hook "dist/luci-app-dynamic-ipsets-$version.apk" "$action" ui
	: > "$root/log"
	touch "$root/luci-indexcache.test" "$root/rpcd.up"
	if [ "$action" = post-install ]; then
		IPKG_INSTROOT=/image sh "$root/backend"
		IPKG_INSTROOT=/image sh "$root/ui"
		test ! -s "$root/log"
		test -f "$root/luci-indexcache.test"
		touch "$root/uhttpd.up"
	else
		touch "$root/dynamic-ipsets.up"
		cp "$acl" "$root/acl"
		case "$scenario" in
			reordered) jq -c 'to_entries | map(.value.description = "Other label" | .value.read.uci |= reverse) | from_entries' "$acl" > "$root/acl" ;;
			changed) jq 'del(.[].write)' "$acl" > "$root/acl" ;;
			missing) rm "$root/acl" ;;
		esac
		echo stale > "$root/previous"
		APK_SCRIPT=pre-upgrade sh "$root/before"
		cp "$acl" "$root/acl"
	fi
	if [ "$scenario" = identical ]; then
		sh "$root/backend" 1.3.0-r1 1.2.2-r1
	else
		sh "$root/backend" 1.3.1-r1 1.3.0-r1
	fi
	echo apk > "$root/comm"
	sh "$root/ui"
	test ! -e "$root/luci-indexcache.test"
	test ! -e "$root/previous"
	test "$(head -1 "$root/log")" = 'dynamic-ipsets enable'
	test "$(wc -l < "$root/log")" -eq 2
	echo finished > "$root/comm"
	sleep 5
	if [ "$action" = post-install ]; then
		expected='dynamic-ipsets start
rpcd restart
uhttpd restart'
	elif [ "$scenario" = changed ] || [ "$scenario" = missing ]; then
		expected='dynamic-ipsets restart
rpcd restart'
	else
		expected='dynamic-ipsets restart'
	fi
	echo "$scenario"
	cat "$root/log"
	test "$(tail -n +2 "$root/log")" = "$expected"
done
: > "$root/log"
rm "$root/dynamic-ipsets.up"
sh "$root/backend"
test "$(tail -1 "$root/log")" = 'dynamic-ipsets start'
test "$(grep -c '^init$' "$root/migration")" = 2
test "$(grep -c '^enable$' "$root/restore-actions")" = 5
extract_hook "dist/luci-app-dynamic-ipsets-$version.apk" post-deinstall uninstall
APK_SCRIPT=post-deinstall sh "$root/uninstall"
test "$(tail -1 "$root/restore-actions")" = disable
test ! -e "$root/dynamic-ipsets-restore"
echo 'APK install and upgrade hooks passed'
