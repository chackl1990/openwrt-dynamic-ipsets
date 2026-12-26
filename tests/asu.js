// Exercise LuCI's preload interface with the rpc-sys response used by ASU.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const code = fs.readFileSync('luci-app-dynamic-ipsets/htdocs/luci-static/resources/preload/dynamic-ipsets.js', 'utf8');
const load = new Function('L', 'rpc', 'baseclass', code);
let intercept;
function init(path) {
	intercept = null;
	load({env: {dispatchpath: path.split('/')}}, {addInterceptor: fn => intercept = fn},
		{extend: obj => obj}).__init__();
}

init('admin/system/package-manager');
assert.equal(intercept, null);
init('admin/system/attendedsysupgrade/overview');
const pkg = {'dynamic-ipsets': '1', 'luci-app-dynamic-ipsets': '1', 'firewall4': '1', 'dynamic-ipsets-other': '1'};
const req = {object: 'rpc-sys', method: 'packagelist'};
const result = [0, {packages: pkg}];
intercept({result}, {...req, object: 'other'});
intercept({result}, {...req, method: 'other'});
intercept({result: [1, {packages: pkg}]}, req);
intercept({error: {}}, req);
assert.equal(Object.keys(pkg).length, 4);
intercept({result}, req);
assert.deepEqual(pkg, {firewall4: '1', 'dynamic-ipsets-other': '1'});
console.log('LuCI Attended Sysupgrade package filtering passed');
