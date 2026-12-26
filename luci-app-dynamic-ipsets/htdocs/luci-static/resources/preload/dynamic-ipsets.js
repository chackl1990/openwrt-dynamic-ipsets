'use strict';
'require baseclass';
'require rpc';

// The public ASU builder cannot install our third-party APKs. Filter only
// LuCI's ASU request input. Keep the actual package database and other
// views (including System → Software) untouched.
return baseclass.extend({
	__init__() {
		const path = L.env.dispatchpath || [];
		if (path.slice(0, 3).join('/') !== 'admin/system/attendedsysupgrade')
			return;

		rpc.addInterceptor((msg, req) => {
			if (req?.object !== 'rpc-sys' || req.method !== 'packagelist' ||
			    msg?.result?.[0] !== 0)
				return;

			const packages = msg.result[1]?.packages;
			if (packages && typeof packages === 'object') {
				delete packages['dynamic-ipsets'];
				delete packages['luci-app-dynamic-ipsets'];
			}
		});
	}
});
