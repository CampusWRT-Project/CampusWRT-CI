// SPDX-License-Identifier: MIT
// No ubus dependency. These primitives also run during early boot and recovery.
import * as fs from 'fs';

export function check(ok,reason) { if (!ok) die(reason || 'invalid_state'); }
export function boot_id() { return trim(fs.readfile('/proc/sys/kernel/random/boot_id')); }
export function nonce() { return replace(trim(fs.readfile('/proc/sys/kernel/random/uuid')),/-/g,''); }
export function id32(s) { return type(s)=='string' && !!match(s,/^[0-9a-f]{32}$/); }
export function positive(n) { return type(n)=='int' && n>0 && n<=4294967295; }
export function boottime() {
	let t=match(fs.readfile('/proc/uptime') || '',/^([0-9]+)\.([0-9]{2}) /);
	return t ? int(t[1])*1000+int(t[2])*10 : null;
}
export function record(path,limit) {
	let st=fs.lstat(path);
	if (st?.type!='file' || st.size>limit) return null;
	let raw=fs.readfile(path,limit+1);
	if (!raw || length(raw)>limit) return null;
	try { let doc=json(raw); return type(doc)=='object' ? doc : null; }
	catch(e) { return null; }
}
export function private_dir(path) {
	fs.mkdir(path,0700);
	let st=fs.lstat(path);
	check(st?.type=='directory' && st.uid===0 && st.mode===0700,'unsafe_directory');
}
export function publish(path,obj,limit) {
	let body=sprintf('%J',obj), tmp=path+'.'+nonce();
	check(length(body)<=limit,'oversized_state');
	let f=fs.open(tmp,'wx',0600);
	if (!f || f.write(body)!=length(body) || !f.close() || !fs.rename(tmp,path)) {
		fs.unlink(tmp);
		die('publication_failed');
	}
}
export function capture(cmd,limit) {
	let p=fs.popen(cmd);
	check(p,'exec_failed');
	let data=p.read(limit+1);
	check(p.close()===0 && data && length(data)<=limit,'read_failed');
	return data;
}
export function lock_all(timeout_ms) {
	let held=[], end=boottime()+(timeout_ms ?? 2000), dir=getenv('CAMPUSWRT_LOCK_DIR') || '/var/lock';
	while (true) {
		for (let name in ['campuswrt-owner','multidial','campusguard-nft','campusmwan-route']) {
			let f=fs.open(dir+'/'+name+'.lock','a',0600);
			if (!f?.lock('xn')) { f?.close(); break; }
			push(held,f);
		}
		if (length(held)==4) return held;
		while (length(held)) pop(held).close();
		check(boottime()<end,'busy');
		sleep(40);
	}
}
export function unlock_all(held) { while (length(held)) pop(held).close(); }
