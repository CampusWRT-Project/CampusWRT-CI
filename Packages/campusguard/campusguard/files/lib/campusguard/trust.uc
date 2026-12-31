// SPDX-License-Identifier: MIT
import * as fs from 'fs';
import { boot_id, check, record, capture } from './runtime.uc';

export const trust=getenv('CAMPUSWRT_TRUST_DIR') || '/etc/campuswrt';
export function safe_path(path) {
	check(type(path)=='string' && match(path,/^\/[A-Za-z0-9_.+\/-]+$/) &&
		!match(path,/(^|\/)\.\.?(\/|$)/),'unsafe_path');
	return path;
}
export function provisioned(path) {
	let st=fs.lstat(safe_path(path));
	check(st?.type=='file' && st.uid===0 && !(st.mode & 0022),'untrusted_file');
	return path;
}
export function trusted_time() {
	// The time service vouches for this boot, independently of the bundle.
	let stamp=record(provisioned(getenv('CAMPUSWRT_CLOCK') || '/var/run/campuswrt-clock.json'),1024);
	let now=time();
	check(stamp?.boot_id===boot_id() && stamp.synchronized===true &&
		type(stamp.unix_s)=='int' && stamp.unix_s>0 && now>=stamp.unix_s,'clock_untrusted');
	return now;
}
export function canonical(value) {
	if (type(value)=='object') {
		let pairs=[];
		for (let key in sort(keys(value))) push(pairs,sprintf('%J',key)+':'+canonical(value[key]));
		return '{'+join(',',pairs)+'}';
	}
	if (type(value)=='array') return '['+join(',',map(value,canonical))+']';
	return sprintf('%J',value);
}
export function signed_document(path,sig,key) {
	provisioned(key);
	provisioned(path);
	provisioned(sig);
	let raw=fs.readfile(path,131073);
	check(raw && length(raw)<=131072 && fs.stat(sig).size===64,'invalid_envelope');
	let der=capture('openssl pkey -pubin -in '+key+' -pubout -outform DER',64);
	check(length(der)==44 && substr(der,0,12)=="\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00",
		'ed25519_required');
	check(system('openssl pkeyutl -verify -rawin -pubin -inkey '+key+' -in '+path+
		' -sigfile '+sig+' >/dev/null')==0 && raw===fs.readfile(path,131073),'bad_signature');
	let doc=json(raw);
	check(raw===canonical(doc)+'\n','noncanonical');
	return doc;
}
