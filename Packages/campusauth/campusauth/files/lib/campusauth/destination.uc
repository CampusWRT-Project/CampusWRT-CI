// SPDX-License-Identifier: MIT
// Numeric endpoints only. For webhooks resolve both families once, require
// every answer to be public, then give curl one pinned IPv4 address.
import { stdin } from 'fs';
import * as resolv from 'resolv';
function allowed(host, local) {
	let a=iptoarr(host);
	if (!a) return false;
	if (length(a)==16)
		return !local && (a[0]&224)==32 && !(a[0]==32 && (a[1]==2 ||
			(a[1]==1 && (a[2]<2 || (a[2]==13 && a[3]==184)))));
	let x=a[0], y=a[1], z=a[2];
	let private=x==10 || (x==172 && y>=16 && y<=31) || (x==192 && y==168);
	if (local) return private;
	return !private && x>0 && x<224 && x!=127 && !(x==169 && y==254) &&
		!(x==100 && y>=64 && y<=127) && !(x==192 && (y==0 || y==88)) &&
		!(x==198 && (y==18 || y==19 || (y==51 && z==100))) &&
		!(x==203 && y==0 && z==113);
}
let host=ARGV[1];
if (ARGV[0]=='txt') {
	let raw=stdin.read(4097) || '', answer, malformed=false;
	if (length(raw)>4096) exit(1);
	for (let line in split(raw,'\n')) {
		if (!match(line,/\btext\s*=/)) continue;
		let m=match(line,/\btext\s*=\s*"(\[[0-9a-fA-F:]+\]|[0-9.]+):([1-9][0-9]{0,4})"\s*$/);
		if (!m) { malformed=true; continue; }
		let ip=iptoarr(replace(m[1],/[\[\]]/g,''));
		if (!ip) { malformed=true; continue; }
		let name=arrtoip(ip);
		if (!allowed(name,false)) exit(1);
		if (+m[2]>65535) { malformed=true; continue; }
		let ep=(length(ip)==4?name:'['+name+']')+':'+m[2];
		if (answer && answer!==ep) exit(1);
		answer=ep;
	}
	if (malformed && answer) exit(1);
	if (answer) print(answer);
} else if (ARGV[0]=='endpoint') {
	if (!allowed(host,false)) exit(1);
	print(arrtoip(iptoarr(host)));
} else if (ARGV[0]=='local') {
	if (!allowed(host,true)) exit(1);
	print(host);
} else {
	if (iptoarr(host) || !match(host,/^[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$/)) exit(1);
	let pin=null;
	for (let rr in ['A','AAAA']) {
		let answer=resolv.query(host,{type:rr,timeout:2500,retries:1});
		if (!answer || !length(keys(answer))) exit(1);
		for (let name, records in answer) {
			if (records.rcode && records.rcode!='NOERROR') exit(1);
			for (let ip in records[rr] || []) {
				if (!allowed(ip,false)) exit(1);
				if (rr=='A') pin=ip;
			}
		}
	}
	if (!pin) exit(1);
	print(pin);
}
