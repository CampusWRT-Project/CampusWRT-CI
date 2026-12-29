// SPDX-License-Identifier: MIT
import * as fs from 'fs';
const host=ARGV[0], file='/tmp/campusauth/wg-route.json';
function check(v) { if (!v) die('ambiguous endpoint route\n'); }
function read(cmd) {
	let p=fs.popen('ip -4 -j -N route '+cmd), data=p.read(65537);
	check(p.close()==0 && length(data)<=65536);
	return json(data);
}
function current() {
	let routes=read('show table main exact '+host+'/32');
	check(length(routes)<=1);
	return routes[0];
}
function same(a,b) {
	if (!a || !b || length(keys(a))!=length(keys(b))) return false;
	for (let k,v in a) if (sprintf('%J',v)!=sprintf('%J',b[k])) return false;
	return true;
}
function validate(r) {
	check(match(r.dev,/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/) && !match(r.dev,/^(lo$|wg|tun|tap)/) &&
		r.dev!=ARGV[1] && !length(r.flags) && (!r.gateway || iptoarr(r.gateway)) &&
		(!r.prefsrc || iptoarr(r.prefsrc)) && (!r.metric || type(r.metric)=='int'));
	for (let k in keys(r)) check(index(['dev','dst','gateway','prefsrc','metric','protocol','flags','scope'],k)>=0);
}
function replace(r) {
	let cmd='ip -4 route replace '+host+'/32'+(r.gateway?' via '+r.gateway:'')+' dev '+r.dev+
		(r.prefsrc?' src '+r.prefsrc:'')+(r.metric?' metric '+r.metric:'')+' table main proto '+r.protocol;
	check(system(cmd)==0);
}
let old=current();
if (!old) exit(0);
let defs=read('show table main default');
check(length(defs)==1);
let d=defs[0];
validate(d); validate(old);
if (old.dev==d.dev && old.gateway==d.gateway) exit(0);
check(match(old.protocol || '',/^[0-9]+$/) && (old.dev==ARGV[2] ||
	(old.protocol=='243' && same(old,json(fs.readfile(file) || '{}')))));
for (let f in ['/etc/iproute2/rt_protos','/usr/lib/iproute2/rt_protos',...fs.glob('/etc/iproute2/rt_protos.d/*'),...fs.glob('/usr/lib/iproute2/rt_protos.d/*')])
	check(!match(fs.readfile(f)||'',/(^|\n)\s*243\s/));
for (let r in read('show table all proto 243')) check(same(r,old));
let next={dst:host,dev:d.dev,protocol:'243',flags:[]};
if (d.prefsrc) next.prefsrc=d.prefsrc;
if (d.gateway) next.gateway=d.gateway;
else next.scope='253';
if (old.metric) next.metric=old.metric;
check(same(current(),old));
replace(next);
try {
	check(same(current(),next));
	let effective=read('get '+host)[0];
	check(effective.dev==next.dev && effective.gateway==next.gateway);
	let body=sprintf('%J',next);
	check(fs.writefile(file+'.new',body)==length(body) && fs.rename(file+'.new',file));
} catch(e) {
	if (same(current(),next)) replace(old);
	exit(1);
}
