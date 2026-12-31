// SPDX-License-Identifier: MIT
import * as fs from 'fs';
import { local_out, witness } from './mwan.uc';
const host=ARGV[0], file='/tmp/campusauth/wg-route.json';
function check(v) { if (!v) die('ambiguous endpoint route\n'); }
function read(cmd) {
	let p=fs.popen('ip -4 -j -N route '+cmd), data=p.read(65537);
	check(p.close()==0 && length(data)<=65536);
	return json(data);
}
function current(addr) {
	let routes=read('show table main exact '+(addr || host)+'/32');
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
	let cmd='ip -4 route replace '+r.dst+'/32'+(r.gateway?' via '+r.gateway:'')+' dev '+r.dev+
		(r.prefsrc?' src '+r.prefsrc:'')+(r.metric?' metric '+r.metric:'')+' table main proto '+r.protocol;
	check(system(cmd)==0);
}
function delegated() {
	let p=local_out();
	check(p && p.dev!=ARGV[1] && !match(p.dev,/^(lo$|wg|tun|tap|gre|sit|ipip|vti)/));
	let proc=fs.popen('ip -j -d link show dev '+p.dev), raw=proc.read(16385);
	check(proc.close()==0 && length(raw)<=16384);
	let link=json(raw)[0];
	check(link.ifindex===p.ifindex && index(link.flags,'UP')>=0 &&
		index(['wireguard','tun','gre','ipip','sit','vti','ip6tnl','vxlan','geneve'],link.linkinfo?.info_kind)<0);
	let defs=filter(read('show table '+p.table+' default'),r=>!r.type);
	let d=defs[0];
	check(length(defs)==1 && d.dev===p.dev && d.protocol==='242' &&
		(d.gateway ?? null)===p.gateway && (!d.prefsrc || d.prefsrc===p.source));
	// MWAN preference 900 gives a delegated main-table /32 precedence
	// over the marked default. Verify the latter independently, then
	// recheck the actual endpoint after the atomic route replacement.
	let probe=witness(read('show table all'),host);
	let out=read('get '+probe+' from '+p.source+' mark '+sprintf('0x%x',(p.slot+1)<<26));
	check(length(out)==1 && out[0].dev===p.dev && int(out[0].table)===p.table &&
		(out[0].gateway ?? null)===p.gateway);
	return {dev:p.dev,gateway:p.gateway,prefsrc:p.source,flags:[]};
}
check(length(iptoarr(host))==4 && arrtoip(iptoarr(host))===host);
let multi=ARGV[3]=='mwan', old=current();
if (!multi && fs.lstat('/tmp/campuswrt/owner-lease.json')) {
	let l=json(fs.readfile('/tmp/campuswrt/owner-lease.json',65537));
	check(l.schema_version===1 && l.phase==='active' && l.owner==='none' &&
		l.boot_id===trim(fs.readfile('/proc/sys/kernel/random/boot_id')));
}

let defs=multi?[delegated()]:read('show table main default');
check(length(defs)==1);
let d=defs[0];
validate(d);
function effective() {
	let out=read('get '+host);
	check(length(out)==1 && out[0].dev===d.dev && out[0].gateway==d.gateway &&
		(!multi || (out[0].prefsrc===d.prefsrc && same(d,delegated()))));
}
let peer=ARGV[4], phase=ARGV[5], st=fs.lstat(file), journal={peer,iface:ARGV[1]};
if (st) {
	check(st.type==='file' && st.uid===0 && st.mode===0600 && st.size<=8192);
	journal=json(fs.readfile(file,8193));
	check(journal.peer===peer && journal.iface===ARGV[1]);
}
function save() {
	let body=sprintf('%J',journal), f=fs.open(file+'.new','w',0600);
	check(length(body)<=8192 && f && f.write(body)==length(body) && f.close() && fs.rename(file+'.new',file));
}
function undo(pair) {
	if (!pair?.owned) return;
	let row=pair.owned, prior=pair.prior;
	check(length(iptoarr(row.dst))===4 && prior.dst===row.dst && match(prior.protocol,/^[0-9]+$/));
	validate(prior);
	if (same(current(row.dst),prior)) return;
	check(same(current(row.dst),row));
	replace(prior);
	check(same(current(row.dst),prior));
}
let a=journal.active, b=journal.candidate;
if (phase==='abort') {
	check(b?.host===host);
	if (a?.owned && a.host===host && b.owned && same(current(),b.owned)) {
		replace(a.owned);
		check(same(current(),a.owned));
	} else undo(b);
	delete journal.candidate;
	save();
	exit(0);
}
if (phase==='commit') {
	check(b?.host===host && b.endpoint===ARGV[6]);
	effective();
	if (b.owned) check(same(current(),b.owned));
	if (a && a.host!==host) {
		undo(a);
		// If journal publication fails, retain the candidate. A retry
		// can observe the already restored A without inventing a writer.
	}
	journal.active=b;
	delete journal.candidate;
	save();
	exit(0);
}
check(phase==='prepare');
if (b) {
	check(b.host===host && b.endpoint===ARGV[6]);
	if (b.owned) check(same(old,b.owned));
	effective();
	exit(0);
}
if (a?.owned) check(same(current(a.host),a.owned));
for (let route in read('show table all proto 243')) {
	// iproute2 omits the protocol selected by the filter.
	if (route.table!=null) { check(int(route.table)===254); delete route.table; }
	check(same({...route,protocol:route.protocol ?? '243'},a?.owned));
}
b={host,endpoint:ARGV[6],previous:ARGV[7],keepalive:ARGV[8]};
if (a?.host===host && a.owned) { b.owned=a.owned; b.prior=a.prior; }
if (old) validate(old);
if (old && (old.dev!==d.dev || old.gateway!=d.gateway || (multi && old.prefsrc!==d.prefsrc))) {
	check(match(old.protocol || '',/^[0-9]+$/) && (old.dev===ARGV[2] || same(old,a?.owned)));
	for (let f in ['/etc/iproute2/rt_protos','/usr/lib/iproute2/rt_protos',...fs.glob('/etc/iproute2/rt_protos.d/*'),...fs.glob('/usr/lib/iproute2/rt_protos.d/*')])
		check(!match(fs.readfile(f)||'',/(^|\n)\s*243\s/));
	let next={dst:host,dev:d.dev,protocol:'243',flags:[]};
	if (d.prefsrc) next.prefsrc=d.prefsrc;
	if (d.gateway) next.gateway=d.gateway;
	else next.scope='253';
	if (old.metric) next.metric=old.metric;
	b.prior=b.prior ?? old;
	b.owned=next;
}
journal.candidate=b;
save();
try {
	if (b.owned && !same(old,b.owned)) {
		check(same(current(),old));
		replace(b.owned);
		check(same(current(),b.owned));
	}
	effective();
} catch(e) {
	if (b.owned && same(current(),b.owned)) replace(old);
	delete journal.candidate;
	save();
	exit(1);
}
