// SPDX-License-Identifier: MIT
// Called with the owner + Guard locks held. Never infer ownership from a
// priority, table number or protocol alone. Only replay our finite grammar.
import * as fs from 'fs';
const path = '/tmp/campusguard/owned-routes.json';
const boot = trim(fs.readfile('/proc/sys/kernel/random/boot_id'));
const saved=fs.lstat(path);
if (saved && (saved.type!='file' || saved.uid!=0 || saved.mode!=0600 || saved.size>65536))
	die('unsafe journal\n');
const prior = saved ? json(fs.readfile(path, 65537)) :
	{schema_version:1, boot_id:boot, owner_generation:0, exact_rules:[], exact_routes:[], native:[]};
const lease=json(fs.readfile('/tmp/campuswrt/owner-lease.json',65537) || '{}');
if (lease.boot_id!==boot || lease.owner!=='guard' ||
    (lease.phase!=='active' && lease.phase!=='activating')) die('missing_guard_lease');
const generation = lease.owner_generation;
function check(ok) { if (!ok) die('route conflict or unverifiable state\n'); }
function dump(cmd) {
	let p = fs.popen('ip -j -N -4 ' + cmd);
	let data = p.read(65537);
	check(p.close() === 0 && length(data) <= 65536);
	let rows = json(data);
	check(type(rows) == 'array');
	return rows;
}
function devindex(d) {
	check(match(d, /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/));
	let n = dump('link show dev '+d)[0].ifindex;
	check(n > 0);
	return n;
}
function equal(a,b) { return sprintf('%J',a) == sprintf('%J',b); }
function contains(a,x) { return length(filter(a, y => equal(x,y))) == 1; }
function route(table,prefix,dev,gw,metric) {
	return {dst:prefix, ...(dev ? {dev} : {type:'6'}), ...(gw ? {gateway:gw} : {}),
		table:''+table,protocol:'241', ...(metric ? {metric} : {}), ...(dev && !gw ? {scope:'253'} : {}),flags:[]};
}
function rule(table,i,addr) {
	return {priority:(addr ? 110 : 100)+i,src:addr || 'all',
		...(addr ? {} : {fwmark:i ? '0x20000000' : '0x10000000',fwmask:'0xf0000000'}),table:''+table};
}
function normalized(x) {
	let r = {};
	for (let k in sort(keys(x))) r[k]=x[k];
	return r;
}
function matches(a,x) { return filter(a,y => equal(normalized(x),normalized(y))); }
function command(x,verb) {
	check(match(x.table,/^[1-9][0-9]{0,9}$/) && int(x.table) >= 256);
	let cmd;
	if (x.priority) {
		let i = x.priority % 10;
		check(i <= 1 && equal(x,rule(x.table,i,x.src == 'all' ? null : x.src)));
		check(x.src == 'all' || iptoarr(x.src) && length(iptoarr(x.src)) == 4);
		cmd = 'rule '+verb+' pref '+x.priority+(x.fwmark ?
			' fwmark '+x.fwmark+'/'+x.fwmask : ' from '+x.src)+' table '+x.table;
	} else {
		check(!x.metric || (!x.dev && x.dst=='default' && x.metric===9999));
		check(equal(x,route(x.table,x.dst,x.dev,x.gateway,x.metric)));
		check(x.dst == 'default' || match(x.dst,/^[0-9.]+(\/[0-9]+)?$/));
		if (x.dev) devindex(x.dev);
		if (x.gateway) check(match(x.gateway,/^[0-9.]+$/));
		cmd = 'route '+verb+(x.dev ? ' ' : ' blackhole ')+x.dst+
			(x.gateway ? ' via '+x.gateway : '')+(x.dev ? ' dev '+x.dev : '')+
			(x.metric ? ' metric '+x.metric : '')+' table '+x.table+' proto 241';
	}
	return 'ip -4 '+cmd;
}
check(prior.boot_id == boot && prior.schema_version == 1 && generation > 0 &&
	type(prior.exact_rules)=='array' && type(prior.exact_routes)=='array' &&
	length(prior.exact_rules)<=64 && length(prior.exact_routes)<=128);
function exact(x,gen,idx) {
	let base={owner:'guard',owner_generation:gen,family:4,table:int(x.table)};
	if (x.priority) return {...base,pref:x.priority,src:x.src=='all'?null:x.src,dst:null,
		iif:null,oif:null,value:x.fwmark ?? null,mask:x.fwmask ?? null,
		action:'lookup',suppress_prefixlength:null};
	return {...base,protocol:241,prefix:x.dst,type:x.dev?'unicast':'blackhole',
		metric:x.metric ?? 0,scope:x.scope=='253'?'link':'global',src:null,gateway:x.gateway ?? null,
		dev:x.dev ?? null,ifindex:idx ?? null,onlink:false};
}
check(type(prior.native)=='array' && length(prior.native)==length(prior.exact_routes)+length(prior.exact_rules));
let old = prior.native, wanted = [];
let rules = dump('rule show'), routes = dump('route show table all');
check(length(filter(rules,r=>r.priority==0 && r.table=='255'))==1 &&
	length(filter(rules,r=>r.priority==32766 && r.table=='254'))==1);
for (let x in old) {
	if (x.priority) {
		check(length(filter(rules,r=>r.priority==x.priority && r.table==x.table))<=1);
	} else check(length(filter(routes,r=>r.table==x.table && r.dst==x.dst && (r.metric ?? 0)==(x.metric ?? 0) && r.protocol=='241'))<=1);
	check(contains(x.priority?prior.exact_rules:prior.exact_routes,
		exact(x,prior.owner_generation,prior.ifindices[x.dev])));
	// Vanished devices can leave rules behind. Never trust a reused ifindex.
	if (!x.dev || length(matches(routes,x))) command(x,'del');
	check(contains(old,x));
	let rows=matches(x.priority ? rules : routes,x);
	check(length(rows)<=1);
	if (x.dev && length(rows)) check(prior.ifindices[x.dev] == devindex(x.dev));
}
old = filter(old,x => length(matches(x.priority ? rules : routes,x)));
if (ARGV[0] == 'refresh') {
	for (let file in ['/etc/iproute2/rt_protos','/usr/lib/iproute2/rt_protos',
		...fs.glob('/etc/iproute2/rt_protos.d/*'),...fs.glob('/usr/lib/iproute2/rt_protos.d/*')])
		check(!match(fs.readfile(file) || '',/(^|\n)\s*241\s/));
	for (let r in routes) if (r.protocol == '241') check(length(matches(old,r))==1);
	for (let i in [0,1]) {
		let t=ARGV[1+i], dev=ARGV[4+i*3], addr=ARGV[5+i*3], gw=ARGV[6+i*3];
		check(int(t)>=256 && (int(t)<1000 || int(t)>1023));
		for (let r in routes) if (r.table==t) check(length(matches(old,r))==1);
		for (let r in rules) if (r.table==t || ((r.priority==100+i || r.priority==110+i) && !r.fwmark && r.src=='all') ||
		    (r.fwmark && !((hex(r.fwmark)^((i+1)<<28)) & (r.fwmask ? hex(r.fwmask) : 0xffffffff) & 0xf0000000)))
			check(length(matches(old,r))==1);
		if (dev) devindex(dev);
		if (!dev || !addr || (!gw && !match(dev,/^(ppp|l2tp-|wg)/))) {
			if (ARGV[3]!='strict') continue;
			dev=null; addr=null; gw=null;
		}
		for (let d in [ARGV[10],dev]) {
			if (!d) continue;
			devindex(d);
			for (let r in routes) if (r.dev==d && r.protocol=='2' && r.scope=='253' &&
			    (!r.table || r.table=='254')) push(wanted,route(t,r.dst,d));
		}
		// Keep a lower-precedence blackhole on both strict paths even
		// while up, so a disappearing uplink cannot leak via main.
		if (ARGV[3]=='strict') push(wanted,route(t,'default',null,null,9999));
		if (dev) push(wanted,route(t,'default',dev,gw));
		push(wanted,rule(t,i));
		if (addr) push(wanted,rule(t,i,addr));
	}
} else check(ARGV[0]=='clear');
let journal={schema_version:1,boot_id:boot,owner_generation:generation,ifindices:{},native:wanted,exact_rules:[],exact_routes:[]};
for (let x in wanted) {
	command(x,'add');
	check(contains(wanted,x));
	if (x.dev) journal.ifindices[x.dev]=devindex(x.dev);
	push(x.priority ? journal.exact_rules : journal.exact_routes,exact(x,generation,journal.ifindices[x.dev]));
}
let undo=[];
function change(x,verb) {
	let present=matches(dump(x.priority ? 'rule show' : 'route show table all'),x);
	check(length(present)==(verb=='del' ? 1 : 0));
	if (verb=='del' && !x.priority) {
		// Delete only a journalled tuple. ip-full 7.3 may report a
		// terminated dump for a vanished FIB. Never infer absence from
		// stderr or flush a table containing another writer's routes.
		let p=fs.popen(command(x,verb)+' 2>&1');
		let msg=p.read(4097) || '';
		if (p.close()!==0) {
			check(length(msg)<=4096 && match(msg,/FIB table does not exist|Flush terminated|Dump terminated/));
			check(!length(matches(dump('route show table all'),x)));
			return;
		}
	} else check(system(command(x,verb))==0);
	unshift(undo, command(x,verb=='add' ? 'del' : 'add'));
}
try {
	// Add new paths before retiring selectors. A conflicting route key fails
	// closed (ip add, never replace), preserving the usable predecessor.
	for (let x in wanted) if (!x.priority && !contains(old,x)) change(x,'add');
	for (let x in old) if (x.priority && !contains(wanted,x)) change(x,'del');
	for (let x in wanted) if (x.priority && !contains(old,x)) change(x,'add');
	for (let x in old) if (!x.priority && !contains(wanted,x)) change(x,'del');
	routes=dump('route show table all'); rules=dump('rule show');
	for (let x in wanted) {
		check(length(matches(x.priority ? rules : routes,x))==1);
		if (x.dev && x.dst=='default') {
			let lookup=dump('route get 198.51.100.2 mark '+(x.table==ARGV[1]?'0x10000000':'0x20000000'));
			check(lookup[0].dev==x.dev && lookup[0].table==x.table);
		}
	}
	for (let x in old) if (!contains(wanted,x)) check(!length(matches(x.priority ? rules : routes,x)));
	let data=sprintf('%J',journal);
	check(length(data)<=65536 && fs.writefile(path+'.new',data)==length(data) && fs.rename(path+'.new',path));
} catch(e) {
	for (let cmd in undo) if (system(cmd)) warn('route rollback requires repair\n');
	die(e.message);
}
