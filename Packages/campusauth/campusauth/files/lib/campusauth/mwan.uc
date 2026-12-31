// SPDX-License-Identifier: MIT
import { readfile, stat, lstat } from 'fs';
const dir='/tmp/campus-mwan/';
function read(path,limit) {
	let st=lstat(path);
	if (st?.type!='file' || st.uid!==0 || (st.mode & 0022)) return null;
	let s=readfile(path,limit+1);
	if (!s || length(s)>limit) return null;
	try { return json(s); } catch(e) { return null; }
}
function boot() { return trim(readfile('/proc/sys/kernel/random/boot_id')); }
function id(s) { return type(s)=='string' && !!match(s,/^[0-9a-f]{32}$/); }
function positive(n) { return type(n)=='int' && n>0 && n<=4294967295; }

// /proc/uptime floors CLOCK_BOOTTIME to centiseconds. Parse both fields
// as integers so a floating-point roundoff cannot lose another millisecond.
function boottime() {
	let t=match(readfile('/proc/uptime') || '',/^([0-9]+)\.([0-9]{2}) /);
	return t ? int(t[1])*1000+int(t[2])*10 : null;
}

// Freeze the record pair and retry only the clock, once. Check the largest
// lead first so a sub-tick timestamp cannot mask another in the next tick.
function observed_ms(stamps) {
	let now=boottime(), latest=0;
	if (now==null) return null;
	for (let t in stamps) {
		if (type(t)!='int' || t<0) return null;
		if (t>latest) latest=t;
	}
	if (latest>now) {
		if (latest-now>=10) return null;
		sleep(15);
		now=boottime();
	}
	return now!=null && latest<=now ? now : null;
}

export function line_limit() {
	let path=getenv('CAMPUSWRT_BUDGET_FILE') || '/tmp/campuswrt/budget.json';
	let st=lstat(path);
	if (!st) return 24;
	if (st.type!='file' || st.size>4096) return 0;
	let b=read(path,4096);
	if (!b) return 0;
	// As in mwan-core, a different boot or schema is not an active grant.
	if (b.schema_version!==1 || b.boot_id!==boot()) return 24;
	let limit=b.limits?.mwan_lines;
	return type(limit)=='int' && index([4,12,24],limit)>=0 ? limit : 0;
}

export function policy_request() {
	let raw=readfile(dir+'policy.conf',65537);
	if (!raw || length(raw)>65536) return null;
	let rows=filter(split(raw,'\n'),s=>index(s,'request_id=')==0);
	let wanted=substr(rows[0] || '',11);
	return length(rows)==1 && id(wanted)?wanted:null;
}

// MWAN allocates a local operation. Check its exact policy request and live
// PID registration using the daemon, independently of DHCP readiness.
export function acknowledged(request) {
	if (!id(request) || policy_request()!==request) return false;
	let r=read(dir+'receipt.json',4096);
	if (r?.request_id!==request || !positive(r.owner_generation) ||
	    !positive(r.topology_generation) || !positive(r.desired_generation)) return false;
	return system(['timeout','2','/usr/bin/mwan-core','--check-receipt',request])==0;
}

export function projection(lines,request) {
	let invalid={state:'unverified',rows:{}};
	if (!stat(dir+'mwan_stats.json') || !stat(dir+'receipt.json')) return {state:'missing',rows:{}};
	let s=read(dir+'mwan_stats.json',65536), r=read(dir+'receipt.json',4096);
	// A receipt identifies the applied operation. Only the stats sample
	// renews on every publication, so its age determines freshness.
	let now=observed_ms([s?.instance_start_ms,s?.monotonic_ms,s?.published_ms,r?.monotonic_ms,r?.verified_ms]);
	if (now==null || s?.schema_version!==2 || s.producer!=='campus-mwan' || s.role!=='main' ||
	    s.enabled!==true || s.boot_id!==boot() || !id(s.instance_id) || !id(s.operation_id) ||
	    s.validity?.topology!==true || s.validity?.links!==true || type(s.wans)!='array' ||
	    !positive(s.applied_generation) || !positive(s.owner_generation) || !positive(s.topology_generation) ||
	    s.instance_start_ms>s.monotonic_ms || s.monotonic_ms>s.published_ms || !positive(s.valid_for_ms) ||
	    r?.schema_version!==1 || r.owner!=='campus-mwan' || r.role!=='main' ||
	    r.phase!=='applied' || r.ready!==true || r.accepted!==true || r.degraded!==false ||
	    r.desired_generation!==s.applied_generation || !id(r.request_id) ||
	    (request && request!==r.request_id) || !match(r.effective_digest || '',/^[0-9a-f]{64}$/)) return invalid;
	for (let k in ['boot_id','instance_id','operation_id','applied_generation','owner_generation','topology_generation'])
		if (s[k]!==r[k]) return invalid;
	for (let k in ['routes','rules','guard','schedule','maps','links','local_out'])
		if (r.checks?.[k]!==true) return invalid;
	if (now-s.monotonic_ms>=10000 || now-s.monotonic_ms>=s.valid_for_ms)
		return {state:'stale',rows:{}};
	let rows={};
	for (let w in s.wans) {
		if (w?.enabled===false) continue;
		if (type(w?.name)!='string' || exists(rows,w.name) || type(w.up)!='bool') return invalid;
		rows[w.name]=w;
	}
	for (let l in lines) if (rows[l.iface]?.dev!==l.dev) return invalid;
	return {state:'verified',rows,stats:s,receipt:r,now};
}

// Endpoint repair is stricter than status display. Require a live receipt,
// generation-fenced path and a unique slot, table and interface.
// A suppressed main default still permits every more-specific route.
export function witness(rows,exclude) {
	let pool=['192.0.2.253','198.18.0.1','198.51.100.253','203.0.113.253',
		'198.19.255.253','192.0.2.1','198.51.100.1','203.0.113.1'];
	if (type(rows)!='array') die('unknown_routes');
	for (let r in rows) {
		if (r.dst==='default' || r.dst==='0.0.0.0/0') continue;
		let parts=split(r.dst || '', '/'), ip=iptoarr(parts[0]), bits=int(parts[1] ?? '32');
		if (length(ip)!=4 || !match(parts[1] ?? '32',/^[0-9]{1,2}$/) || bits<1 || bits>32 || length(parts)>2) die('unknown_prefix');
		// A delegated host route can override the probe in any table.
		if (bits!=32 && index(['254','255'],sprintf('%s',r.table ?? '254'))<0) continue;
		pool=filter(pool,function(addr) {
			let v=iptoarr(addr);
			for (let i=0;i<bits;i++) if ((ip[i>>3]^v[i>>3]) & (128>>(i%8))) return true;
			return false;
		});
	}
	for (let p in pool) if (p!=exclude) return p;
	die('no_default_witness');
}

export function local_out() {
	let v=projection([]), s=v.stats, r=v.receipt, p=s?.local_out;
	let lease=read('/tmp/campuswrt/owner-lease.json',65536);
	if (v.state!='verified' || s.degraded!==false || s.omitted!==0 || !positive(s.seq) ||
	    length(s.wans)>24 || v.now-r.verified_ms>=10000 || v.now-r.monotonic_ms>=10000 ||
	    lease?.schema_version!==1 || lease.boot_id!==boot() || lease.phase!=='active' ||
	    lease.owner!=='mwan' || lease.owner_generation!==s.owner_generation ||
	    lease.writer_instance_id!==s.instance_id || type(lease.slots)!='array' ||
	    type(p?.slot)!='int' || p.slot<0 || p.slot>=24 || p.table!==1000+p.slot ||
	    !positive(p.ifindex) || !positive(p.path_epoch) || !exists(p,'gateway')) return null;
	for (let addr in [p.source,p.gateway ?? p.source])
		if (type(addr)!='string' || length(iptoarr(addr))!=4 || arrtoip(iptoarr(addr))!==addr) return null;
	let matches=filter(s.wans,w=>w.slot===p.slot || w.table_id===p.table || w.ifindex===p.ifindex);
	let w=matches[0];
	if (length(matches)!=1 || w.slot!==p.slot || w.table_id!==p.table ||
	    w.ifindex!==p.ifindex || w.source!==p.source || w.path_epoch!==p.path_epoch ||
	    w.route_ready!==true || w.up!==true || w.accept_new!==true || w.enabled===false ||
	    !match(w.dev || '',/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/)) return null;
	if (length(filter(lease.slots,x=>x.slot===p.slot && x.table===p.table &&
	    x.ifindex===p.ifindex && x.path_epoch===p.path_epoch && x.line_id===w.line_id))!==1) return null;
	return {...p,dev:w.dev};
}
