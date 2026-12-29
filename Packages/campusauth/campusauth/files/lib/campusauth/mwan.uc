// SPDX-License-Identifier: MIT
import { readfile, stat, lstat } from 'fs';
const dir='/tmp/campus-mwan/';
function read(path,limit) {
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
	return {state:'verified',rows};
}
