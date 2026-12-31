// SPDX-License-Identifier: MIT
// Shared by the launcher, dispatch gate and the rpcd worker. Never promote
// an old receipt on the strength of a new stats file (or vice versa).
import * as fs from 'fs';
import { publish as replace_record } from './runtime.uc';
import { gated } from './flow_gate.uc';
import { connect } from 'ubus';

// /proc/uptime floors CLOCK_BOOTTIME to centiseconds. Parse both fields
// as integers so a floating-point roundoff cannot lose another millisecond.
export function boottime() {
	let t=match(fs.readfile('/proc/uptime') || '',/^([0-9]+)\.([0-9]{2}) /);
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

export function boot_id() { return trim(fs.readfile('/proc/sys/kernel/random/boot_id')); }
export function nonce() { return replace(trim(fs.readfile('/proc/sys/kernel/random/uuid')),/-/g,''); }
export function id32(s) { return type(s)=='string' && !!match(s,/^[0-9a-f]{32}$/); }
export function positive(n) { return type(n)=='int' && n>0 && n<=4294967295; }
export function record(path,limit) {
	let st=fs.lstat(path);
	if (st?.type!='file' || st.size>limit) return null;
	let raw=fs.readfile(path,limit+1);
	if (!raw || length(raw)>limit) return null;
	try { let doc=json(raw); return type(doc)=='object' ? doc : null; }
	catch(e) { return null; }
}
export function publish(path,obj,limit) {
	// The shared atomic writer checks block and inode headroom at path.
	replace_record(path,obj,limit);
}
export function identity(o) {
	return o?.schema_version===1 && o.boot_id===boot_id() && id32(o.operation_id) &&
		id32(o.request_id) && positive(o.desired_generation) && positive(o.owner_generation) &&
		positive(o.topology_generation);
}
export function same_operation(a,b) {
	if (!identity(a) || !identity(b)) return false;
	for (let key in ['operation_id','request_id','desired_generation','owner_generation','topology_generation'])
		if (a[key]!==b[key]) return false;
	return true;
}
export function next_generation(base) {
	for (let path in ['/tmp/campuswrt/boot-gen.json','/tmp/campuswrt/budget.json','/tmp/campus-qos/receipt.json']) {
		let prior=record(path,4096);
		if (prior?.boot_id===boot_id() && positive(prior.desired_generation) && prior.desired_generation>base)
			base=prior.desired_generation;
	}
	if (!positive(base+1)) die('invalid_generation');
	return base+1;
}
export function ecn(policy) {
	if (index(['preserve','qos_managed','explicit_clear'],policy)<0) die('invalid_ecn');
	return {ecn_policy:policy,conflict:false,clear_ecn_effective:policy=='explicit_clear',
		effective_ecn_owner:policy=='explicit_clear'?'ua2f-rs':policy=='qos_managed'?'campus-qos':'none'};
}
function recent(t,now) { return type(t)=='int' && t>=0 && t<=now && now-t<10000; }
export function fresh_stats(s,r) {
	let stamps=[s?.instance_start_ms,s?.monotonic_ms,s?.published_ms];
	if (r) push(stamps,r.instance_start_ms,r.monotonic_ms,r.verified_ms);
	let now=observed_ms(stamps);
	if (now==null || s.instance_start_ms>s.monotonic_ms || s.monotonic_ms>s.published_ms ||
	    !recent(s.monotonic_ms,now) || !positive(s.valid_for_ms) || now-s.monotonic_ms>=s.valid_for_ms)
		return false;
	return !r || (r.instance_start_ms===s.instance_start_ms && recent(r.monotonic_ms,now) &&
		recent(r.verified_ms,now));
}
function live(pid,r,s) {
	if (!positive(pid) || r.pid!==pid || s.pid!==pid) return false;
	let stat=fs.readfile('/proc/'+pid+'/stat',4096);
	if (!stat) return false;
	let fields=split(replace(stat,/^.*\) /,''),/\s+/);
	if (!(int(fields[19])>0) || fields[0]=='Z' || fields[0]=='X') return false;
	for (let x in [r,s]) if (exists(x,'start_ticks') && x.start_ticks!==int(fields[19])) return false;
	return true;
}
export function queues_ready(b,id,generation,since) {
	if (!identity(b) || b.operation_id!==id || b.desired_generation!==generation ||
	    b.limits?.capabilities!==true || type(b.roles)!='array') return false;
	let roles=b.mode=='dual_split'?['pc','mb']:['single'];
	if (length(b.roles)!=length(roles)) return false;
	let policy=ecn(b.ecn_policy), bound={}, seen={};
	for (let line in split(fs.readfile('/proc/net/netfilter/nfnetlink_queue') || '','\n')) {
		let cols=split(trim(line),/\s+/);
		if (length(cols)<2) continue;
		if (exists(bound,cols[0])) return false;
		bound[cols[0]]=int(cols[1]);
	}
	let instances=connect()?.call('service','list',{name:'campusguard'})?.campusguard?.instances;
	for (let g in b.roles) {
		if (g?.role!==shift(roles) || !positive(g.queues) || g.queues>4 ||
		    type(g.queue_start)!='int' || g.queue_start<0 || g.queue_start+g.queues>65536) return false;
		let suffix=g.role=='single'?'':'_'+g.role;
		let inst=instances?.['uarf'+suffix];
		let r=record('/tmp/campusguard/uarf_status'+suffix+'.json',4096);
		let s=record('/tmp/campusguard/uarf_stats'+suffix+'.json',32768);
		if (inst?.running!==true || r?.schema_version!==1 || r.owner!=='ua2f-rs' ||
		    r.phase!=='applied' || r.ready!==true || !id32(r.instance_id) ||
		    (exists(r,'accepted') && r.accepted!==true) || (exists(r,'degraded') && r.degraded!==false) ||
		    r.role!==g.role || r.operation_id!==id || r.boot_id!==b.boot_id ||
		    r.desired_generation!==generation || r.applied_generation!==generation ||
		    r.verified_ms<(since ?? 0) ||
		    s?.schema_version!==2 || s.boot_id!==b.boot_id || s.instance_id!==r.instance_id ||
		    (exists(s,'role') && s.role!==g.role) || (exists(s,'producer') && s.producer!=='ua2f-rs') ||
		    (exists(s,'operation_id') && s.operation_id!==id) ||
		    (exists(s,'applied_generation') && s.applied_generation!==generation) ||
		    s.queue_ready!==true || !fresh_stats(s,r) || !live(inst.pid,r,s)) return false;
		for (let k in ['queues','workers','links','ecn']) if (r.checks?.[k]!==true) return false;
		for (let k,v in policy) if (r[k]!==v) return false;
		for (let k in ['session_limit','shard_cap','maxlen'])
			if (!positive(g[k]) || r[k]!==g[k]) return false;
		for (let x in [r,s]) {
			if (x.queue_start!==g.queue_start || x.queues!==g.queues ||
			    type(x.queue_ids)!='array' || type(x.port_ids)!='array' ||
			    length(x.queue_ids)!=g.queues || length(x.port_ids)!=g.queues) return false;
			for (let i=0;i<g.queues;i++) {
				let q=g.queue_start+i, port=bound[''+q];
				if (!positive(port) || x.queue_ids[i]!==q || x.port_ids[i]!==port || seen[''+q]) return false;
			}
		}
		for (let q in r.queue_ids) seen[''+q]=true;
	}
	return true;
}

// The producer exports one CPU obligation for each LAN family and direction.
// A partial or duplicated vector cannot cover traffic in all four scopes.
export function qos_evidence(b) {
	let q=record('/tmp/campus-qos/obligations.json',32768);
	let r=record('/tmp/campus-qos/receipt.json',4096);
	let now=observed_ms([r?.verified_ms,r?.monotonic_ms,q?.monotonic_ms]);
	if (now==null || !same_operation(r,b) || r.owner!=='campus-qos' || r.role!=='main' || !id32(r.instance_id) ||
	    r.phase!=='applied' || r.ready!==true || r.accepted!==true || r.degraded!==false ||
	    r.applied_generation!==b.desired_generation || !recent(r.verified_ms,now) ||
	    !recent(r.monotonic_ms,now) || !match(r.effective_digest || '',/^[0-9a-f]{64}$/) ||
	    q?.schema_version!==1 || q.boot_id!==b.boot_id || q.operation_id!==b.operation_id ||
	    q.instance_id!==r.instance_id || q.desired_generation!==b.desired_generation ||
	    (exists(q,'request_id') && q.request_id!==b.request_id) ||
	    (exists(q,'topology_generation') && q.topology_generation!==b.topology_generation) ||
	    q.owner_generation!==b.owner_generation || !recent(q.monotonic_ms,now) ||
	    type(q.expires_ms)!='int' || q.expires_ms<=now || q.expires_ms>q.monotonic_ms+10000 ||
	    type(q.client_sets)!='array' || type(q.scopes)!='array' || length(q.scopes)!=4) return null;
	for (let k in ['links','maps','limits','qdisc']) if (r.checks?.[k]!==true) return null;
	for (let set in q.client_sets) {
		if (type(set)!='array' || length(set)>256) return null;
		for (let row in set) if (type(row)!='array' || length(row)!=2 ||
		    row[0]!==4 || type(row[1])!='string' || length(iptoarr(row[1]))!=4) return null;
	}
	let subjects=0;
	for (let set in q.client_sets) subjects+=length(set);
	if (subjects>256) return null;
	let scopes={};
	for (let s in q.scopes) {
		let key=s?.family+'_'+s?.direction;
		if (scopes[key] || s?.ifindex!==b.ifindex || (s.family!==4 && s.family!==6) ||
		    (s.direction!=='up' && s.direction!=='down') || s.backend!=='cpu' ||
		    s.rules_generation!==b.desired_generation || s.path_epoch!==b.topology_generation ||
		    type(s.requires)!='array' || index(s.requires,'accounting')<0 ||
		    (index(s.requires,'ecn')>=0)!==(b.ecn_policy=='qos_managed')) return null;
		for (let req in s.requires)
			if (index(['accounting','global','host','flow','priority','media','ecn'],req)<0) return null;
		let idx=s.excluded_clients;
		if (idx!=null && (type(idx)!='int' || idx<0 || idx>=length(q.client_sets))) return null;
		scopes[key]=s;
	}
	return {scopes,client_sets:q.client_sets,expires_ms:q.expires_ms,instance_id:r.instance_id};
}

export function admission(b,q,verified) {
	let now=boottime(), until=now+10000;
	if (b.qos && !q) verified=false;
	if (q && q.expires_ms<=now) verified=false;
	if (q && q.expires_ms<until) until=q.expires_ms;
	if (now==null || until<=now || (b.ecn_policy==='explicit_clear' && b.qos)) verified=false;
	let common={...ecn(b.ecn_policy),decision:'cpu_required',state:verified?'verified':'uncertain'};
	let scopes=[];
	for (let family in [4,6]) for (let direction in ['up','down']) {
		let s=q?.scopes?.[family+'_'+direction];
		push(scopes,{...common,ifindex:b.ifindex,family,direction,line_id:null,path_epoch:b.topology_generation,
			backend:'cpu',requires:['firewall',...(s?.requires ?? ['accounting'])],
			excluded_clients:s?.excluded_clients ?? null,rules_generation:b.desired_generation,
			reason:'uncertified',requested:false,installed:false,observed:null,
			media_coverage:direction=='up'?'unsupported':'unknown'});
	}
	return {...common,schema_version:1,boot_id:b.boot_id,operation_id:b.operation_id,request_id:b.request_id,
		desired_generation:b.desired_generation,owner_generation:b.owner_generation,
		topology_generation:b.topology_generation,instance_id:b.instance_id,monotonic_ms:now,
		expires_ms:until,client_sets:q?.client_sets ?? [],qos_instance_id:q?.instance_id ?? null,scopes};
}

// The generation marker is emitted only in the nft transaction which enables
// dispatch. An earlier fallback ruleset must not satisfy the wizard.
export function nft_ready(b) {
	let p=fs.popen('nft list chain inet campusguard forward_guard');
	if (!p) return false;
	let chain=p.read(65537);
	if (p.close()!==0 || !chain || length(chain)>65536 ||
	    index(chain,'comment "cg_'+b.operation_id+'_'+b.desired_generation+'"')<0) return false;
	let dump=fs.popen('nft -j list ruleset');
	if (!dump) return false;
	let raw=dump.read(262145);
	if (dump.close()!==0 || !raw || length(raw)>262144) return false;
	let doc;
	try { doc=json(raw); } catch(e) { return false; }
	if (type(doc.nftables)!='array') return false;
	return gated(doc,false);
}

export function offload_grant(effective_offload) {
	// A selected backend can bootstrap PPE QoS before any traffic is
	// authorized. Do not cache qualification past the admission deadline.
	const budget=record('/tmp/campuswrt/budget.json',4096);
	const a=record('/tmp/campusguard/admission.json',32768);
	const at=boottime();
	const qualified=!!(at!=null && budget && a && same_operation(a,budget) &&
		a.boot_id===trim(fs.readfile('/proc/sys/kernel/random/boot_id')) &&
		a.instance_id===budget.instance_id && a.decision==='eligible' && a.path &&
		a.monotonic_ms<=at && at<a.expires_ms && a.expires_ms-a.monotonic_ms<=10000 &&
		(effective_offload=='selective_sw' ? a.path.backend=='flowtable_sw' :
		 effective_offload=='selective_hw' && index(['qca_ppe','mtk_hwnat'],a.path.backend)>=0));
	const grant={board_qualified:qualified,installed:qualified && a.installed===true,
		observed:qualified && a.installed===true && a.observed===true};
	return grant;
}
