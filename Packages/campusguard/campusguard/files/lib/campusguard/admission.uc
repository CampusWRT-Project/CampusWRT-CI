// SPDX-License-Identifier: MIT
// All branches use one decision. The signed row qualifies an actuator, never
// its current installation. Only the board adapter can attest independent hits.
import * as fs from 'fs';
import { record, publish, check, capture, boottime, boot_id, positive, id32 } from './runtime.uc';
import { trust, provisioned } from './trust.uc';
import { qualifications, certified } from './board_matrix.uc';

const dir='/tmp/campusguard/';
const backends=['flowtable_sw','qca_ppe','mtk_hwnat'];

function read(path,limit) {
	let st=fs.lstat(path);
	check(st?.type=='file' && st.uid===0 && !(st.mode & 0022),'untrusted_evidence');
	let value=record(path,limit);
	check(value,'invalid_evidence');
	return value;
}
function same(x,b) {
	for (let k in ['boot_id','operation_id','owner_generation','topology_generation'])
		if (x?.[k]!==b[k]) return false;
	return x?.desired_generation===b.desired_generation;
}
function evidence(b,q) {
	let now=boottime(), end=now+10000;
	function stamp(t) {
		check(type(t)=='int' && t<=now && now-t<10000,'stale_evidence');
		end=min(end,t+10000);
	}
	function receipt(file,owner,role,checks) {
		let r=read(file,4096);
		check(same(r,b) && r.schema_version===1 && r.owner===owner && r.role===role &&
			r.phase==='applied' && r.ready===true && r.degraded===false && r.accepted===true &&
			r.applied_generation===b.desired_generation && id32(r.instance_id),'receipt_pending');
		stamp(r.verified_ms);
		stamp(r.monotonic_ms);
		for (let k in checks) check(r.checks?.[k]===true,'readback_pending');
		return r;
	}
	check(b.boot_id===boot_id() && b.qos && id32(b.operation_id) &&
		positive(b.owner_generation) && positive(b.desired_generation) &&
		index(['selective_sw','selective_hw'],b.offload_mode)>=0,'strict');
	let lease=read('/tmp/campuswrt/owner-lease.json',65536);
	check(lease.schema_version===1 && lease.boot_id===b.boot_id && lease.phase==='active' &&
		lease.owner==='mwan' && lease.management_verified===true && lease.owner_generation===b.owner_generation &&
		lease.ct_scope?.state==='drained' && lease.offload_state==='drained' &&
		type(lease.slots)=='array' && length(lease.slots)==1,'owner_pending');
	let slot=lease.slots[0];
	let m=receipt('/tmp/campus-mwan/receipt.json','campus-mwan','main',
		['routes','rules','guard','schedule','maps','links','local_out']);
	let s=read('/tmp/campus-mwan/mwan_stats.json',65536);
	check(s.schema_version===2 && s.producer==='campus-mwan' && s.role==='main' &&
		s.instance_id===m.instance_id && s.instance_id===lease.writer_instance_id &&
		s.enabled===true && s.degraded===false && s.omitted===0 && s.boot_id===b.boot_id &&
		s.operation_id===b.operation_id && s.owner_generation===b.owner_generation &&
		s.applied_generation===b.desired_generation && s.topology_generation===b.topology_generation &&
		s.validity?.links===true && s.validity?.topology===true && positive(s.valid_for_ms) &&
		s.monotonic_ms<=s.published_ms && type(s.wans)=='array' && length(s.wans)==1,'path_pending');
	stamp(s.monotonic_ms);
	stamp(s.published_ms);
	end=min(end,s.monotonic_ms+s.valid_for_ms);
	let w=s.wans[0];
	check(w.line_id===slot.line_id && w.ifindex===slot.ifindex && w.path_epoch===slot.path_epoch &&
		w.slot===slot.slot && w.table_id===slot.table && w.up===true && w.accept_new===true &&
		w.route_ready===true && slot.accept_new===true && positive(w.ifindex) &&
		match(w.dev || '',/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/) &&
		int(fs.readfile('/sys/class/net/'+w.dev+'/ifindex'))===w.ifindex,'route_changed');
	check(type(b.roles)=='array' && length(b.roles)>0,'missing_roles');
	for (let g in b.roles) {
		let suffix=g.role=='single'?'':'_'+g.role;
		check(index(['pc','mb','single'],g.role)>=0,'invalid_role');
		receipt(dir+'uarf_status'+suffix+'.json','ua2f-rs',g.role,['queues','workers','links','ecn']);
	}
	let qr=receipt('/tmp/campus-qos/receipt.json','campus-qos','main',['links','maps','qdisc','limits']);
	let input=read('/tmp/campus-qos/obligations.json',32768);
	check(q && input.schema_version===1 && input.boot_id===b.boot_id &&
		input.operation_id===b.operation_id && input.owner_generation===b.owner_generation &&
		input.desired_generation===b.desired_generation && input.instance_id===qr.instance_id &&
		q.instance_id===qr.instance_id && input.expires_ms===q.expires_ms &&
		type(input.scopes)=='array' && length(input.scopes)==4 && type(input.client_sets)=='array' &&
		!length(input.client_sets) && !length(q.client_sets),'missing_obligations');
	stamp(input.monotonic_ms);
	end=min(end,q.expires_ms);
	let profile=read(provisioned(trust+'/board.json'),4096), live=read(dir+'backend.json',4096);
	check(profile.kernel===trim(fs.readfile('/proc/sys/kernel/osrelease')) &&
		profile.policy_digest===qr.effective_digest && index(backends,profile.backend)>=0 &&
		(b.offload_mode=='selective_sw')===(profile.backend=='flowtable_sw') &&
		!fs.stat('/sys/module/ecm') && live.schema_version===1 && same(live,b) &&
		live.backend===profile.backend && live.path_epoch===w.path_epoch && live.ifindex===w.ifindex &&
		live.line_id===w.line_id && live.policy_digest===profile.policy_digest &&
		match(live.lan || '',/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/) &&
		int(fs.readfile('/sys/class/net/'+live.lan+'/ifindex'))===b.ifindex,'board_changed');
	stamp(live.monotonic_ms);
	for (let k in ['firewall','nat','topology','exclusive','expiry','withdrawal','terminal_only','accounting','enforcement'])
		check(live.checks?.[k]===true,'backend_unknown');
	for (let k in ['pending','per_packet','exceptions','draining']) check(live[k]===false,'cpu_work');
	let rows=qualifications(), seen={};
	for (let scope in input.scopes) {
		let key=scope.family+'_'+scope.direction;
		check(!seen[key] && (scope.family===4 || scope.family===6) &&
			index(['up','down'],scope.direction)>=0 && scope.state==='verified' &&
			scope.decision==='satisfied' && scope.rules_generation===b.desired_generation &&
			scope.ifindex===b.ifindex && scope.path_epoch===w.path_epoch &&
			scope.excluded_clients===null && scope.requires?.[0]==='accounting' &&
			length(scope.requires)==1 && sprintf('%J',scope)===sprintf('%J',q.scopes[key]),'pending_obligation');
		seen[key]=true;
		let cert=certified(rows,{...profile,family:scope.family,direction:scope.direction,feature:'accounting'});
		check(cert && cert.withdrawal_scope==='interface','uncertified');
		end=min(end,now+(cert.expires_at-time()-1)*1000);
	}
	check(end>boottime()+1000,'evidence_expiring');
	return {until:end,backend:profile.backend,lan:live.lan,wan:w.dev,ifindex:w.ifindex,
		lan_index:b.ifindex,line_id:w.line_id,path_epoch:w.path_epoch,slot:w.slot,
		policy_digest:profile.policy_digest,observed:live.observed===true && positive(live.hit_delta)};
}

export function candidate(b,q,ready) {
	if (!ready) return null;
	try { return evidence(b,q); } catch(e) { return null; }
}

// Public state transitions are separate from effects so a failed request
// can never count as installation, traffic observation or confirmed drain.
export function transition(old,c,installed,drained) {
	let decision='cpu_required', state='cpu_required', requested=false, observed=null;
	if (old?.state=='withdrawing' || old?.state=='uncertain' && old.path) {
		state=drained?'drained':'uncertain';
		installed=drained?false:null;
	} else if (old?.decision=='eligible' && !c) {
		state='withdrawing';
		installed=null;
	} else if (c) {
		decision='eligible';
		state='eligible';
		if (old?.decision=='eligible') {
			requested=true;
			state='requested';
			if (!old.requested) installed=false;
			if (old.requested && installed===true) {
				state='installed';
				if (old.installed && c.observed===true) { state='observed'; observed=true; }
			}
		}
	} else installed=false;
	return {decision,state,requested,installed,observed};
}

function owned(id) {
	let list=json(capture('nft -j list tables',65536)).nftables;
	if (!length(filter(list,x=>x.table?.name==='cg_accel' && x.table.family==='inet'))) return false;
	check(id32(id) && index(capture('nft list table inet cg_accel',16384),'comment "cg_'+id+'"')>=0,
		'foreign_flowtable');
	return true;
}
function remove(id) {
	if (owned(id)) check(system('nft delete table inet cg_accel')==0,'disable_failed');
}
function request(id,p) {
	let renewal=owned(id), name='inet cg_accel';
	let data=renewal?'flush set '+name+' allowed\n':
		'create table '+name+' { comment "cg_'+id+'"; }\n'+
		'add set '+name+' allowed { type iface_index; flags timeout; size 1; }\n'+
		'add flowtable '+name+' guarded { hook ingress priority 0; devices = { "'+p.lan+'", "'+p.wan+'" }; '+
		(p.backend=='flowtable_sw'?'':'flags offload; ')+'}\n'+
		'add chain '+name+' admit { type filter hook forward priority 300; policy accept; }\n'+
		'add rule '+name+' admit meta nfproto ipv4 meta iif @allowed meta oif '+p.ifindex+
		' ct direction original ct state established ct mark & 0x000fffff == 43 ct mark & 0xfc000000 == '+
		sprintf('0x%08x',(p.slot+1)<<26)+' meta l4proto { tcp, udp } flow add @guarded comment "cg_terminal"\n';
	let ttl=p.until-boottime()-250;
	check(ttl>0 && ttl<=10000,'expired_request');
	data+='add element '+name+' allowed { '+p.lan_index+' timeout '+ttl+'ms }\n';
	let f=fs.popen('nft -f -','w');
	check(f && f.write(data)==length(data) && f.close()===0 && owned(id),'install_failed');
	let gate=json(capture('nft -j list set inet cg_accel allowed',8192)).nftables;
	let set=filter(gate,x=>x.set)[0]?.set;
	return length(set?.elem || [])===1 && set.elem[0].elem.val===p.lan &&
		set.elem[0].elem.expires>0 && set.elem[0].elem.expires<=10 &&
		index(capture('nft list chain inet cg_accel admit',8192),'flow add @guarded')>=0;
}

export function reconcile(base,b,q,ready) {
	let old=record(dir+'admission.json',32768);
	let c=candidate(b,q,ready), installed=false, drained=false;
	if (old?.decision=='eligible') {
		if (!same(old,b) || old.instance_id!==b.instance_id || old.expires_ms<=boottime()) c=null;
		for (let k in ['ifindex','line_id','path_epoch','backend','lan_index','slot','policy_digest'])
			if (old.path?.[k]!==c?.[k]) c=null;
	}
	try {
		if (c && old?.decision=='eligible') {
			installed=request(b.instance_id,c);
			check(installed,'readback_failed');
		} else {
			remove(old?.instance_id);
			if (old?.path && index(['withdrawing','uncertain'],old.state)>=0) {
				let d=read(dir+'backend.json',4096), now=boottime();
				drained=d.boot_id===boot_id() && d.owner_generation===old.owner_generation &&
					d.policy_digest===old.path.policy_digest && d.backend===old.path.backend && d.ifindex===old.path.ifindex &&
					d.path_epoch===old.path.path_epoch && d.line_id===old.path.line_id && d.withdrawn===true &&
					d.remaining_flows===0 && d.monotonic_ms>=old.monotonic_ms && d.monotonic_ms<=now &&
					now-d.monotonic_ms<10000;
			}
		}
	} catch(e) {
		c=null;
		try { remove(old?.instance_id); } catch(ignore) {}
	}
	let t=transition(old,c,installed,drained);
	let path=t.decision=='eligible'?c:index(['withdrawing','uncertain'],t.state)>=0?old?.path:null;
	let result={...base,...t,path:path ?? null};
	if (t.decision=='eligible') result.expires_ms=min(base.expires_ms,c.until);
	for (let s in result.scopes) {
		// The current route actuator is IPv4-only. Never imply IPv6 coverage.
		if (s.family===4) {
			for (let k,v in t) s[k]=v;
			if (path) {
				s.backend=path.backend;
				s.path_epoch=path.path_epoch;
				s.line_id=path.line_id;
			}
			s.reason=path?t.state:'uncertified';
		} else s.state='cpu_required';
	}
	return result;
}

// Synchronous safety stop, always called with the Guard lock held. Keep the
// previous identity until a matching adapter reports zero old flows.
export function withdraw() {
	let file=dir+'admission.json', old=record(file,32768);
	if (!old) {
		check(!fs.lstat(file) && !owned(null),'unverified_admission');
		return true;
	}
	if (old.decision!=='eligible' && !old.path) return !owned(old.instance_id);
	let next=reconcile({...old,monotonic_ms:boottime(),expires_ms:boottime()+2000},old,null,false);
	publish(file,next,32768);
	return !next.path;
}
