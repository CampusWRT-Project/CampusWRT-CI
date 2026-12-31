// SPDX-License-Identifier: MIT
// One short action per reservation. No procd/netifd/ubus calls under locks.
// A timeout never grants a new writer. Recovery retains the fence on drift.
import * as fs from 'fs';
import { gates_safe } from './flow_gate.uc';
import { check, record, publish, capture, private_dir, boot_id, boottime, nonce,
	id32, positive, lock_all, unlock_all } from './runtime.uc';
import { withdraw } from './admission.uc';
import { ip, ifindex, preflight, retire, verify_guard, verify_mwan } from './selectors.uc';

const root='/tmp/campuswrt', path=root+'/owner-lease.json', journal='/tmp/campusguard/owned-routes.json';
const boot=boot_id(), action=ARGV[0], handover_ms=30000;
// Compensation must outwait ordinary two-second lock contention, which
// can itself be the cause of the failed apply or confirmation.
const aborting=action==='abort' || action==='finish-abort';
// Stream the advisory sample without holding any writer lock. The final
// drain below still checks every mark after fencing, including new arrivals.
function screen() {
	let old=record(path,65536), to=action==='release-guard'?'none':ARGV[1];
	if ((old?.owner ?? 'none')!==to && (action!=='release-guard' || old?.owner==='guard')) {
		let start=boottime(), p=fs.popen('timeout 2 conntrack -L -o extended 2>/dev/null'), n=0;
		check(p && start!=null,'ct_unknown');
		while (n<=262144) {
			let buf=p.read(4096);
			if (!buf) break;
			n+=length(buf);
		}
		let status=p.close();
		check(n<=262144,'ct_volume');
		check(status===0 && boottime()!=null && boottime()-start<2000,'ct_unknown');
	}
	return sprintf('%J',[old?.operation_id,old?.owner_generation,old?.owner]);
}
let screened;
if (index(['begin','release-guard','screen'],action)>=0) screened=screen();
if (action==='screen') exit(0);
const held=lock_all(aborting ? handover_ms : null);
private_dir(root);
let l=record(path,65536), now=boottime();
if (screened) check(screened===sprintf('%J',[l?.operation_id,l?.owner_generation,l?.owner]),'owner_changed');
if (fs.lstat(path)) {
	let st=fs.lstat(path);
	check(st.type=='file' && st.uid===0 && st.mode===0600 && l?.schema_version===1 &&
		l.boot_id===boot && id32(l.operation_id) && positive(l.owner_generation) &&
		index(['none','guard','mwan','external'],l.owner)>=0 &&
		type(l.exact_rules)=='array' && type(l.exact_routes)=='array' && type(l.slots)=='array' &&
		length(l.exact_rules)<=64 && length(l.exact_routes)<=128 && length(l.slots)<=24,'invalid_lease');
} else {
	check(action=='begin' || action=='release-guard' || action=='clear','missing_lease');
	l={schema_version:1,boot_id:boot,operation_id:nonce(),owner_generation:0,owner:'none',
		from:'none',to:'none',phase:'active',writer_instance_id:null,monotonic_ms:now,deadline_ms:now,
		exact_rules:[],exact_routes:[],slots:[],ct_scope:{family:4,zone:0,path_epochs:[],state:'pending'},
		offload_state:'cpu_required',management_verified:false,reason:'initial'};
}
function save(phase,reason) {
	check(positive(l.owner_generation) && length(l.exact_rules)<=64 && length(l.exact_routes)<=128 &&
		length(l.slots)<=24,'lease_overflow');
	l.phase=phase;
	l.reason=reason;
	l.monotonic_ms=boottime();
	publish(path,l,65536);
}
function management() {
	// The management LAN must remain directly connected in the main table.
	let dev=getenv('CAMPUSWRT_MANAGEMENT_DEV') || 'br-lan';
	ifindex(dev);
	let links=ip('route show table main dev '+dev+' proto kernel scope link');
	check(length(links)>0 && links[0].prefsrc && links[0].dst!='default','management_unverified');
	let r=ip('route get '+split(links[0].dst,'/')[0]);
	check(length(r)==1 && r[0].dev===dev && !r[0].gateway,'management_drift');
	l.management_verified=true;
}
function fence(create) {
	let name='cwrt_'+l.operation_id;
	if (create) {
		let body='create table inet '+name+' { comment "'+l.operation_id+'"; }\n';
		body+='add chain inet '+name+' forward { type filter hook forward priority -301; policy drop; }\n';
		body+='add chain inet '+name+' output { type filter hook output priority -149; policy accept; }\n';
		body+='add rule inet '+name+' output meta mark & 0xfc000000 != 0 drop\n';
		let p=fs.popen('nft -f -','w');
		check(p && p.write(body)==length(body) && p.close()===0,'fence_failed');
	}
	let entries=json(capture('nft -j list table inet '+name,8192)).nftables;
	check(length(filter(entries,e=>e.table?.comment===l.operation_id))==1 &&
		length(filter(entries,e=>e.chain?.hook==='forward' && e.chain.policy==='drop'))==1 &&
		length(filter(entries,e=>e.rule?.chain==='output'))==1,'missing_fence');
	return name;
}
function drained() {
	// Never flush CT. Reject even unrelated high-bit references when their
	// provenance cannot be proven. Bound both the wait and the dump.
	let p=fs.popen('timeout 2 conntrack -L -o extended 2>/dev/null'), raw=p.read(262145) || '';
	check(p.close()===0 && length(raw)<=262144,'ct_unknown');
	for (let line in split(trim(raw),'\n')) if (line) {
		let m=match(line,/(^| )mark=([0-9]+)( |$)/);
		check(m && !(int(m[2]) & 0xfc000000) && !match(line,/OFFLOAD/),'old_flows');
	}
	let a=record('/tmp/campusguard/admission.json',32768);
	check(!fs.stat('/sys/module/ecm') && (!a || (a.decision==='cpu_required' &&
		index(['withdrawing','uncertain'],a.offload_state ?? a.state)<0)),'offload_unknown');
	check(gates_safe(true),'offload_active');
	l.ct_scope.state='drained';
	l.offload_state='drained';
}
function rollback(reason) {
	let old=l.phase;
	l.owner_generation++;
	l.owner='none';
	l.writer_instance_id=null;
	save('rolling_back',reason);
	try {
		if (old=='preparing') fence(true);
		else fence(false);
	} catch(e) { reason='fence_unverified'; }
	// Never recreate missing objects from a partial journal, or guess whether
	// a killed writer reached its final readback. Require explicit repair.
	save('repair_required',reason);
}
function activate() {
	fence(false);
	management();
	// Keep old route tables through verified incoming lookups. The old
	// selectors have already been retired, so neither table is reachable
	// through its former routing interpretation.
	l.owner=l.to;
	l.owner_generation++;
	l.writer_instance_id=l.to=='none'?null:nonce();
	save('activating','waiting_writer');
}
function writer_stopped() {
	check(system('pidof mwan-core >/dev/null')==1,'writer_running');
	let dev=getenv('CAMPUSWRT_MANAGEMENT_DEV') || 'br-lan';
	ifindex(dev);
	let hooks=capture('tc -j filter show dev '+dev+' ingress',65536);
	check(!match(hooks,/mwan/i),'writer_attached');
}
function abort_mwan() {
	check(id32(ARGV[1]) && ARGV[1]===l.operation_id && l.owner==='mwan' && l.to==='mwan','superseded');
	if (l.phase==='active') return;
	check(l.phase==='activating' && (l.reason==='aborting')===(action==='finish-abort'),'superseded');
	try {
		check(l.reason==='waiting_writer' || l.reason==='aborting','incomplete_confirmation');
		let name=fence(false);
		// SIGTERM cleanup itself requires a valid grant. Exclude confirm
		// and new reservations while the service stops outside the locks.
		if (action==='abort' && system('pidof mwan-core >/dev/null')===0) {
			save('activating','aborting');
			print('stop');
			return;
		}
		writer_stopped();
		management();
		drained();
		// Old selectors were retired before activation. Only the exact
		// predecessor routes may still be removed by this coordinator.
		check(!length(l.exact_rules),'unexpected_selectors');
		retire(l.exact_routes,false);
		preflight({exact_rules:[],exact_routes:[]},'mwan');
		if (l.from==='guard') fs.unlink(journal);
		l.exact_routes=[];
		l.slots=[];
		l.owner_generation++;
		l.owner=l.to='none';
		l.writer_instance_id=null;
		save('rolling_back','apply_failed');
		check(system('nft delete table inet '+name)==0,'fence_release_failed');
		save('active','apply_failed');
	} catch(e) {
		rollback(e.message);
		die(e.message);
	}
}
function complete() {
	let rebind=l.phase==='active';
	let name=rebind?null:fence(false);
	let predecessor=l.exact_routes;
	management();
	if (l.to=='mwan') {
		let s=record('/tmp/campus-mwan/mwan_stats.json',65536), r=record('/tmp/campus-mwan/receipt.json',4096);
		check(s?.schema_version===2 && s.producer==='campus-mwan' && s.role==='main' && s.enabled===true &&
			s.boot_id===boot && s.owner_generation===l.owner_generation && s.degraded===false &&
			s.validity?.links===true && s.validity?.topology===true && s.omitted===0 &&
			id32(s.instance_id) && id32(s.operation_id) && positive(s.applied_generation) &&
			r?.schema_version===1 && r.owner==='campus-mwan' && r.role==='main' && r.phase==='applied' &&
			r.accepted===true && r.ready===true && r.degraded===false &&
			r.desired_generation===s.applied_generation,'mwan_unverified');
		for (let key in ['instance_id','boot_id','operation_id','owner_generation','applied_generation','topology_generation'])
			check(s[key]===r[key],'mwan_drift');
		for (let k in ['routes','rules','guard','schedule','maps','links','local_out'])
			check(r.checks?.[k]===true,'mwan_pending');
		// Sample after reading both files. Like CampusAuth, retry only the
		// centisecond clock for a sub-tick lead, never extend the deadline.
		let stamps=[s.monotonic_ms,r.verified_ms,r.monotonic_ms], observed=boottime();
		for (let t in stamps)
			check(type(t)=='int' && t>=0 && (rebind || t>=l.monotonic_ms) &&
				observed!=null && t<observed+10,'stale_mwan');
		if (max(...stamps)>observed) { sleep(15); observed=boottime(); }
		for (let t in stamps)
			check(observed!=null && t<=observed && observed-t<10000,'stale_mwan');
		l={...l,...verify_mwan(s,l.owner_generation),writer_instance_id:s.instance_id};
	} else if (l.to=='guard') {
		let j=record(journal,65536);
		check(j?.boot_id===boot && j.owner_generation===l.owner_generation && length(j.exact_rules)>0,'missing_guard');
		let hook=capture('nft list chain inet campusguard prerouting_classify',32768);
		let chain=capture('nft list chain inet campusguard route_owner',32768);
		check(index(hook,'hook prerouting')>=0 && index(hook,'jump route_owner')>=0 &&
			index(chain,'comment "writer_'+l.writer_instance_id+'"')>=0 &&
			index(chain,'ct mark set')>=0 && index(chain,'meta mark set')>=0,'guard_hook_missing');
		verify_guard(j,l.owner_generation);
		l.exact_rules=j.exact_rules;
		l.exact_routes=j.exact_routes;
		l.slots=[];
	} else { l.exact_routes=[]; l.slots=[]; }
	if (rebind) { save('active','verified'); return; }
	// Keep both exact route vectors on disk until the old keys disappear.
	let incoming=l.exact_routes;
	l.exact_routes=[...predecessor,...incoming];
	save('activating','retiring_routes');
	retire(predecessor,false);
	if (l.from=='guard') fs.unlink(journal);
	l.exact_routes=incoming;
	save('activating','verified');
	check(system('nft delete table inet '+name)==0,'fence_release_failed');
	save('active','verified');
}

function execute() {
	check(l.owner!='external','external_owner');
	if (aborting) {
		abort_mwan();
		return;
	}
	if (l.phase==='activating' && l.reason==='aborting' && action!='recover') {
		if (now>=l.deadline_ms) rollback('deadline');
		die('owner_busy');
	}
	if (action=='release-guard' && l.owner!=='guard') {
		print('active ',l.operation_id);
		return;
	}
	if (action=='begin' || action=='release-guard') {
		let to=action=='release-guard'?'none':ARGV[1];
		if (l.phase=='activating' && to=='mwan' && l.owner==to && now<l.deadline_ms) {
			print('pending ',l.operation_id);
			return;
		}
		if (l.phase!='active' && now>=l.deadline_ms && l.phase!='repair_required') {
			rollback('deadline');
			die('repair_required');
		}
		check(index(['guard','mwan','none'],to)>=0 && l.phase==='active','owner_busy');
		if (l.owner===to && l.owner_generation) { print('active ',l.operation_id); return; }
		if (to=='none' && !l.owner_generation) {
			preflight(l,to);
			l.owner_generation=1;
			save('active','cpu_only');
			print('active ',l.operation_id);
			return;
		}
		management();
		preflight(l,to);
		check(withdraw(),'withdrawal_pending');
		l.from=l.owner;
		l.to=to;
		l.operation_id=nonce();
		l.deadline_ms=now+handover_ms;
		l.owner_generation=l.owner_generation || 1;
		l.ct_scope={family:4,zone:0,path_epochs:map(l.slots,x=>x.path_epoch),state:'pending'};
		l.offload_state='withdrawing';
		save('preparing','reserved');
		fs.unlink('/tmp/campusguard/media-v1.json');
		print(l.from,' ',l.operation_id);
		return;
	}
	if (action=='confirm-guard') {
		check(l.phase==='activating' && l.owner==='guard' && ARGV[1]===l.operation_id,'superseded');
		if (now>=l.deadline_ms) { rollback('deadline'); die('deadline'); }
		complete();
		return;
	}
	if (action=='confirm') {
		check(l.owner=='mwan' && id32(ARGV[1]) && ARGV[1]===l.operation_id &&
			(l.phase=='activating' || l.phase=='active'),'superseded');
		if (l.phase=='activating' && now>=l.deadline_ms) { rollback('deadline'); die('deadline'); }
		complete();
		return;
	}
	if (action=='refresh' || action=='clear') {
		if (action=='clear' && l.owner!='guard') return;
		check(l.owner==='guard' && (l.phase==='active' || l.phase==='activating'),'no_guard_grant');
		if (l.phase=='activating') {
			check(action=='refresh' && getenv('CG_ROUTE_TOKEN')===l.operation_id,'superseded');
			if (now>=l.deadline_ms) { rollback('deadline'); die('deadline'); }
		}
		check(system(['ucode','/lib/campusguard/routes.uc',...ARGV])==0,'guard_routes_failed');
		if (l.phase=='activating') return; // Keep the fence until nft hook readback.
		let j=record(journal,65536);
		check(j?.boot_id===boot,'invalid_journal');
		verify_guard(j,l.owner_generation);
		l.exact_rules=j.exact_rules;
		l.exact_routes=j.exact_routes;
		save('active','verified');
		return;
	}
	check(id32(ARGV[1]) && l.operation_id===ARGV[1] && l.phase===ARGV[2],'superseded');
	if (action=='recover') {
		check(index(['preparing','fenced','quiesced','activating','rolling_back'],l.phase)>=0,'not_interrupted');
		rollback('interrupted');
		return;
	}
	check(action=='advance' && l.phase!='active' && l.phase!='repair_required','bad_phase');
	if (now>=l.deadline_ms) { rollback('deadline'); die('deadline'); }
	if (l.phase=='preparing') {
		fence(true);
		save('fenced','stop_writer');
	} else if (l.phase=='fenced') {
		fence(false);
		if (l.from=='mwan') writer_stopped();
		if (l.from=='guard' && !system('nft list chain inet campusguard route_owner >/dev/null 2>&1')) {
			let chain=capture('nft list chain inet campusguard route_owner',32768);
			check(index(chain,'comment "owner_'+l.operation_id+'"')>=0 ||
				index(chain,'comment "writer_'+l.writer_instance_id+'"')>=0,'foreign_hook');
			check(system('nft flush chain inet campusguard route_owner')==0,'hook_busy');
		}
		let live=capture('nft list ruleset',262144);
		check(!match(live,/ct mark set [^\n]*0x[12]0000000/),'hook_busy');
		drained();
		retire(l.exact_rules,true);
		l.exact_rules=[];
		l.owner='none';
		l.writer_instance_id=null;
		save('quiesced','selectors_retired');
	} else if (l.phase=='quiesced') {
		drained();
		activate();
		if (l.to=='none') complete();
	} else if (l.phase=='activating') complete();
	else die('bad_phase');
}
try { execute(); }
catch(e) {
	if (((action=='refresh' && getenv('CG_ROUTE_TOKEN')===l.operation_id) ||
	     (action=='confirm-guard' && ARGV[1]===l.operation_id)) && l.phase=='activating')
		rollback(e.message);
	if (action=='advance' && l.operation_id===ARGV[1] && l.phase===ARGV[2] &&
	    index(['preparing','fenced','quiesced','activating'],l.phase)>=0) rollback(e.message);
	unlock_all(held);
	die(e.message);
}
unlock_all(held);
