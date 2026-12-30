// SPDX-License-Identifier: MIT
// Run only inside the disposable OpenWrt guest, with a temporary rpcd login.
import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';
const bus=connect(), obj='luci.campusguard.ops';
const sid=bus.call('session','login',{username:'cwrt_wizard',password:login_password,timeout:300})?.ubus_rpc_session;
function check(ok,msg) { if (!ok) die('wizard '+msg+'\n'); }
check(type(sid)=='string' && match(sid,/^[a-f0-9]{32}$/),'login');
function read(path) { return json(fs.readfile(path,16385) || '{}'); }
function call(method,args) {
	let r;
	for (let i=0;i<20;i++) {
		r=bus.call(obj,method,{...args,ubus_rpc_session:sid});
		if (r?.code!=='busy') break;
		sleep(100);
	}
	check(r && r.accepted!==false,method+' '+(r?.code || 'unavailable'));
	return r;
}
function transaction(mode,rollback) {
	let base=read('/tmp/campuswrt/operation.json').desired_generation ?? 0;
	let p=call('preview_v2',{intent:{mode,auth:'none'},base_generation:base});
	check(p.ok===true && p.base_generation===base && p.plan_id,'preview');
	let request_id=replace(trim(fs.readfile('/proc/sys/kernel/random/uuid')),/-/g,'');
	let a=call('apply_v2',{plan_id:p.plan_id,request_id});
	check(a.phase==='applying' && a.accepted===true && a.ok===false && a.code==='pending_readback' &&
		a.request_id===request_id && a.desired_generation>base && match(a.operation_id,/^[a-f0-9]{32}$/),'pending');
	let operation_id=a.operation_id, desired_generation=a.desired_generation;
	let failed=false, r, deadline=clock(true)[0]+130;
	while (clock(true)[0]<deadline) {
		r=call('operation_v2',{operation_id});
		check(r.operation_id===operation_id && r.request_id===request_id,'identity');
		if (r.phase==='applying' || r.phase==='verifying' || r.phase==='unverified') {
			check(r.desired_generation===desired_generation,'generation');
			if (rollback) {
				let auth=read('/tmp/campusauth/receipt.json');
				if (auth.operation_id===operation_id && auth.checks?.zone===false && auth.ready===false &&
				    cursor().get('campusguard','main','mode')===mode) failed=true;
			}
		} else if (r.phase!=='rolling_back') break;
		sleep(250);
	}
	if (rollback) {
		check(failed && r.phase==='rolled_back' && r.ok===false && r.code==='restored_uci' &&
			r.desired_generation>desired_generation && !fs.stat('/etc/campusguard/pending.json'),'rollback');
		return;
	}
	check(r.phase==='applied' && r.ok===true && r.ready===true && r.desired_generation===desired_generation &&
		r.applied_generation===desired_generation,'applied');
	let c=call('confirm_v2',{operation_id,desired_generation});
	check(c.ok===true && c.phase==='applied' && c.operation_id===operation_id && c.request_id===request_id &&
		c.desired_generation===desired_generation && c.applied_generation===desired_generation,'confirm');
	for (let pkg in p.owners) {
		let owner=({campusmwan:'campus-mwan',campusqos:'campus-qos'})[pkg] || pkg;
		let v=read('/tmp/'+owner+'/receipt.json');
		check(c.owners[pkg]===true && v.owner===owner && v.phase==='applied' && v.ready===true &&
			v.schema_version===1 && v.applied_generation===v.desired_generation &&
			v.boot_id===trim(fs.readfile('/proc/sys/kernel/random/boot_id')),owner+' receipt');
		if (pkg=='campusmwan')
			check(v.request_id===read('/tmp/campuswrt/operation.json').mwan_request,'MWAN policy');
		else check(v.operation_id===operation_id && v.request_id===request_id &&
			v.desired_generation===desired_generation && v.owner_generation===c.owner_generation &&
			v.topology_generation===c.topology_generation,owner+' generation');
	}
	check(c.owners.campusguard && c.owners.campusauth &&
		cursor().get('campusguard','main','mode')===mode &&
		trim(fs.readfile('/tmp/campusguard/active_mode'))===mode,'effective mode');
}
function preimage() {
	let u=cursor();
	return sprintf('%J',[u.get_all('campusguard'),u.get_all('campusauth')]);
}
transaction('single_pc',false);
let before=preimage(), u=cursor(), zone;
u.foreach('firewall','zone',z=>{ if (z.name=='wan') zone=z['.name']; });
// Remove only the verifier's WAN-zone evidence. Leave the live firewall and
// management path intact. Require a real pending Auth receipt before rollback.
check(zone && u.set('firewall',zone,'name','cwrt_probe') && u.commit('firewall'),'zone fixture');
let failure;
try { transaction('single_mb',true); } catch(e) { failure=e.message; }
u=cursor();
check(u.set('firewall',zone,'name','wan') && u.commit('firewall'),'zone restore');
if (failure) die(failure);
check(preimage()===before && trim(fs.readfile('/tmp/campusguard/active_mode'))==='single_pc','pre-image');
print('WIZARD_APPLIED_AND_ROLLED_BACK\n');
