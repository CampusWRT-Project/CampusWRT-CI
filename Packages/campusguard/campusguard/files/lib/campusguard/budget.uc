// SPDX-License-Identifier: MIT
import * as fs from 'fs';
import { boot_id, boottime, nonce, positive, identity, next_generation, record, publish,
	ecn, admission, qos_evidence } from './evidence.uc';

import { reconcile } from './admission.uc';
const mode=ARGV[2], dual=mode=='dual_split', tier=int(ARGV[0]), ifindex=int(ARGV[12]);
const policy=ecn(ARGV[11]), qos=ARGV[13]=='1', dir='/tmp/campuswrt/';
let roles=[];
for (let role in (dual ? ['pc','mb'] : ['single'])) {
	let queue_start=int(ARGV[role=='mb'?4:3]), queues=int(ARGV[dual?6:5]);
	if (!positive(queues) || queues>4 || type(queue_start)!='int' || queue_start<0 ||
	    queue_start+queues>65536) die('queue_range');
	push(roles,{role,queue_start,queues,maxlen:int(ARGV[7]),session_limit:int(ARGV[8]),
		shard_cap:int(ARGV[9]),rcvbuf_bytes:int(ARGV[10]),tc_owner:role!='mb'});
}
if (dual && roles[0].queue_start+roles[0].queues>roles[1].queue_start &&
    roles[1].queue_start+roles[1].queues>roles[0].queue_start) die('queue_overlap');
if (index([128,256,512],tier)<0 || !positive(ifindex)) die('invalid_grant');

const locks=getenv('CAMPUSWRT_LOCK_DIR') || '/var/lock';
let lock=fs.open(locks+'/campuswrt-owner.lock','a',0600);
if (!lock?.lock('xn')) die('busy');
let lease=record(dir+'owner-lease.json',65536);
if (lease?.boot_id!==boot_id() || !positive(lease.owner_generation) ||
    index(['active','activating'],lease.phase)<0 || lease.owner=='external') die('owner_unavailable');
let op=record(dir+'operation.json',16384), standalone=false;
if (ARGV[14]=='reuse') {
	// Hotplug only updates nft. It must never reassign the running queues.
	op=record(dir+'budget.json',4096);
	if (!identity(op) || op.owner_generation!==lease.owner_generation || op.mode!==mode || op.ifindex!==ifindex || op.qos!==qos ||
	    op.offload_mode!==(ARGV[15] || 'strict') || op.ecn_policy!==policy.ecn_policy || sprintf('%J',op.roles)!=sprintf('%J',roles))
		die('stale_budget');
} else {
	if (!op && fs.stat(dir+'operation.json')) die('invalid_operation');
	if (!op || op.boot_id!==boot_id() || op.phase=='standalone') {
		standalone=true;
		let generation=next_generation(0);
		op={schema_version:1,boot_id:boot_id(),instance_id:nonce(),operation_id:nonce(),request_id:nonce(),
			base_generation:generation-1,desired_generation:generation,owner_generation:lease.owner_generation,
			topology_generation:generation,phase:'standalone',monotonic_ms:boottime(),
			owners:qos?{campusguard:false,campusqos:false}:{campusguard:false}};
	} else if (!identity(op) || op.owner_generation!==lease.owner_generation) die('invalid_operation');
	let base={schema_version:1,boot_id:op.boot_id,operation_id:op.operation_id,request_id:op.request_id,
		desired_generation:op.desired_generation,owner_generation:op.owner_generation,
		topology_generation:op.topology_generation};
	let b={...base,...policy,instance_id:nonce(),ifindex,qos,mode,offload_mode:ARGV[15] || 'strict',tier_mib:tier,reserve_kib:int(ARGV[1]),
		limits:{uarf_mib:tier*5/32,mwan_lines:tier==128?4:tier==256?12:24,
			diagnostic_jobs:tier==128?0:1,capabilities:true},roles,pressure:'normal'};
	let nft=fs.open(locks+'/campusguard-nft.lock','a',0600);
	if (!nft?.lock('xn')) die('busy');
	publish(dir+'boot-gen.json',base,4096);
	if (standalone) publish(dir+'operation.json',op,16384);
	publish(dir+'budget.json',b,4096);
	let q=qos?qos_evidence(b):null;
	publish('/tmp/campusguard/admission.json',reconcile(admission(b,q,false),b,q,false),32768);
	nft.close();
}
lock.close();
printf('%s %d %d\n',op.operation_id,op.desired_generation,standalone?1:0);
