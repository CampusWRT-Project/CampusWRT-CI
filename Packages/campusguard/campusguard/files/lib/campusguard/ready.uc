// SPDX-License-Identifier: MIT
import * as fs from 'fs';
import { publication_room } from './runtime.uc';
import { record, queues_ready, identity, qos_evidence, nft_ready, admission } from './evidence.uc';

import { reconcile, withdraw, publish_admission } from './admission.uc';
if (ARGV[0]=='withdraw-locked') exit(withdraw()?0:1);
let action=ARGV[2], lock;
if (action=='refresh') {
	lock=fs.open((getenv('CAMPUSWRT_LOCK_DIR') || '/var/lock')+'/campusguard-nft.lock','a',0600);
	if (!lock?.lock('xn')) exit(2);
}
let b=record('/tmp/campuswrt/budget.json',4096);
if (!identity(b) || b.operation_id!==ARGV[0] || b.desired_generation!==int(ARGV[1])) exit(1);
if (action=='requirements') {
	let q=qos_evidence(b);
	if (!q) exit(1);
	for (let key,s in q.scopes) for (let req in s.requires) print(req,'\n');
	for (let set in q.client_sets) for (let row in set) print(row[1],'\n');
	exit(0);
}
let ready=queues_ready(b,ARGV[0],int(ARGV[1]));
if (action=='refresh' || action=='locked') {
	let q=b.qos?qos_evidence(b):null;
	let verified=ready && nft_ready(b);
	publication_room('/tmp/campusguard/admission.json',32768);
	let a=reconcile(admission(b,q,verified),b,q,verified);
	publish_admission(a);
	if (b.offload_mode==='strict' && a.state!=='verified') exit(1);
}
// A terminal failure is different from a peer that has yet to bind.
if (!ready && b.mode=='dual_split') for (let role in ['pc','mb']) {
	let r=record('/tmp/campusguard/uarf_status_'+role+'.json',4096);
	if (r?.boot_id===b.boot_id && r.operation_id===b.operation_id && r.role===role &&
	    r.desired_generation===b.desired_generation && r.phase==='failed') exit(3);
}
exit(ready?0:1);
