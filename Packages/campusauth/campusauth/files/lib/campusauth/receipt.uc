// SPDX-License-Identifier: MIT
import * as fs from 'fs';
const dir='/tmp/campusauth/', file=dir+'receipt.json';
let op=json(fs.readfile('/tmp/campuswrt/operation.json',16384)||'{}');
let managed=index(['applying','rolling_back','awaiting_confirmation'],op.phase)>=0;
if (ARGV[0]=='begin') {
	print('"operation_id":',sprintf('%J',managed?op.operation_id:null),
		',"desired_generation":',sprintf('%J',managed?op.desired_generation:null));
	exit(0);
}
let a=json(fs.readfile(dir+'attempt.json',4096));
if (managed || a.operation_id || (op.phase && op.phase!=='standalone')) exit(0);
let t=match(fs.readfile('/proc/uptime') || '',/^([0-9]+)\.([0-9]{1,2}) /);
if (!t) die('invalid_uptime');
let now=int(t[1])*1000+int(t[2])*(length(t[2])==1?100:10);
let result={schema_version:1,owner:'campusauth',role:'main',boot_id:trim(fs.readfile('/proc/sys/kernel/random/boot_id')),
	instance_id:a.attempt_id,operation_id:op.operation_id ?? a.attempt_id,request_id:op.request_id ?? a.attempt_id,
	base_generation:op.base_generation ?? 0,desired_generation:op.desired_generation ?? 0,applied_generation:null,
	owner_generation:0,topology_generation:0,phase:'verifying',accepted:true,ready:false,degraded:false,
	effective_digest:null,monotonic_ms:now,verified_ms:null,
	checks:{uci:null,network:null,zone:null,service:null,recovery_owner:true,auth_postcondition:a.outcome=='confirmed'},
	traffic_verified:false,traffic_evidence_id:null,code:a.outcome,field:null,retryable:a.retry_after_s>0,retry_after_s:a.retry_after_s};
let data=sprintf('%J',result);
if (length(data)>4096 || fs.writefile(file+'.new',data)!=length(data) || !fs.rename(file+'.new',file)) exit(1);
