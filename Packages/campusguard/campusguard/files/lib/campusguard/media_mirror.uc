// SPDX-License-Identifier: MIT
// Run under the Guard lock after nft replacement, or from the existing watchdog.
import * as fs from 'fs';
import { check, record, publish, capture, boot_id, boottime, id32, positive } from './runtime.uc';

let lock;
if (ARGV[2]!='locked') {
	lock=fs.open((getenv('CAMPUSWRT_LOCK_DIR') || '/var/lock')+'/campusguard-nft.lock','a',0600);
	if (!lock?.lock('xn')) exit(2);
}
const path='/tmp/campusguard/media-v1.json', boot=boot_id();
let prev=record(path,32768), b=record('/tmp/campuswrt/budget.json',4096);
let lease=record('/tmp/campuswrt/owner-lease.json',65536);
let enabled=ARGV[0]=='refresh', lan=ARGV[1], now=boottime();
if (!prev || prev.boot_id!==boot || prev.schema_version!==1) prev=null;
if (b?.boot_id!==boot || !positive(b.ifindex) || !positive(b.desired_generation) ||
    !positive(b.owner_generation) || !id32(b.instance_id)) {
	fs.unlink(path);
	exit(enabled?1:0);
}
if (enabled) {
	let valid=lease?.schema_version===1 && lease.boot_id===boot && lease.phase==='active' &&
		lease.owner_generation===b.owner_generation && lease.owner!=='external' &&
		match(lan || '',/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/) &&
		int(fs.readfile('/sys/class/net/'+lan+'/ifindex'))===b.ifindex && b.qos===true;
	if (!valid) enabled=false;
}
let deadlines={}, entries=[], seen={};
for (let e in (prev?.entries || [])) deadlines[e.address]=e.expires_ms;
if (enabled) {
	// nft JSON v1 reports *remaining whole seconds*, never use configured timeout.
	// Sample before spawning nft, so dump latency cannot extend the deadline.
	let doc=json(capture('nft -j list set inet campusguard live_cdn_ips',65536));
	let sets=filter(doc.nftables,x=>x.set);
	let s=sets[0]?.set;
	check(length(sets)==1 && s.family==='inet' && s.table==='campusguard' &&
		s.name==='live_cdn_ips' && s.type==='ipv4_addr' && index(s.flags,'timeout')>=0 &&
		(!exists(s,'elem') || type(s.elem)=='array') && length(s.elem || [])<=256,'unverified_set');
	for (let item in (s.elem || [])) {
		let ip=item.elem?.val, ttl=item.elem?.expires;
		check(type(ip)=='string' && length(iptoarr(ip))==4 && arrtoip(iptoarr(ip))===ip &&
			!seen[ip] && type(ttl)=='int' && ttl>=0 && ttl<=4294967,'invalid_element');
		seen[ip]=true;
		let end=now+ttl*1000;
		if (exists(deadlines,ip)) end=min(end,deadlines[ip]);
		if (end>now) push(entries,{family:4,address:ip,expires_ms:end});
	}
	sort(entries,(a,b)=>a.address<b.address?-1:1);
}
let same=prev && prev.instance_id===b.instance_id && prev.owner_generation===b.owner_generation &&
	prev.applied_generation===b.desired_generation && prev.lan_ifindex===b.ifindex &&
	sprintf('%J',prev.entries)===sprintf('%J',entries);
check(boottime()<now+6000,'slow_read');
publish(path,{schema_version:1,boot_id:boot,instance_id:b.instance_id,seq:(prev?.seq || 0)+1,
	owner_generation:b.owner_generation,applied_generation:b.desired_generation,
	media_generation:(prev?.media_generation || 0)+(same?0:1),lan_ifindex:b.ifindex,
	monotonic_ms:now,expires_ms:now+6000,complete:true,entries},32768);
