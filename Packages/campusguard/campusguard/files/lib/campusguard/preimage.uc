// SPDX-License-Identifier: MIT
// A null UCI value is absence. Lists are stored and compared in order.
// The journal is data only. Never replay a section or key named by the file.
import * as fs from 'fs';
import { cursor } from 'uci';
import { check, record, publish } from './runtime.uc';
const dns=ARGV[0]=='dns', action=ARGV[1], pkg=dns?'dhcp':'network';
const fields=dns?['server','noresolv','dns_redirect','confdir','filter_aaaa','filter_https','min_cache_ttl','use_stale_cache']:
	['hostname','vendorid','reqopts','defaultreqopts','classlessroute','sendclientid'];
const dir='/etc/campusguard', file=dir+(dns?'/dns.json':'/dhcp.json'), limit=dns?4096:8192;
const lock=fs.open((getenv('CAMPUSWRT_LOCK_DIR') || '/var/lock')+'/campusguard-preimage.lock','a',0600);
check(lock?.lock('x'),'lock_failed');
fs.mkdir(dir,0700);
let root=fs.lstat(dir);
check(root?.type==='directory' && root.uid===0 && !(root.mode & 0022),'unsafe_directory');
let st=fs.lstat(file), journal=record(file,limit);
if (st) check(st.uid===0 && st.mode===0600 && journal?.v===1 && type(journal.rows)=='object','bad_preimage');
else journal={v:1,rows:{}};
let u=cursor(), sec=ARGV[2], owner;
check(u.load(pkg) && !length(keys(u.changes(pkg) || {})),'uncommitted_options');
if (dns) {
	let instances=[];
	u.foreach(pkg,'dnsmasq',s=>push(instances,s));
	let s=instances[0];
	check(s && (!s['.anonymous'] || length(instances)==1),'ambiguous_dnsmasq');
	sec=s['.name'];
	owner=s['.anonymous']?'@sole':sec;
} else {
	check(match(sec || '',/^[A-Za-z0-9_]{1,32}$/) && u.get(pkg,sec,'proto')==='dhcp','unknown_wan');
	owner=sec;
}
let row=journal.rows[owner], cur={}, changed=false, conflict=false;
let stable=row && !row.next;
function eq(x,y) {
	if (type(x)=='object' && type(y)=='object') {
		for (let k in fields) if (!eq(x[k],y[k])) return false;
		return true;
	}
	return sprintf('%J',x)===sprintf('%J',y);
}
function read(c) {
	let r={};
	for (let k in fields) r[k]=c.get(pkg,sec,k) ?? null;
	return r;
}
cur=read(u);
if (dns && !row) check(!length(keys(journal.rows)),'dns_instance_changed');
if (row) {
	check(type(row.orig)=='object' && type(row.last)=='object','bad_preimage');
	for (let k in fields) check(exists(row.orig,k) && exists(row.last,k),'bad_preimage');
	if (row.next) {
		check(eq(cur,row.last) || eq(cur,row.next),'interrupted_conflict');
		row.last=cur;
		delete row.next;
	}
}
// Only a predecessor export can supply omitted originals. Blank v1
// fields do not prove absence. Preserve those current values on import.
let legacy=dir+'/dhcp_orig_'+sec+'.env';
if (!dns && !row && fs.lstat(legacy)) {
	let old=fs.lstat(legacy), orig={};
	check(old.type==='file' && old.uid===0 && !(old.mode & 0022) && old.size<=4096,'invalid_legacy');
	for (let line in split(trim(fs.readfile(legacy,4097)),'\n')) {
		let entry=match(line,/^([a-z]+)=(.*)$/);
		check(entry && index(fields,entry[1])>=0 && !exists(orig,entry[1]),'invalid_legacy');
		orig[entry[1]]=entry[2] || cur[entry[1]];
	}
	check(length(keys(orig))===6 && cur.sendclientid==='hardware' &&
		index(['MSFT 5.0','android-dhcp-16'],cur.vendorid)>=0,'legacy_conflict');
	row={orig,last:cur};
	journal.rows[owner]=row;
	publish(file,journal,limit);
	check(fs.unlink(legacy),'legacy_cleanup');
	st=fs.lstat(file);
}
if (!row && action==='restore') exit(0);
if (!row) {
	row={orig:cur,last:cur};
	// Do not turn a managed profile from an image without a preimage
	// into the user's original settings.
	if (!dns) check(!(cur.sendclientid==='hardware' && index(['MSFT 5.0','android-dhcp-16'],cur.vendorid)>=0),'missing_preimage');
	if (dns) check(!fs.stat(dir+'/dns_managed'),'missing_preimage');
	journal.rows[owner]=row;
}
let goal={...cur};
if (action==='apply') {
	check(eq(cur,row.last),'preimage_conflict');
	if (dns) {
		if (!eq(cur,row.previous)) row.previous=cur;
		goal.dns_redirect=ARGV[2]=='1' && row.orig.dns_redirect=='1'?'0':row.orig.dns_redirect;
		goal.confdir='/tmp/dnsmasq.d';
		goal.filter_aaaa=ARGV[3];
		goal.filter_https='0';
		if (match(cur.min_cache_ttl || '',/^[0-9]+$/) && +cur.min_cache_ttl>120) goal.min_cache_ttl='60';
		if (match(cur.use_stale_cache || '',/^[0-9]+$/) && +cur.use_stale_cache>600) goal.use_stale_cache='300';
		goal.noresolv=ARGV[4]=='campus_dhcp'?'0':'1';
		goal.server=goal.noresolv=='0'?row.orig.server:['127.0.0.1#5053'];
		if (goal.noresolv=='1' && ARGV[5]=='1') push(goal.server,'127.0.0.1#5054');
	} else goal={hostname:ARGV[3],vendorid:ARGV[4],reqopts:ARGV[5],defaultreqopts:'0',classlessroute:'0',sendclientid:'hardware'};
} else if (action==='restore' || action==='rollback') {
	let target=action==='restore'?row.orig:row.previous;
	check(target,'missing_backup');
	for (let k in fields) {
		if (eq(cur[k],row.last[k])) goal[k]=target[k];
		else if (!eq(cur[k],target[k])) conflict=true;
	}
} else if (action==='accept') {
	check(eq(cur,row.last),'readback_failed');
	if (row.previous) { delete row.previous; publish(file,journal,limit); }
	exit(0);
} else die('invalid_action');
if (action==='apply' && eq(cur,goal) && stable) exit(0);
if (!eq(cur,goal)) {
	row.next=goal;
	publish(file,journal,limit);
	for (let k in fields) if (!eq(cur[k],goal[k])) {
		check(goal[k]==null?u.delete(pkg,sec,k):u.set(pkg,sec,k,goal[k]),'write_failed');
	}
	check(u.commit(pkg) && eq(read(cursor()),goal),'readback_failed');
	changed=true;
}
delete row.next;
if (!conflict) row.last=goal;
if (action==='restore' && !conflict) delete journal.rows[owner];
if (length(keys(journal.rows))) publish(file,journal,limit);
else if (st) check(fs.unlink(file),'unlink_failed');
if (changed) print('changed');
check(!conflict,'preimage_conflict');
