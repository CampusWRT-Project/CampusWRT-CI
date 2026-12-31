// SPDX-License-Identifier: MIT
// All calls require the coordinator's owner lock. Only this store contains
// credential values. The operation journal records participation, never data.
import * as fs from 'fs';
const dir='/etc/campusauth/local', staged='/tmp/campuswrt/account.json', undo=dir+'/.undo';
function check(ok) { if (!ok) die('account_conflict'); }
function path(name) {
	check(match(name || '',/^(mentohust|minieap|atclient|drcom|netkeeper|esurfing|weblogin)$/));
	return dir+'/'+name+'.json';
}
function read(file,limit) {
	let st=fs.lstat(file);
	if (!st) return null;
	check(st.type==='file' && st.uid===0 && st.mode===0600 && st.size<=limit);
	return json(fs.readfile(file,limit+1));
}
function write(file,obj) {
	let body=sprintf('%J',obj);
	check(length(body)<=4096);
	let f=fs.open(file+'.new','w',0600);
	check(f && f.write(body)==length(body) && f.close() && fs.rename(file+'.new',file));
}
function version(x) {
	if (x==null) return null;
	check(type(x.version)=='string' && length(x.version)>0);
	return x.version;
}
export function stage(a,plan,principal,now) {
	fs.mkdir(dir,0700);
	let d=fs.lstat(dir);
	check(d?.type=='directory' && d.uid===0 && d.mode===0700);
	let file=path(a.account);
	check(index(['replace','clear'],a.action)>=0);
	if (a.action=='replace') for (let s in [a.username,a.password])
		check(type(s)=='string' && length(s)>0 && length(s)<=512 && !match(s,/[[:cntrl:]]/));
	let next={version:trim(fs.readfile('/proc/sys/kernel/random/uuid')),
		username:a.action=='clear'?'':a.username,password:a.action=='clear'?'':a.password};
	if (!plan) { write(file,next); return; }
	check(plan.principal===principal && plan.plan_id===a.plan_id && plan.intent.auth===a.account &&
		plan.intent.account===true && now<plan.expires && match(a.request_id || '',/^[a-f0-9]{32}$/));
	write(staged,{plan_id:a.plan_id,request_id:a.request_id,principal,expires:plan.expires,
		account:a.account,prior:version(read(file,4096)),next});
}
export function candidate_ok(o,now) {
	let s=read(staged,4096);
	check(s && o.plan_id===s.plan_id && o.request_id===s.request_id && s.principal===o.principal &&
		o.intent.auth===s.account && now<s.expires && s.prior===version(read(path(s.account),4096)));
	return s;
}
export function activate(o,now) {
	if (!o.intent.account) return;
	let s=candidate_ok(o,now), file=path(s.account), before=read(file,4096);
	check(!fs.lstat(undo));
	let j={operation_id:o.operation_id,account:s.account,before,version:s.next.version,phase:'prepared'};
	write(undo,j);
	write(file,s.next);
	check(version(read(file,4096))===j.version);
	j.phase='active';
	write(undo,j);
	fs.unlink(staged);
}
export function account_owned(o) {
	if (!o.intent.account) return true;
	let j=read(undo,4096);
	return j?.operation_id===o.operation_id && j.phase==='active' && version(read(path(j.account),4096))===j.version;
}
export function inverse(o) {
	if (!o.intent.account) return;
	let j=read(undo,4096);
	if (!j) return; // no prepare, no publication
	check(j.operation_id===o.operation_id);
	let file=path(j.account), v=version(read(file,4096));
	if (v===j.version) {
		if (j.before==null) check(fs.unlink(file));
		else write(file,j.before);
	}
	check(version(read(file,4096))===version(j.before));
}
export function release_account(id) {
	let j=read(undo,4096);
	// Cleanup may be replayed after a stop between the two unlinks.
	if (j && j.operation_id!==id) return;
	if (j) check(fs.unlink(undo));
	if (fs.lstat(staged)) check(fs.unlink(staged));
}
