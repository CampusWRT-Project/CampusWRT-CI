// SPDX-License-Identifier: MIT
// Store presence bits, displaced credentials and the exact netifd copy locally.
// Restore only fields whose values still match our last write.
import * as fs from 'fs';
import { cursor } from 'uci';
const dev=ARGV[1], dir='/etc/campusauth/local', u=cursor();
function check(x) { if (!x) die('network credential conflict\n'); }
check(match(dev,/^[a-zA-Z0-9_-]{1,32}$/) && u.get('network',dev)=='interface');
fs.mkdir(dir,0700);
let st=fs.lstat(dir);
check(st.uid==0 && st.mode==0700 && st.type=='directory');
let file=dir+'/network-'+dev+'.json';
let fields=['proto','username','password','nk_province','nk_radius','nk_prefix','auth_proto','wait_8021x'];
function snapshot() {
	let result={};
	for (let k in fields) result[k]=cursor().get('network',dev,k) ?? null;
	return result;
}
function write(record) {
	let raw=sprintf('%J',record), f=fs.open(file+'.new','w',0600);
	check(length(raw)<=8192 && f.write(raw)==length(raw) && f.close() && fs.rename(file+'.new',file));
}
let s=fs.stat(file)?json(fs.readfile(file,8193)):null;
if (ARGV[0]=='before') {
	check(!s);
	write({before:snapshot()});
} else if (ARGV[0]=='applied') {
	check(s?.before);
	s.applied=snapshot();
	check(s.applied.proto=='netkeeper');
	write(s);
} else if (ARGV[0]=='restore') {
	check(s?.applied);
	let cur=snapshot();
	for (let k in fields) {
		check(cur[k]===s.applied[k] || cur[k]===s.before[k]);
		if (cur[k]===s.before[k]) continue;
		if (s.before[k]==null) check(u.delete('network',dev,k));
		else check(u.set('network',dev,k,s.before[k]));
	}
	check(u.commit('network'));
	check(sprintf('%J',snapshot())==sprintf('%J',s.before));
} else exit(1);
