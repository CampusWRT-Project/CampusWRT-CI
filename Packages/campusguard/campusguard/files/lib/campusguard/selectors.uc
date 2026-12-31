// SPDX-License-Identifier: MIT
// Numeric iproute2 JSON only. Round-trip every supported predicate before
// journaling it. An unrecognized attribute makes the object read-only.
import * as fs from 'fs';
import { check, capture, positive } from './runtime.uc';

// A suppressed main default still permits every more-specific route.
export function witness(rows,exclude) {
	let pool=['192.0.2.253','198.18.0.1','198.51.100.253','203.0.113.253',
		'198.19.255.253','192.0.2.1','198.51.100.1','203.0.113.1'];
	if (type(rows)!='array') die('unknown_routes');
	for (let r in rows) {
		if (r.dst==='default' || r.dst==='0.0.0.0/0') continue;
		let parts=split(r.dst || '', '/'), ip=iptoarr(parts[0]), bits=int(parts[1] ?? '32');
		if (length(ip)!=4 || !match(parts[1] ?? '32',/^[0-9]{1,2}$/) || bits<1 || bits>32 || length(parts)>2) die('unknown_prefix');
		// A delegated host route can override the probe in any table.
		if (bits!=32 && index(['254','255'],sprintf('%s',r.table ?? '254'))<0) continue;
		pool=filter(pool,function(addr) {
			let v=iptoarr(addr);
			for (let i=0;i<bits;i++) if ((ip[i>>3]^v[i>>3]) & (128>>(i%8))) return true;
			return false;
		});
	}
	for (let p in pool) if (p!=exclude) return p;
	die('no_default_witness');
}

export function ip(cmd) {
	let rows=json(capture('ip -j -N -4 '+cmd,131072));
	check(type(rows)=='array','truncated_dump');
	return rows;
}
function canonical(obj) {
	let out={};
	for (let k in sort(keys(obj))) out[k]=obj[k];
	return sprintf('%J',out);
}
function address(addr) {
	return type(addr)=='string' && length(iptoarr(addr))==4 && arrtoip(iptoarr(addr))===addr;
}
export function ifindex(dev) {
	check(type(dev)=='string' && match(dev,/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/),'bad_device');
	let n=int(fs.readfile('/sys/class/net/'+dev+'/ifindex'));
	check(positive(n),'missing_device');
	return n;
}
function exact(row,owner,gen,rule) {
	let base={owner,owner_generation:gen,family:4,table:int(row.table)};
	if (rule) return {...base,pref:row.priority,src:row.src=='all'?null:row.src,dst:null,
		iif:row.iif ?? null,oif:null,value:row.fwmark?sprintf('0x%08x',hex(row.fwmark)):null,
		mask:row.fwmask ?? null,action:'lookup',suppress_prefixlength:row.suppress_prefixlen ?? null};
	return {...base,protocol:int(row.protocol),prefix:row.dst,
		type:row.type=='7'?'unreachable':row.type=='6'?'blackhole':'unicast',
		metric:row.metric ?? 0,scope:row.scope=='253'?'link':'global',src:row.prefsrc ?? null,
		gateway:row.gateway ?? null,dev:row.dev ?? null,ifindex:row.dev?ifindex(row.dev):null,
		onlink:index(row.flags,'onlink')>=0};
}
function native(x) {
	let rule=exists(x,'pref'), t=x.table, g=x.owner=='guard', n=t-1000;
	check(type(t)=='int' && (g ? t>=256 && t<=4294967295 && (n<0 || n>=24) :
		x.owner=='mwan' && ((n>=0 && n<24) || (rule && t==254 && x.pref==900))),'invalid_table');
	let row={table:''+t};
	if (rule) {
		row.priority=x.pref;
		row.src=x.src || 'all';
		if (!g && x.pref===900) {
			check(t==254,'bad_suppression');
			row.suppress_prefixlen=0;
		} else if (!g && x.pref===1150) row.iif='lo';
		else if (x.value) {
			let slot=g?x.pref-100:n;
			check(g?(slot==0 || slot==1):x.pref==1000+n,'bad_mark');
			row.fwmark=sprintf('0x%x',(slot+1)<<(g?28:26));
			row.fwmask=g?'0xf0000000':'0xfc000000';
		} else check(address(x.src) && (g?(x.pref==110 || x.pref==111):x.pref==1100+n),'bad_source');
		check(!x.src || (!x.value && !row.iif && x.pref!=900),'mixed_selectors');
	} else {
		check(x.protocol===(g?241:242) && type(x.metric)=='int' && x.metric>=0 && x.metric<=4294967295 &&
			(x.prefix==='default' || (type(x.prefix)=='string' && match(x.prefix,/^[0-9.]+(\/[0-9]{1,2})?$/) &&
			address(split(x.prefix,'/')[0]))),'bad_route');
		row.dst=x.prefix;
		row.protocol=''+x.protocol;
		row.flags=x.onlink?['onlink']:[];
		if (x.metric) row.metric=x.metric;
		if (x.type=='unicast') {
			check(ifindex(x.dev)===x.ifindex,'replaced_device');
			row.dev=x.dev;
		} else row.type=x.type=='unreachable'?'7':'6';
		if (x.scope=='link') row.scope='253';
		if (x.gateway) { check(address(x.gateway)); row.gateway=x.gateway; }
		if (x.src) { check(address(x.src)); row.prefsrc=x.src; }
	}
	check(canonical(x)===canonical(exact(row,x.owner,x.owner_generation,rule)),'unsupported_selector');
	return row;
}
function matches(x,dump) {
	let want=canonical(native(x));
	let found=filter(dump,row=>canonical(row)===want);
	check(length(found)<=1,'duplicate_selector');
	return length(found)==1;
}
export function preflight(lease,to) {
	let rules=ip('rule show'), routes=ip('route show table all');
	for (let file in ['/etc/iproute2/rt_protos','/usr/lib/iproute2/rt_protos',
	    ...fs.glob('/etc/iproute2/rt_protos.d/*'),...fs.glob('/usr/lib/iproute2/rt_protos.d/*')])
		check(!match(fs.readfile(file) || '',/(^|\n)\s*(241|242)\s/),'protocol_alias');
	for (let x in [...lease.exact_rules,...lease.exact_routes]) {
		check(x.owner===lease.owner && x.owner_generation===lease.owner_generation,'stale_journal');
		check(matches(x,exists(x,'pref')?rules:routes),'journal_drift');
	}
	for (let row in routes) {
		if (row.protocol=='241' || row.protocol=='242')
			check(length(filter(lease.exact_routes,x=>matches(x,[row])))==1,'protocol_collision');
	}
	for (let r in rules) {
		if (length(filter(lease.exact_rules,x=>matches(x,[r])))) continue;
		if (r.fwmark) {
			let mask=r.fwmask?hex(r.fwmask):0xffffffff;
			for (let code=1;code<=24;code++) {
				let guard=to=='guard';
				if (guard && code>2) break;
				check(((hex(r.fwmark)^(code<<(guard?28:26))) & mask &
					(guard?0xf0000000:0xfc000000))!=0,'mark_collision');
			}
		} else if (r.priority>0 && r.priority<=1150 && r.src=='all' && !r.dst)
			die('ambiguous_precedence');
	}
}
export function retire(rows,rule) {
	for (let x in rows) {
		let dump=rule?'rule show':'route show table all', row=native(x);
		let live=ip(dump);
		if (!matches(x,live)) continue; // The stopped writer may have retired it.
		// An ip del command can match a stricter foreign superset. Even
		// with an exact match, refuse every ambiguous deletion key.
		let candidates=filter(live,r=>r.table===row.table && (rule?r.priority===row.priority:
			r.dst===row.dst && r.type===row.type && r.protocol===row.protocol && (!x.metric || x.metric===r.metric)));
		check(length(candidates)===1,'ambiguous_delete');
		let cmd;
		if (rule) cmd='rule del pref '+x.pref+' from '+row.src+
			(x.iif?' iif lo':'')+(x.value?' fwmark '+x.value+'/'+x.mask:'')+
			' table '+x.table+(x.suppress_prefixlength===0?' suppress_prefixlength 0':'');
		else cmd='route del '+x.type+' '+x.prefix+(x.gateway?' via '+x.gateway:'')+
			(x.dev?' dev '+x.dev:'')+(x.src?' src '+x.src:'')+(x.onlink?' onlink':'')+
			' table '+x.table+' proto '+x.protocol+' metric '+x.metric+' scope '+x.scope;
		check(system('ip -4 '+cmd)==0 && !matches(x,ip(dump)),'retirement_failed');
	}
}
export function verify_guard(journal,gen) {
	let rules=ip('rule show'), routes=ip('route show table all');
	for (let x in [...journal.exact_rules,...journal.exact_routes]) {
		x.owner_generation=gen;
		check(x.owner==='guard' && matches(x,exists(x,'pref')?rules:routes),'guard_drift');
	}
}
export function verify_mwan(s,gen) {
	let slots=[], rules=[], routes=[], tables={}, seen={}, marks={};
	check(type(s.wans)=='array' && length(s.wans)>0 && length(s.wans)<=24,'invalid_paths');
	for (let w in s.wans) {
		if (w.enabled===false || w.route_ready!==true) continue;
		check(type(w.slot)=='int' && w.slot>=0 && w.slot<24 && w.table_id===1000+w.slot &&
			ifindex(w.dev)===w.ifindex && positive(w.path_epoch) && address(w.source) &&
			match(w.line_id || '',/^[A-Za-z0-9_.-]{1,64}$/) && !tables[w.table_id] && !seen[w.line_id],
			'invalid_path');
		tables[w.table_id]=w;
		seen[w.line_id]=true;
		push(slots,{line_id:w.line_id,slot:w.slot,ifindex:w.ifindex,table:w.table_id,
			path_epoch:w.path_epoch,accept_new:w.accept_new===true,retain_existing:w.retain_existing===true});
	}
	let dump=ip('route show table all'), probe=witness(dump);
	for (let row in dump) if (row.protocol=='242' || tables[row.table]) {
		let w=tables[row.table], x=exact(row,'mwan',gen,false);
		check(w && (!row.dev || row.dev===w.dev) && (!row.prefsrc || row.prefsrc===w.source) &&
			matches(x,[row]),'foreign_route');
		push(routes,x);
	}
	for (let row in ip('rule show')) if (tables[row.table] || row.priority==900) {
		let x=exact(row,'mwan',gen,true), w=tables[row.table];
		check(matches(x,[row]) && (!x.src || x.src===w?.source),'foreign_rule');
		if (x.value) {
			check(!marks[x.table],'duplicate_mark');
			marks[x.table]=true;
			let lookup=ip('route get '+probe+' mark '+x.value);
			check(length(lookup)==1 && lookup[0].dev===w.dev && int(lookup[0].table)===x.table,'bad_lookup');
		}
		push(rules,x);
	}
	check(length(slots)>0 && length(keys(marks))===length(slots),'missing_paths');
	return {exact_rules:rules,exact_routes:routes,slots};
}
