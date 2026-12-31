// SPDX-License-Identifier: MIT
// IDs move with UCI accounts. No username, password or credential hash is
// recorded in the slot journal. Reserve survivors before placing new lines.
export function retained_line(previous,line) {
	return !!(line.same_parent && previous?.device===line.dev && previous.line_id===line.line_id &&
		previous.slot===''+line.slot && previous.table_id===''+line.table_id);
}

export function line_weight(previous,line) {
	return retained_line(previous,line) && match(previous.weight || '',/^(100|[1-9][0-9]?)$/)?previous.weight:'1';
}

export function allocate(lines,prior,limit,bindings) {
	if (length(lines)>24 || length(lines)>limit) die('budget_exceeded');
	if (prior?.schema_version!==1 || type(prior.lines)!='array' || length(prior.lines)>24 ||
	    type(prior.epoch)!='int' || prior.epoch<0 || prior.epoch>=4294967295) die('invalid_slot_state');
	let old={}, used={}, seen={}, epoch=prior.epoch;
	function validate(id) {
		if (type(id)!='string' || !match(id,/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/))
			die('invalid_line_id');
	}
	for (let row in prior.lines) {
		validate(row.line_id);
		if (exists(old,row.line_id) || type(row.slot)!='int' || row.slot<0 || row.slot>=24 ||
		    used[row.slot] || type(row.path_epoch)!='int' || row.path_epoch<1 || row.path_epoch>epoch)
			die('invalid_slot_state');
		old[row.line_id]=row;
		used[row.slot]=true;
	}
	used={};
	// The daemon retains tombstones for this boot. Never recycle a mark
	// whose old conntrack interpretation can still be live.
	if (bindings!=null) {
		if (type(bindings)!='array' || length(bindings)>24) die('invalid_mwan_bindings');
		let reserved={};
		// A fresh boot can start with slot 1 alone. The array position is
		// not the reserved slot, even when the journal is sorted.
		for (let b in bindings) {
			validate(b.line_id);
			if (type(b.slot)!='int' || b.slot<0 || b.slot>=24 || used[b.slot] ||
			    type(b.path_epoch)!='int' || b.path_epoch<=0 || b.path_epoch>4294967295 ||
			    exists(reserved,b.line_id)) die('invalid_mwan_bindings');
			used[b.slot]=true;
			reserved[b.line_id]=true;
			let row=old[b.line_id];
			if (row && row.slot!==b.slot) die('slot_conflict');
			if (!row) old[b.line_id]={line_id:b.line_id,slot:b.slot,path_epoch:b.path_epoch,parent:null};
			epoch=max(epoch,b.path_epoch);
		}
		for (let id,row in old) if (!reserved[id] && used[row.slot]) delete old[id];
	}
	for (let l in lines) {
		validate(l.line_id);
		if (exists(seen,l.line_id)) die('duplicate_line_id');
		seen[l.line_id]=true;
		let row=old[l.line_id];
		if (row) used[row.slot]=true;
	}
	let result=[];
	for (let l in lines) {
		let row=old[l.line_id], slot=row?.slot ?? 0;
		if (!row) while (used[slot]) slot++;
		if (slot>=24) die('slot_capacity_exhausted');
		used[slot]=true;
		if (!row || row.parent!==l.parent) {
			if (++epoch>4294967295) die('epoch_exhausted');
			row={line_id:l.line_id,slot,path_epoch:epoch,parent:l.parent};
		}
		l.retained_parent=old[l.line_id]?.parent===l.parent && !!match(l.parent || '',/@[1-9][0-9]*$/);
		l.slot=slot;
		l.path_epoch=row.path_epoch;
		l.line_no=slot+1;
		let letter=l.role=='wireless'?'m':'w';
		l.iface='md_'+letter+l.line_no;
		l.dev='md'+letter+l.line_no;
		l.metric=100+slot*10;
		l.table_id=1000+slot;
		l.fwmark=sprintf('0x%08x',(slot+1)<<26);
		push(result,row);
	}
	sort(lines,(a,b)=>a.slot-b.slot);
	for (let i=0;i<length(lines);i++) lines[i].account_idx=i+1;
	sort(result,(a,b)=>a.slot-b.slot);
	return {schema_version:1,epoch,lines:result};
}
