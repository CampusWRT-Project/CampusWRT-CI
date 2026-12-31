// SPDX-License-Identifier: MIT
// A registered flowtable is only a candidate. Every admission rule must
// match our one expiring path, its MWAN slot and the terminal UARF class.
import { capture } from './runtime.uc';

export function gated(doc, drained) {
	if (type(doc?.nftables)!='array') return false;
	let gate, chain, flows=0;
	for (let entry in doc.nftables) {
		let s=entry.set, c=entry.chain, r=entry.rule;
		if (drained && entry.table?.family==='inet' && entry.table.name==='cg_accel') return false;
		if (s?.family=='inet' && s.table=='campusguard' && s.name=='cg_admitted') gate=s;
		if (c?.family=='inet' && c.table=='campusguard' && c.name=='forward_offload') chain=c;
		for (let expr in (r?.expr || [])) {
			if (!exists(expr,'flow') && !exists(expr,'flow_offload')) continue;
			let action=expr.flow ?? expr.flow_offload;
			if ((action?.op ?? 'add')!=='add' || index(['cg_ft','@cg_ft'],action?.flowtable ?? action?.name)<0) return false;
			let m=r.expr[0]?.match, left=m?.left?.concat;
			let terminal=r.expr[2]?.match;
			if (r.family!='inet' || r.table!='campusguard' || r.chain!='forward_offload' ||
			    r.comment!='cg_terminal' || m?.op!='==' || m.right!='@cg_admitted' ||
			    length(left)!=3 || left[0]?.meta?.key!='iif' || left[1]?.meta?.key!='oif' ||
			    left[2]?.['&']?.[0]?.ct?.key!='mark' || left[2]['&'][1]!==0xfc000000 ||
			    r.expr[1]?.match?.left?.ct?.key!='direction' || r.expr[1].match.op!='==' ||
			    r.expr[1].match.right!='original' || terminal?.left?.['&']?.[0]?.ct?.key!='mark' ||
			    terminal.left['&'][1]!==0x000fffff || terminal.op!='==' || terminal.right!==43)
				return false;
			flows++;
		}
	}
	if (drained && length(gate?.elem || [])) return false;
	return !flows || (chain?.hook=='forward' && chain.prio===5 && gate?.size===1 &&
		index(gate.flags,'timeout')>=0 && join('.',gate.type)=='iface_index.iface_index.mark');
}

export function gates_safe(drained) {
	return gated(json(capture('nft -j list ruleset',262144)),drained);
}
