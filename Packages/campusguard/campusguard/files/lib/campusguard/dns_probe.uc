// SPDX-License-Identifier: MIT
import { query } from 'resolv';
let name=ARGV[0], expected=ARGV[1], n=int(ARGV[2]);
if (!match(name || '',/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/) ||
    (expected!='NXDOMAIN' && length(iptoarr(expected))!=4) || n<0 || n>2) exit(1);
for (let port in slice([5054,5053,53],2-n)) {
	let answer=query(name,{type:'A',nameserver:['127.0.0.1#'+port],retries:1,timeout:850});
	let row=answer?.[name];
	if (expected=='NXDOMAIN' ? row?.rcode!=='NXDOMAIN' :
	    length(row?.A)!=1 || row.A[0]!==expected) exit(1);
}
