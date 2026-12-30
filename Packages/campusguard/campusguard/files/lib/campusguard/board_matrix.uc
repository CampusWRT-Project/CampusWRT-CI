// SPDX-License-Identifier: MIT
import { check } from './runtime.uc';
import { trust, signed_document, trusted_time } from './trust.uc';

const fields=['board_revision','image_sha256','arch','endian','kernel','driver',
	'topology','family','direction','backend','actuator','feature','policy_digest'];

export function qualifications() {
	let doc=signed_document(trust+'/board-matrix.json',trust+'/board-matrix.sig',trust+'/qualification.pem');
	let now=trusted_time(), seen={};
	check(doc?.schema_version===1 && doc.role==='qualification' && type(doc.rows)=='array' &&
		length(doc.rows)>0 && length(doc.rows)<=128,'invalid_matrix');
	for (let row in doc.rows) {
		for (let k in [...fields,'case_id','withdrawal_scope']) if (k!='family')
			check(type(row[k])=='string' && match(row[k],/^[A-Za-z0-9_.:+,\/-]{1,128}$/),'invalid_tuple');
		for (let k in ['image_sha256','policy_digest']) check(match(row[k],/^[a-f0-9]{64}$/),'bad_digest');
		check((row.family===4 || row.family===6) && index(['up','down'],row.direction)>=0 &&
			index(['little','big'],row.endian)>=0 && index(['board','vm','software'],row.platform)>=0 &&
			index(['flow','interface','client'],row.withdrawal_scope)>=0,'invalid_scope');
		if (row.backend!='cpu' && row.backend!='flowtable_sw')
			check(index(['qca_ppe','qca_ecm','mtk_hwnat'],row.backend)>=0 && row.platform=='board' &&
				!match(row.board_revision+'/'+row.topology+'/'+row.driver,
					/(^|[_.:\/-])(vm|kvm|qemu|virtual|software|virtio)([_.:\/-]|$)/i),'physical_only');
		for (let k in ['issued_at','expires_at','receiver_bytes','management_latency_ms','pairs',
		    'byte_error_bps','forbidden_admissions']) check(type(row[k])=='int' && row[k]>=0,'invalid_measurement');
		check(row.issued_at<=now && now<row.expires_at && row.expires_at-row.issued_at<=7776000,'expired_row');
		check(row.receiver_bytes>0 && row.pairs>=5 && row.byte_error_bps<=500 && !row.forbidden_admissions,
			'failed_measurement');
		for (let k in ['installed','observed','accounting','enforcement','positive_control','recovery'])
			check(row[k]===true,'missing_control');
		for (let k in ['class_44','pending','client_policy','strict_routing','ecn'])
			check(row.negative_controls?.[k]===true,'missing_exclusion');
		let key=sprintf('%J',map(fields,k=>row[k]));
		check(!seen[key],'duplicate_tuple');
		seen[key]=true;
	}
	return doc.rows;
}

export function certified(rows,scope) {
	for (let row in rows) {
		let same=true;
		for (let k in fields) if (row[k]!==scope[k]) same=false;
		if (same) return row;
	}
	return null;
}
