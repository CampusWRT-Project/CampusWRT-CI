'use strict';
'require rpc';
'require view';

const summary = rpc.declare({ object: 'luci.campusguard.stats', method: 'summary_v2', expect: {} });
return view.extend({
	load: function() { return summary(); },
	render: function(d) {
		return E('div', {}, [
			E('h2', {}, _('运行摘要')),
			E('p', {}, _('已配置项目数') + ' · ' + (Number.isInteger(d.configured) ? d.configured : '—'))
		]);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
