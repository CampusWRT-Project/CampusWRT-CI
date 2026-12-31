'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';
'require campusguard.ui as cgui';

const callClients = rpc.declare({
	object: 'luci.campusguard',
	method: 'clients',
	expect: { clients: [] }
});

const callQosSetPriority = rpc.declare({
	object: 'luci.campusqos',
	method: 'set_client_priority',
	params: ['ip', 'priority', 'lease_epoch']
});

function routeConflicts(rows, mode) {
	if (mode !== 'dual_split') return [];
	const seen = new Map(), conflicts = new Set();
	for (const row of rows) {
		if (row.enabled === '0' || !['pc', 'mobile'].includes(row.route) ||
		    !/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(row.ip || '') ||
		    row.ip.split('.').some(part => Number(part) > 255)) continue;
		if (seen.has(row.ip) && seen.get(row.ip) !== row.route) conflicts.add(row.ip);
		if (seen.size >= 128 && !seen.has(row.ip)) return null;
		seen.set(row.ip, row.route);
	}
	return Array.from(conflicts);
}

function warnRoutes() {
	const ips = routeConflicts(uci.sections('campusguard', 'client'), uci.get('campusguard', 'main', 'mode'));
	if (!ips || ips.length) ui.addNotification(null, E('p', {}, [ips ?
		_('以下 IP 同时指定 PC 和移动出口。新建未标记连接优先走 PC，已有连接保留原标记。') + ' ' + ips.join(', ') :
		_('终端过多，出口冲突检查未完成。')]), 'warning');
}

function clsPill(cls) {
	if (cls === 'pc') return cgui.pill('info', 'PC · WAN1');
	if (cls === 'mobile') return cgui.pill('purple', 'Mobile · WAN2');
	return cgui.pill('muted', '自动 / 未知');
}

return view.extend({
	load: function() {
		return Promise.all([
			callClients().catch(function() { return []; }),
			uci.load('campusguard')
		]);
	},

	render: function(data) {
		cgui.injectCss();
		warnRoutes();
		const clients = data[0] || [];
		let s, o;

		let quickBusy = false;
		const quickAssign = function(c, routeVal, banVal, httpdnsVal) {
			if (quickBusy) return;
			quickBusy = true;
			let macMatch, ipMatch;
			uci.sections('campusguard', 'client', function(sec) {
				if (!macMatch && c.mac && sec.mac && sec.mac.toLowerCase() === c.mac.toLowerCase())
					macMatch = sec['.name'];
				if (!ipMatch && c.ip && sec.ip === c.ip && (!c.mac || !sec.mac))
					ipMatch = sec['.name'];
			});
			let sid = macMatch || ipMatch;
			if (!sid) {
				sid = uci.add('campusguard', 'client');
				if (c.hostname) uci.set('campusguard', sid, 'comment', c.hostname);
			}
			uci.set('campusguard', sid, 'enabled', '1');
			if (c.ip) uci.set('campusguard', sid, 'ip', c.ip);
			if (c.mac) uci.set('campusguard', sid, 'mac', c.mac);
			if (routeVal !== null) uci.set('campusguard', sid, 'route', routeVal);
			if (banVal !== null) uci.set('campusguard', sid, 'ban', banVal ? '1' : '0');
			if (httpdnsVal !== null && httpdnsVal !== undefined) uci.set('campusguard', sid, 'httpdns_bypass', httpdnsVal ? '1' : '0');
			warnRoutes();
			return uci.save().then(function() {
				return uci.apply();
			}).then(function() {
				ui.addNotification(null, E('p', {}, [_('已更新终端 %s 策略并重载 nftables。').format(c.ip || c.mac)]), 'info');
				window.location.reload();
			}).catch(function(err) {
				quickBusy = false;
				ui.addNotification(null, E('p', {}, [_('保存终端规则失败: %s').format(err && err.message ? err.message : String(err))]), 'error');
			});
		};

		const quickQosVip = function(c) {
			if (!c.ip || !c.lease_epoch) return;
			callQosSetPriority(c.ip, 'gaming', c.lease_epoch).then(function(r) {
				if (r && r.ok) {
					ui.addNotification(null, E('p', {}, [_('已将 %s (%s) 的 CampusQoS 优先级设为电竞，保留原有限速和启用状态。').format(c.hostname || c.ip, c.ip)]), 'info');
				} else if (r && r.code === 'lease_changed') {
					return callClients().then(function(fresh) {
						renderList(fresh);
						ui.addNotification(null, E('p', _('租约已变更，已刷新终端列表，请重新选择。')), 'warning');
					});
				} else {
					ui.addNotification(null, E('p', _('同步 CampusQoS 失败，请确认已安装并启用 CampusQoS。')), 'warning');
				}
			}).catch(function() {
				ui.addNotification(null, E('p', _('请确认 CampusQoS 已安装且支持单独设置优先级。')), 'warning');
			});
		};

		const listHost = E('div', {});
		const renderList = function(list) {
			let pcCnt = 0, mbCnt = 0, ruleCnt = 0, banCnt = 0;
			list.forEach(function(c) {
				if (c.detected === 'pc') pcCnt++;
				else if (c.detected === 'mobile') mbCnt++;
			});
			uci.sections('campusguard', 'client', function(sec) {
				if (sec.enabled !== '0') {
					ruleCnt++;
					if (sec.ban === '1') banCnt++;
				}
			});

			const rows = [];
			if (!list.length) {
				rows.push(E('tr', {}, [
					E('td', { 'colspan': '5', 'class': 'cw-empty' }, _('当前暂无在线局域网终端记录。'))
				]));
			} else {
				list.forEach(function(c) {
					rows.push(E('tr', {}, [
						E('td', {}, [
							E('div', { 'style': 'font-weight:600;' }, [String(c.hostname || _('未命名设备'))]),
							E('div', { 'class': 'cw-mono', 'style': 'opacity:.72;font-size:11.5px;' }, [String(c.ip || '-')])
						]),
						E('td', { 'class': 'cw-mono' }, [String(c.mac || '-')]),
						E('td', { 'class': 'cw-mono', 'style': 'opacity:.8;max-width:200px;word-break:break-all;' }, [String(c.vendor || '-')]),
						E('td', {}, clsPill(c.detected)),
						E('td', { 'style': 'text-align:right;' }, E('div', { 'class': 'cw-btn-group', 'style': 'justify-content:flex-end;' }, [
							E('button', { 'class': 'cbi-button cbi-button-apply cw-btn-xs', 'disabled': !c.lease_epoch, 'click': function() { quickQosVip(c); } }, _('QoS VIP')),
							E('button', { 'class': 'cbi-button cbi-button-action cw-btn-xs', 'click': function() { quickAssign(c, null, null, true); } }, _('放行DoH')),
							E('button', { 'class': 'cbi-button cbi-button-action cw-btn-xs', 'click': function() { quickAssign(c, 'pc', null, null); } }, _('PC口')),
							E('button', { 'class': 'cbi-button cbi-button-action cw-btn-xs', 'click': function() { quickAssign(c, 'mobile', null, null); } }, _('手机口')),
							E('button', { 'class': 'cbi-button cbi-button-reset cw-btn-xs', 'click': function() { quickAssign(c, 'auto', false, null); } }, _('自动/解禁')),
							E('button', { 'class': 'cbi-button cbi-button-negative cw-btn-xs', 'click': function() { quickAssign(c, null, true, null); } }, _('禁网'))
						]))
					]));
				});
			}

			listHost.replaceChildren();
			listHost.appendChild(E('div', { 'class': 'cw-page' }, [
				E('div', { 'class': 'cw-hero' }, [
					E('div', {}, [
						E('div', { 'class': 'cw-hero-title' }, _('终端分类与精细管控')),
						E('p', { 'class': 'cw-hero-desc' }, _('基于 dnsmasq Option 60 / Option 55 / 主机名自动识别局域网 PC 与手机，支持按设备指定双线出口、一键禁网拉黑与独立限速。'))
					]),
					E('div', { 'class': 'cw-hero-actions' }, [
						E('button', {
							'class': 'cbi-button cbi-button-action',
							'click': function() {
								callClients().then(function(res) {
									renderList(res || []);
								});
							}
						}, _('刷新在线终端'))
					])
				]),
				E('div', { 'class': 'cw-grid' }, [
					cgui.kpi(_('在线终端总数'), String(list.length), _('局域网活跃 DHCP 租约'), 'ok'),
					cgui.kpi(_('已识别 PC 终端'), String(pcCnt), _('Windows / macOS / Linux'), 'info'),
					cgui.kpi(_('已识别移动终端'), String(mbCnt), _('Android / iOS 设备'), 'purple'),
					cgui.kpi(_('手动覆盖 / 禁网'), ruleCnt + ' / ' + banCnt, _('手动规则优先于自动分类'), banCnt > 0 ? 'err' : 'warn')
				]),
				E('div', { 'class': 'cw-card', 'style': 'margin-bottom:14px;' }, [
					E('div', { 'class': 'cw-card-hd' }, [
						E('h3', { 'class': 'cw-card-title' }, _('在线终端自动识别列表')),
						cgui.pill('info', list.length + ' 台在线', false)
					]),
					E('div', { 'style': 'overflow-x:auto;' }, [
						E('table', { 'class': 'cw-tbl' }, [
							E('thead', {}, E('tr', {}, [
								E('th', {}, _('终端 / IP')),
								E('th', {}, _('MAC 地址')),
								E('th', {}, _('DHCP Vendor (Opt 60)')),
								E('th', {}, _('自动分类')),
								E('th', { 'style': 'text-align:right;' }, _('快捷管控'))
							])),
							E('tbody', {}, rows)
						])
					])
				])
			]));
		};
		renderList(clients);

		const m = new form.Map('campusguard');

		s = m.section(form.NamedSection, 'dual', 'dual');
		s.anonymous = true;
		s.render = function() {
			return listHost;
		};

		s = m.section(form.GridSection, 'client', _('手动终端规则（优先级高于自动识别）'));
		s.addremove = true;
		s.anonymous = true;

		o = s.option(form.Flag, 'enabled', _('启用'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'comment', _('备注'));
		o.placeholder = '如：舍友笔记本';

		o = s.option(form.Value, 'ip', _('IP 地址'));
		o.datatype = 'ip4addr';

		o = s.option(form.Value, 'mac', _('MAC 地址（禁网可选）'));
		o.datatype = 'macaddr';

		o = s.option(form.ListValue, 'route', _('双终端出口覆盖'));
		o.value('auto', _('自动识别'));
		o.value('pc', _('强制 PC 主口 (WAN1)'));
		o.value('mobile', _('强制移动副口 (WAN2)'));
		o.default = 'auto';

		o = s.option(form.Flag, 'ban', _('一键禁网'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'httpdns_bypass', _('免 HttpDNS 拦截'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Value, 'dl_kbps', _('下行硬限速 (KB/s，1 MB/s = 1024；建议优先用 CampusQoS kbps)'));
		o.datatype = 'range(0,10000000)';
		o.default = '0';

		o = s.option(form.Value, 'ul_kbps', _('上行硬限速 (KB/s，1 MB/s = 1024；建议优先用 CampusQoS kbps)'));
		o.datatype = 'range(0,10000000)';
		o.default = '0';

		return m.render();
	}
});
