'use strict';
'require view';
'require rpc';
'require ui';
'require campusguard.ui as cgui';

const callDiag = rpc.declare({ object: 'luci.campusguard', method: 'diag', expect: {} });
const callAudit = rpc.declare({ object: 'luci.campusguard', method: 'live_audit', params: [ 'seconds' ], expect: {} });
const callRepair = rpc.declare({ object: 'luci.campusguard', method: 'repair', params: [ 'action' ], expect: {} });
function op(method, params) {
	return rpc.declare({ object: 'luci.campusguard.ops', method: method, params: params, expect: {} });
}
const preview = op('preview_v2', ['intent', 'base_generation']);
const apply = op('apply_v2', ['plan_id', 'request_id']);
const operation = op('operation_v2', ['operation_id']);
const confirmOperation = op('confirm_v2', ['operation_id', 'desired_generation']);
const capabilities = op('capabilities_v3', []);
const confirmProtected = op('confirm_protected_v3', ['operation_id', 'desired_generation']);
const stageSecret = rpc.declare({
	object: 'luci.campusauth.secrets',
	method: 'stage_v3',
	params: [ 'account', 'action', 'username', 'password', 'plan_id', 'request_id' ],
	expect: {}
});

async function callWizard(mode, auth, username, password, province, profile, protect) {
	const caps = await capabilities();
	const methods = [
		'preview_v2', 'apply_v2', 'operation_v2', 'confirm_v2', 'confirm_protected_v3'
	];
	if (caps.protocol !== 3 || caps.protected !== true || caps.staging !== true ||
	    !Array.isArray(caps.methods) || !methods.every(name => caps.methods.includes(name)))
		return { ok: false, code: 'upgrade_required' };

	const bytes = window.crypto.getRandomValues(new Uint8Array(16));
	const request = Array.from(bytes, v => v.toString(16).padStart(2, '0')).join('');
	const intent = {
		mode, auth, province,
		esurfing_profile: profile,
		protocol: 3,
		account: !!(username || password),
		protected: protect
	};
	let p = await preview(intent, 0);
	if (p.code === 'stale_base')
		p = await preview(intent, p.desired_generation);
	if (!p.ok)
		return p;
	if (p.protocol !== 3 || p.protected !== protect || !/^[0-9a-f]{32}$/.test(p.plan_id) ||
	    !Array.isArray(p.changes) || !Number.isInteger(p.keys))
		return { ok: false, code: 'upgrade_required' };

	if (!window.confirm(_('将复核 %d 个配置项，修改 %d 项。继续应用？').format(p.keys, p.changes.length)))
		return { ok: false, code: 'cancelled' };
	if (intent.account) {
		const saved = await stageSecret(auth, 'replace', username, password, p.plan_id, request);
		if (saved.ok !== true)
			return saved;
	}
	let r = await apply(p.plan_id, request);
	if (r.accepted !== true || r.unchanged === true)
		return r;
	const id = r.operation_id;
	const generation = r.desired_generation;
	if (!/^[0-9a-f]{32}$/.test(id) || r.request_id !== request || !Number.isInteger(generation) || generation < 1)
		throw new Error(_('操作回执无效。'));
	ui.addNotification(null, E('p', _('请求已接受，正在核验服务状态。')), 'info');
	for (let i = 0; i < 90 && ['applying','verifying','rolling_back','unverified'].includes(r.phase); i++) {
		await new Promise(function(resolve) { setTimeout(resolve, 1000); });
		r = await operation(id);
		if (r.operation_id !== id || r.request_id !== request)
			throw new Error(_('操作回执不匹配。'));
	}
	if (r.phase === 'awaiting_confirmation' && protect && r.desired_generation === generation) {
		if (!window.confirm(_('新配置已验证。确认当前管理连接可用并保留配置？取消后将超时回滚。')))
			return { ok: false, code: 'confirmation_pending' };
		r = await confirmProtected(id, generation);
	}
	if (r.phase === 'applied') {
		r = await confirmOperation(id, generation);
		if (r.operation_id !== id || r.request_id !== request || r.desired_generation !== generation)
			throw new Error(_('配置版本不匹配。'));
	}
	return r;
}

function stepPill(st) {
	if (st === 'pass') return cgui.pill('ok', '正常');
	if (st === 'warn') return cgui.pill('warn', '提醒');
	if (st === 'fail') return cgui.pill('err', '异常');
	return cgui.pill('muted', st || '未知');
}

return view.extend({
	load: function() {
		return callDiag().catch(function() { return { steps: [] }; });
	},

	render: function(diagData) {
		cgui.injectCss();

		const modeSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'single_pc' }, '单终端伪装 - Windows PC（推荐默认）'),
			E('option', { 'value': 'single_mb' }, '单终端伪装 - Android 手机'),
			E('option', { 'value': 'dual_split' }, '双终端分流（PC→WAN1 / 手机→WAN2）')
		]);

		const protect = E('input', { type: 'checkbox' });
		const authSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'none' }, '无需客户端（纯 DHCP / 网页手动登录）'),
			E('option', { 'value': 'weblogin' }, '开源网页自动登录 (WebLogin / 深澜 / 锐捷)'),
			E('option', { 'value': 'drcom' }, 'Dr.COM (DogCom)'),
			E('option', { 'value': 'atclient' }, '安朗 / 安腾 (ATClient UDP 3848)'),
			E('option', { 'value': 'esurfing' }, '天翼校园 / 飞Young（湖北 / 云南）'),
		]);

		const esSel = E('select', { 'class': 'cbi-input-select', 'style': 'display:none' }, [
			E('option', { 'value': 'hubei_mac' }, '湖北飞Young Mac (!^Mswx0)'),
			E('option', { 'value': 'hubei_android' }, '湖北飞Young Android (!^Adcm0)'),
			E('option', { 'value': 'yunnan_web' }, '云南天翼 Web (!^B6EA)'),
			E('option', { 'value': 'yunnan_pppoe' }, '云南天翼 PPPoE (!^B6EA)'),
			E('option', { 'value': 'yunnan_dhcp_pppoe' }, '云南先切DHCP认证再切PPPoE')
		]);

		const nkSel = E('select', { 'class': 'cbi-input-select', 'style': 'display:none' }, [
			E('option', { 'value': 'chongqing' }, '重庆 (cqxinliradius002)'),
			E('option', { 'value': 'hubei' }, '湖北 (hubtxinli01)'),
			E('option', { 'value': 'zhejiang_xiaoyuan' }, '浙江校园闪讯'),
			E('option', { 'value': 'shandong' }, '山东移动'),
			E('option', { 'value': 'hebei' }, '河北网通'),
			E('option', { 'value': 'shanxi' }, '山西翼讯'),
			E('option', { 'value': 'gansu' }, '甘肃电信'),
			E('option', { 'value': 'hainan' }, '海南')
		]);

		const userInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '校园网账号（可选）' });
		const passInp = E('input', { 'type': 'password', 'class': 'cbi-input-text', 'placeholder': '校园网密码（可选）' });

		const webHint = E('small', { 'style': 'display:none' },
			_('首次使用 WebLogin，请先在 CampusAuth 中配置学校预设和登录 URL。'));
		authSel.addEventListener('change', function() {
			webHint.style.display = authSel.value === 'weblogin' ? 'block' : 'none';
			esSel.style.display = (authSel.value === 'esurfing') ? '' : 'none';
			nkSel.style.display = (authSel.value === 'netkeeper') ? '' : 'none';
		});

		const summaryHost = E('div', {});
		const diagContainer = E('div', {});

		const renderDiagTable = function(d) {
			const steps = (d && d.steps) || [];
			let okCnt = 0, warnCnt = 0, failCnt = 0;
			steps.forEach(function(it) {
				if (it.status === 'pass') okCnt++;
				else if (it.status === 'warn') warnCnt++;
				else if (it.status === 'fail') failCnt++;
			});

			summaryHost.replaceChildren();
			summaryHost.appendChild(E('div', { 'class': 'cw-btn-group' }, [
				cgui.pill('ok', '正常 ' + okCnt),
				cgui.pill(warnCnt > 0 ? 'warn' : 'muted', '提醒 ' + warnCnt),
				cgui.pill(failCnt > 0 ? 'err' : 'muted', '异常 ' + failCnt),
				E('span', { 'style': 'font-size:12px;opacity:.68;margin-left:4px;' }, [_('时间：') + ((d && d.timestamp) || '-')])
			]));

			const rows = [];
			if (!steps.length) {
				rows.push(E('tr', {}, [E('td', { 'colspan': '3', 'class': 'cw-empty' }, _('暂无诊断结果。'))]));
			} else {
				steps.forEach(function(it) {
					rows.push(E('tr', {}, [
						E('td', { 'style': 'font-weight:600;white-space:nowrap;' }, [String(it.name || it.id)]),
						E('td', { 'style': 'width:90px;' }, stepPill(it.status)),
						E('td', { 'class': 'cw-mono', 'style': 'opacity:.88;' }, [String(it.detail || '')])
					]));
				});
			}

			diagContainer.replaceChildren();
			diagContainer.appendChild(E('div', { 'style': 'overflow-x:auto;' }, [
				E('table', { 'class': 'cw-tbl' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('子系统检查项')),
						E('th', {}, _('状态')),
						E('th', {}, _('诊断详情'))
					])),
					E('tbody', {}, rows)
				])
			]));
		};
		renderDiagTable(diagData);

		const runRepair = function(action, label) {
			return callRepair(action).then(function(r) {
				ui.addNotification(null, E('p', [label + (r?.ok === true ? ' 已执行。' : ' 执行失败。')]), r?.ok === true ? 'info' : 'error');
				setTimeout(function() {
					callDiag().then(renderDiagTable);
				}, 1500);
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, [label + ' 执行失败。' + String(err)]), 'error');
			});
		};

		/* Live WAN anti-detection audit UI */
		const auditSecSel = E('select', { 'class': 'cbi-input-select', 'style': 'height:30px;font-size:12px;' }, [
			E('option', { 'value': '3' }, '3 秒快速抓包'),
			E('option', { 'value': '5', 'selected': 'selected' }, '5 秒标准体检'),
			E('option', { 'value': '10' }, '10 秒深度体检')
		]);
		const auditScoreHost = E('div', { 'class': 'cw-btn-group' }, [cgui.pill('muted', '待体检', false)]);
		const auditTrapBanner = E('div', { 'style': 'display:none;margin-bottom:10px;padding:10px 14px;border-radius:8px;border:1px solid rgba(239,68,68,.45);background:rgba(239,68,68,.1);font-size:12.5px;' });
		const auditTableHost = E('div', {}, [
			E('div', { 'style': 'font-size:12.5px;opacity:.72;padding:8px 2px;' },
				'点击右侧「开始防检测体检」，路由器将实时检查硬件卸载旁路陷阱、IPv6 泄漏并抓包验证出站 TTL / IPID / DSCP / SYN TS 归一率。')
		]);
		let auditRunning = false;

		const renderAudit = function(res) {
			if (!res || !res.ok) {
				auditScoreHost.replaceChildren();
				auditScoreHost.appendChild(cgui.pill('err', '体检失败'));
				return;
			}
			const sc = Number(res.score) || 0;
			const tone = sc >= 90 ? 'ok' : (sc >= 75 ? 'warn' : 'err');
			auditScoreHost.replaceChildren();
			auditScoreHost.appendChild(cgui.pill(tone, '防检测得分 ' + sc + ' / 100 · ' + (res.grade || '-')));
			auditScoreHost.appendChild(E('span', { 'style': 'font-size:12px;opacity:.68;' }, ['时间：' + (res.timestamp || '-')]));

			if (res.offload_trap) {
				auditTrapBanner.style.display = '';
				auditTrapBanner.replaceChildren();
				auditTrapBanner.appendChild(E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;' }, [
					E('span', {}, ['⚠ 检测到硬件卸载旁路陷阱：' + (res.offload_issues || []).join('、') + '（可能绕过 eBPF/NFQUEUE 导致校园网检测特征漏出）']),
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-negative',
						'click': function() {
							runRepair('fix_offload', '一键关闭冲突硬件卸载').then(function() {
								setTimeout(startAudit, 1800);
							});
						}
					}, '一键关闭冲突硬件卸载')
				]));
			} else {
				auditTrapBanner.style.display = 'none';
			}

			const rows = (res.checks || []).map(function(it) {
				return E('tr', {}, [
					E('td', { 'style': 'font-weight:600;white-space:nowrap;' }, [String(it.name || it.id)]),
					E('td', { 'style': 'width:86px;' }, stepPill(it.status)),
					E('td', { 'style': 'width:68px;text-align:center;' }, [it.penalty > 0 ? ('-' + it.penalty) : '满分']),
					E('td', { 'class': 'cw-mono', 'style': 'opacity:.88;' }, [String(it.detail || '')])
				]);
			});
			auditTableHost.replaceChildren();
			auditTableHost.appendChild(E('div', { 'style': 'overflow-x:auto;' }, [
				E('table', { 'class': 'cw-tbl' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('防检测体检维度')),
						E('th', {}, _('结果')),
						E('th', { 'style': 'text-align:center;' }, _('扣分')),
						E('th', {}, _('实测详情'))
					])),
					E('tbody', {}, rows)
				])
			]));
		};

		const auditBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'click': function() { startAudit(); }
		}, _('开始防检测体检'));

		const startAudit = function() {
			if (auditRunning) return;
			auditRunning = true;
			auditBtn.disabled = true;
			const sec = parseInt(auditSecSel.value, 10) || 5;
			auditBtn.textContent = '正在抓包体检 (' + sec + 's)...';
			callAudit(sec).then(function(res) {
				auditRunning = false;
				auditBtn.disabled = false;
				auditBtn.textContent = '开始防检测体检';
				renderAudit(res);
			}).catch(function(err) {
				auditRunning = false;
				auditBtn.disabled = false;
				auditBtn.textContent = '开始防检测体检';
				ui.addNotification(null, E('p', {}, ['实时体检调用失败：' + String(err)]), 'error');
			});
		};

		return E('div', { 'class': 'cw-page' }, [
			E('div', { 'class': 'cw-hero' }, [
				E('div', {}, [
					E('div', { 'class': 'cw-hero-title' }, _('新手向导与全链路诊断')),
					E('p', { 'class': 'cw-hero-desc' }, _('三步快速完成防检测与校园网认证初始化，并一键体检 7 大核心子系统状态。'))
				]),
				E('div', { 'class': 'cw-hero-actions' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function() { callDiag().then(renderDiagTable); }
					}, _('立即重新诊断'))
				])
			]),

			/* 一、三步快速配置向导 */
			E('div', { 'class': 'cw-card', 'style': 'margin-bottom:14px;' }, [
				E('div', { 'class': 'cw-card-hd' }, [
					E('h3', { 'class': 'cw-card-title' }, _('一、新手三步快速配置向导')),
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function(ev) {
							const btn = ev.currentTarget;
							if (btn.disabled) return;
							btn.disabled = true;
							return callWizard(modeSel.value, authSel.value, userInp.value, passInp.value, nkSel.value, esSel.value, protect.checked).then(function(res) {
								const verified = res && res.ok === true && res.ready === true && res.operation_id && res.applied_generation > 0 && res.phase === 'applied' && res.applied_generation === res.desired_generation;
								ui.addNotification(null, E('p', verified ? _('服务状态已核验。') :
									_('尚未核验生效') + ' · ' + (res?.phase || res?.code || 'unknown')), verified ? 'info' : 'warning');
								setTimeout(function() { callDiag().then(renderDiagTable); }, 1500);
							}).catch(function() {
								ui.addNotification(null, E('p', {}, [_('向导应用失败。请重新检查服务状态。')]), 'error');
							}).finally(function() {
								passInp.value = '';
								btn.disabled = false;
							});
						}
					}, _('一键应用向导配置'))
				]),
				E('div', { 'class': 'cw-step-grid' }, [
					E('div', { 'class': 'cw-step' }, [
						E('div', { 'class': 'cw-step-hd' }, [E('span', { 'class': 'cw-step-num' }, '1'), _('选择防检测模式')]),
						E('div', { 'style': 'font-size:12px;opacity:.72;' }, _('单宿舍推荐默认 Windows PC 单终端伪装')),
						modeSel
					]),
					E('div', { 'class': 'cw-step' }, [
						E('div', { 'class': 'cw-step-hd' }, [E('span', { 'class': 'cw-step-num' }, '2'), _('选择校园网认证方式')]),
						E('div', { 'style': 'font-size:12px;opacity:.72;' }, _('选择学校对应的拨号或网页认证协议')),
						authSel,
						E('label', {}, [protect, _('启用保护确认，连接丢失时回滚')]),
						webHint,
						esSel,
						nkSel
					]),
					E('div', { 'class': 'cw-step' }, [
						E('div', { 'class': 'cw-step-hd' }, [E('span', { 'class': 'cw-step-num' }, '3'), _('更新本机认证凭据')]),
						E('div', { 'style': 'font-size:12px;opacity:.72;' }, _('留空保留原凭据。凭据单独保存，配置回滚时不会撤销。')),
						userInp,
						passInp
					])
				])
			]),

			/* 二、全链路诊断与快捷修复 */
			E('div', { 'class': 'cw-card' }, [
				E('div', { 'class': 'cw-toolbar' }, [
					E('h3', { 'class': 'cw-card-title' }, _('二、全链路综合诊断')),
					summaryHost
				]),
				E('div', { 'class': 'cw-toolbar', 'style': 'padding-bottom:10px;border-bottom:1px solid var(--cw-bd);' }, [
					E('div', { 'class': 'cw-btn-group' }, [
						E('button', { 'class': 'cbi-button cbi-button-action cw-btn-xs', 'click': function() { runRepair('renew_wan', '重获 WAN IP'); } }, _('重获 WAN IP')),
						E('button', { 'class': 'cbi-button cbi-button-action cw-btn-xs', 'click': function() { runRepair('restart_campusguard', '重启防检测核心'); } }, _('重启防检测核心')),
						E('button', { 'class': 'cbi-button cbi-button-action cw-btn-xs', 'click': function() { runRepair('restart_campusauth', '重启校园认证'); } }, _('重启校园认证'))
					]),
					E('div', { 'class': 'cw-btn-group' }, [
						E('button', { 'class': 'cbi-button cbi-button-positive cw-btn-xs', 'click': function() { runRepair('auto_ifup', '一键上线重拨'); } }, _('一键上线重拨')),
						E('button', { 'class': 'cbi-button cbi-button-negative cw-btn-xs', 'click': function() { runRepair('auto_ifdown', '一键断网下线'); } }, _('一键断网下线'))
					])
				]),
				diagContainer
			]),

			/* 三、实时出站抓包防检测体检与硬件卸载排查 */
			E('div', { 'class': 'cw-card', 'style': 'margin-top:14px;' }, [
				E('div', { 'class': 'cw-toolbar' }, [
					E('h3', { 'class': 'cw-card-title' }, _('三、实时出站抓包防检测体检（0–100 打分）')),
					E('div', { 'class': 'cw-btn-group' }, [auditScoreHost, auditSecSel, auditBtn])
				]),
				auditTrapBanner,
				auditTableHost
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
