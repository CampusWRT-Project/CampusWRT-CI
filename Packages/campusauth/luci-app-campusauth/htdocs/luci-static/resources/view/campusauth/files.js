'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require campusauth.ui as caui';

const callReadFile = rpc.declare({ object: 'luci.campusauth', method: 'read_file', params: [ 'target' ], expect: {} });
const callWriteFile = rpc.declare({ object: 'luci.campusauth', method: 'write_file', params: [ 'target', 'content' ], expect: {} });
const callLog = rpc.declare({ object: 'luci.campusauth', method: 'log', params: [ 'name' ], expect: {} });

return view.extend({
	_autoRefresh: false,

	load: function() {
		return Promise.all([
			callReadFile('dogcom').catch(function() { return {}; }),
			callReadFile('weblogin').catch(function() { return {}; }),
			callLog('weblogin').catch(function() { return {}; })
		]);
	},

	render: function(data) {
		caui.injectCss();
		const self = this;

		let logReqId = 0;
		const logPre = E('pre', { 'class': 'cw-term' }, [String((data[2] && data[2].log) || '(当前日志文件为空)')]);
		const linePill = caui.pill('info', '日志就绪', false);

		const logSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'weblogin' }, 'WebLogin 主口日志'),
			E('option', { 'value': 'weblogin2' }, 'WebLogin 副口 (Wi-Fi/WAN2) 日志'),
			E('option', { 'value': 'esurfing' }, '天翼 / 飞Young (WISPr) 日志'),
			E('option', { 'value': 'esurfingclient' }, '广东天翼 (ESurfingClient) 日志'),
			E('option', { 'value': 'campusmwan' }, 'CampusMWAN 多拨负载均衡状态与日志'),
			E('option', { 'value': 'mentohust1' }, 'MentoHUST 主认证日志'),
			E('option', { 'value': 'mentohust2' }, 'MentoHUST 二级级联日志'),
			E('option', { 'value': 'minieap' }, 'MiniEAP 日志'),
			E('option', { 'value': 'drcom' }, 'Dr.COM (DogCom) 日志'),
			E('option', { 'value': 'atclient' }, 'ATClient 安朗日志'),
			E('option', { 'value': 'portalrelay' }, 'PortalRelay 日志'),
			E('option', { 'value': 'watchdog' }, '看门狗 / 定时断网重连日志'),
			E('option', { 'value': 'notify' }, '手机 Webhook 推送通知日志'),
			E('option', { 'value': 'pppoe' }, 'PPPoE Server 日志')
		]);

		const refreshLog = function() {
			const id = ++logReqId;
			return callLog(logSel.value).then(function(res) {
				if (id !== logReqId) return;
				const txt = (res && res.log) || '(当前日志文件为空)';
				logPre.textContent = txt;
				logPre.scrollTop = logPre.scrollHeight;
				const lines = txt ? txt.split('\n').length : 0;
				linePill.textContent = lines + ' 行';
			}).catch(function() {
				if (id !== logReqId) return;
				logPre.textContent = _('日志读取失败，请重试。');
				linePill.textContent = _('读取失败');
			});
		};
		logSel.addEventListener('change', refreshLog);

		const autoBtn = E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function() {
				self._autoRefresh = !self._autoRefresh;
				autoBtn.textContent = self._autoRefresh ? '停止自动跟踪' : '开启 3s 自动跟踪';
				if (self._autoRefresh) refreshLog();
			}
		}, '开启 3s 自动跟踪');

		const pollFn = function() {
			if (!document.body.contains(logPre)) {
				poll.remove(pollFn);
				return Promise.resolve();
			}
			if (!self._autoRefresh || document.hidden) return Promise.resolve();
			return refreshLog();
		};
		poll.add(pollFn, 3);

		const paneLog = E('div', { 'class': 'cw-card' }, [
			E('div', { 'class': 'cw-toolbar' }, [
				E('div', { 'class': 'cw-chips' }, [
					logSel,
					E('button', { 'class': 'cbi-button cbi-button-action', 'click': refreshLog }, _('刷新日志')),
					autoBtn
				]),
				linePill
			]),
			logPre
		]);

		function editor(res, target, title, label, saved) {
			const loaded = !!(res && res.ok === true && typeof res.content === 'string');
			const text = E('textarea', { 'class': 'cw-code', 'spellcheck': 'false' });
			if (loaded) text.value = res.content;
			const save = E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function() {
					if (!loaded) return;
					return callWriteFile(target, text.value).then(function(r) {
						if (!(r && r.ok === true)) throw new Error();
						ui.addNotification(null, E('p', saved), 'info');
					}).catch(function() {
						ui.addNotification(null, E('p', _('保存失败')), 'error');
					});
				}
			}, label);
			save.disabled = !loaded;
			return E('div', { 'class': 'cw-card', 'style': 'display:none;' }, [
				E('div', { 'class': 'cw-card-hd' }, [E('h3', { 'class': 'cw-card-title' }, title), save]),
				loaded ? text : E('div', { 'class': 'alert-message error', 'role': 'alert' },
					_('文件读取失败，已禁用保存。请检查权限后刷新页面。'))
			]);
		}

		const paneDog = editor(data[0], 'dogcom', _('Dr.COM 配置文件 (/etc/campusauth/dogcom.conf)'),
			_('保存 dogcom.conf'), _('dogcom.conf 已保存。'));
		const paneWl = editor(data[1], 'weblogin', _('自定义网页登录脚本 (/etc/campusauth/weblogin-custom.sh)'),
			_('保存 weblogin-custom.sh'), _('weblogin-custom.sh 已保存并赋予执行权限。'));

		const tabs = [
			{ id: 'log', label: '实时认证日志控制台', pane: paneLog },
			{ id: 'dog', label: 'Dr.COM 配置 (dogcom.conf)', pane: paneDog },
			{ id: 'wl',  label: 'WebLogin 自定义脚本', pane: paneWl }
		];
		const tBtns = {};
		const switchTab = function(tid) {
			tabs.forEach(function(t) {
				t.pane.style.display = (t.id === tid) ? '' : 'none';
				tBtns[t.id].className = 'cw-segbtn' + (t.id === tid ? ' active' : '');
			});
		};

		return E('div', { 'class': 'cw-page' }, [
			E('div', { 'class': 'cw-hero' }, [
				E('div', {}, [
					E('div', { 'class': 'cw-hero-title' }, _('实时认证日志与脚本工作区')),
					E('p', { 'class': 'cw-hero-desc' }, _('查看所有校园网拨号器 / 看门狗运行日志（64KB 内存轮转、零闪存磨损），并在线编辑自定义脚本与 Dr.COM 配置。'))
				])
			]),
			E('div', { 'class': 'cw-segbar' }, tabs.map(function(t, idx) {
				const b = E('button', {
					'type': 'button',
					'class': 'cw-segbtn' + (idx === 0 ? ' active' : ''),
					'click': function() { switchTab(t.id); }
				}, t.label);
				tBtns[t.id] = b;
				return b;
			})),
			paneLog,
			paneDog,
			paneWl
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
