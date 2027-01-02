'use strict';
// Draws what haven_core reports. Every text from Python goes through esc() and nothing is decided here.
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const call = (name, ...a) => window.pywebview.api[name](...a);
const icon = k => `<svg class="ic"><use href="#i-${k}"/></svg>`;
const logo = s => `<svg width="${s}" height="${s}" aria-hidden="true"><use href="#logo"/></svg>`;
const clock = at => new Date(at * 1000).toTimeString().slice(0, 5);
const PAGES = { home: ['home', '总览'], sos: ['sos', '断网急救'], guard: ['shield', '防护'], backup: ['box', '备份'], phone: ['phone', '手机'], more: ['gear', '设置'] };
const MARKS = { ok: 'M5 10.5l3.5 3.5L15 7', add: 'M10 5v10M5 10h10', self: 'M10 5v6M10 14.5v.5', warn: 'M10 5v6M10 14.5v.5' };
const mark = s => `<i class="mark ${s}"><svg viewBox="0 0 20 20"><path d="${MARKS[s] || MARKS.warn}"/></svg></i>`;

let me = {}, page = 'home', seen = null, checking = false, working = '', log = '', copies = {}, phone = 'android', found = {}, clean = null;

function toast(text) {
  if (!text) return;
  const box = $('#toast');
  box.textContent = text;
  box.classList.add('on');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => box.classList.remove('on'), 4000 + text.length * 90);
}

// With `choices` the answer is the chosen one, or '' for no.
function ask(title, text, yes, choices = [], link = false, sheet = '') {
  const box = $('#ask'), list = $('select', box);
  $('pre', box).hidden = !sheet;
  $('pre', box).textContent = sheet;
  $('input', box).hidden = !link;
  $('input', box).value = '';
  list.hidden = choices.length < 2;
  list.innerHTML = choices.map(c => `<option>${esc(c)}</option>`).join('');
  $('h3', box).textContent = title;
  $('p', box).textContent = text;
  const [go, no] = box.querySelectorAll('button');
  go.textContent = yes;
  box.showModal();
  no.focus();
  return new Promise(done => {
    go.onclick = () => box.close('yes');
    no.onclick = () => box.close('no');
    box.oncancel = () => { box.returnValue = 'no'; };
    box.onclose = () => done(choices.length ? (box.returnValue === 'yes' ? choices[Math.max(0, list.selectedIndex)] : '') : box.returnValue === 'yes');
  });
}

// --- The line from this computer to the site ---

function scene(stops) {
  const at = Object.fromEntries(stops.map(s => [s.name, s]));
  const b = '#4a2f23', o = '#db6a42';
  const part = (x1, x2, to) => {
    const m = (x1 + x2) / 2;
    if (to.state === 'bad') return `<path d="M${x1} 128H${m - 20}M${m + 20} 128H${x2}" stroke="${o}" stroke-width="9"/><path d="M${m - 11} 108l22 40M${m + 11} 108l-22 40" stroke="${o}" stroke-width="7"/>`;
    if (to.state === 'ok') return `<path d="M${x1} 128H${x2}" stroke="${b}" stroke-width="9"/><circle cx="${m}" cy="128" r="9" fill="${b}"/>`;
    return `<path d="M${x1} 128H${x2}" stroke="#b89a89" stroke-width="7" stroke-dasharray="2 17"/>`;
  };
  const label = (x, name, s) => `<text x="${x}" y="223" class="l1">${name}</text><text x="${x}" y="251" class="l2${s.state === 'bad' ? ' bad' : ''}">${esc(s.note)}</text>`;
  const dim = s => s.state === 'off' ? ' class="dim"' : '';
  const lamp = { ok: '#2f7d5b', bad: o }[at.proxy.state] || '#cdb5a7';
  const words = stops.map((s, i) => ['这台电脑', '代理', '出口', '网站'][i] + s.note).join('，');
  return `<svg class="scene" viewBox="0 0 900 272" role="img" aria-label="${esc(words)}"><rect y="186" width="900" height="86" fill="#f4d9c8"/><path d="M0 186H900" stroke="${b}" stroke-width="6"/>
<g fill="none" stroke-linecap="round">${part(196, 342, at.proxy.state === 'off' && at.exit.state === 'ok' ? at.exit : at.proxy)}${part(446, 568, at.exit)}${part(668, 742, at.site)}</g>
<svg x="44" y="46" width="164" height="164"><use href="#logo"/></svg>
<g${dim(at.proxy)} stroke="${b}" stroke-linejoin="round"><rect x="346" y="70" width="96" height="114" rx="10" fill="#fff" stroke-width="8"/><path d="M368 98h52M368 122h52M368 146h28" stroke-width="7" stroke-linecap="round"/><circle cx="424" cy="146" r="8" fill="${lamp}" stroke="none"/></g>
<g${dim(at.exit)} stroke="${b}" stroke-linejoin="round"><path d="M572 184V92l46-34 46 34v92z" fill="#fff" stroke-width="8"/><path d="M618 184v-40" stroke-width="7"/><circle cx="618" cy="106" r="9" fill="${b}" stroke="none"/></g>
<g${dim(at.site)} stroke="${b}" stroke-linejoin="round"><path d="M746 184V84h58v100zM804 184V44h56v140z" fill="#fff" stroke-width="8"/><path d="M766 108h18M766 132h18M822 72h20M822 98h20M822 124h20" stroke-width="7" stroke-linecap="round"/></g>
${label(126, '这台电脑', at.pc)}${label(394, '代理', at.proxy)}${label(618, '出口', at.exit)}${label(803, '网站', at.site)}</svg>`;
}

const PHONES = {
  android: {
    name: '安卓', code: '点一下放大，用 v2rayNG 扫', save: '另存规则文件', page: 'v2rayng', pageName: 'v2rayNG 官方下载页',
    steps: ['装好 v2rayNG。也可以接上数据线，让电脑上的 AI 按仓库里的安卓说明代装。',
      '以前改过规则的，先到「路由设置」右上角菜单里点「导出规则集至剪贴板」，粘贴到备忘录存好。',
      '同一个菜单里点「从二维码导入规则集」，扫左边的码，原来的规则会被换掉。扫不动，就把规则文件发到手机，复制全文，改点「从剪贴板导入规则集」。',
      '到「设置」打开「启用本地 DNS」，「远程 DNS」填 {dns}。',
      '导入你自己的订阅，选好节点，点启动，允许 VPN。已经连着的，先停止再启动。',
      '在系统的电池设置里，把 v2rayNG 设成不限制后台。手机重启后它默认不会自己连上，这时上网不走代理。要自动连，就在它的「设置」里打开「设备启动后自动连接」。'],
    covers: '8 条生态分流：Claude 和 Google 走代理，国内和局域网直连，其余也走代理。UDP 443 和 Anthropic 的 IPv6 会拦下。',
    checks: [
      ['「路由设置」里从上到下正好是这 8 条，都开着', '名字和顺序都要一样：', 'v2rayNG 自带的也是 8 条，但名字是「阻断udp443」「代理Google」这些中文，那不是这一套，请重新扫码。前面多出来的是锁定的旧规则，先解锁再删掉。'],
      ['启动后，手机状态栏有 VPN 标记', '导入规则以后，要停止再启动一次才会生效。', '回到 v2rayNG 主页点启动，系统问 VPN 时点确定。'],
      ['点主页底部的连接测试，显示连接成功', '这说明选中的节点能用。', '换一个节点再试，或者更新订阅。'],
      ['一个国内网站和一个国外网站都能打开', '各开一个平时不用的网站，免得看到的是旧页面。', '只有国内打不开，检查「启用本地 DNS」。只有国外打不开，换节点。'],
    ],
    back: '到「路由设置」右上角菜单，复制先前存好的内容，点「从剪贴板导入规则集」，再停止并启动一次。没存过的，点「导入预定义规则集」能回到软件自带的规则。',
  },
  iphone: {
    name: 'iPhone', code: '点一下放大，用 iPhone 相机扫', save: '另存配置文件',
    steps: ['从 App Store 装好小火箭（Shadowrocket），加入你自己的订阅或节点。',
      '点底部「配置」，记下现在打勾的是哪一份，方便改回来。',
      '用相机扫左边的码，在小火箭里点下载。扫了没反应，就点「配置」右上角的加号，粘贴下面的网址。也可以另存文件，用隔空投送发过去。',
      '点刚下载的那一份，选「使用配置」。',
      '回到「首页」，「全局路由」选「配置」，选好节点，打开最上面的开关，允许 VPN。'],
    covers: '全部走代理的模板：只有本机和局域网直连（11 条），公网 IPv6 拦下，其余全走你选的节点，国内网站也走。<br>没有国内直连，没有单独的 Claude 生态清单，也不拦 UDP 443，和安卓那 8 条不一样。',
    checks: [
      ['「配置」里打勾的是 shadowrocket-local-proxy.conf', '', '点它，再选「使用配置」。'],
      ['「首页」的「全局路由」是「配置」', '选成「直连」或「代理」时，这份规则不起作用。', '点「全局路由」，选「配置」。'],
      ['打开开关后，状态栏有 VPN 标记', '', '关掉再打开一次开关，系统问 VPN 时点允许。'],
      ['点「连通性测试」，选中的节点有延迟数字', '这说明节点能用。', '换一个节点再试，或者更新订阅。'],
      ['一个国内网站和一个国外网站都能打开', '两个都会走你的节点，国内网站慢一点是正常的。', '先换节点。还不行就照下面的办法改回去。'],
    ],
    back: '在「配置」里点原来那一份，选「使用配置」，再左滑删掉这一份。',
  },
};
const blank = [['pc', '正在看'], ['proxy', '正在看'], ['exit', '正在看'], ['site', '正在看']].map(([name, note]) => ({ name, note, state: 'unknown' }));
const COPIES = { v2rayn: 'v2rayN 配置', claude: 'Claude Code 设置', full: '清理前的完整备份' };
const SWITCHES = { plugin: '插件', skill: '技能', server: '外部工具' };
const head = (title, text, buttons = '') => `<div class="head"><div><h3>${esc(title)}</h3><p>${esc(text)}</p></div><div class="bt">${buttons}</div></div>`;
const button = (act, text, main = '', arg = '') => `<button data-act="${act}" data-arg="${esc(arg)}"${main && ' class="p"'}${working ? ' disabled' : ''}>${working === act + arg ? '<i class="busy"></i>' : ''}${esc(text)}</button>`;
const again = () => `<button data-act="check" class="p"${checking ? ' disabled' : ''}>${checking ? '<i class="busy"></i>正在检查' : '重新检查'}</button>`;
const tile = (name, t) => `<div><p>${name}</p><b><i class="dot ${t ? t.state : ''}"></i>${esc(t ? t.value : '正在看')}</b><small>${esc(t ? t.note : '')}</small></div>`;
const flip = (act, on, name, off = false) => `<button class="sw" role="switch" aria-label="${name}" aria-checked="${!!on}" data-act="${act}"${off || working ? ' disabled' : ''}></button>`;

const draw = {
  home() {
    const t = seen ? seen.tiles : {};
    const rows = (me.today ? me.today.rows : []).map(r => `<div><time>${clock(r.at)}</time><b>${esc(r.what)}</b><span>${esc(r.note)}</span></div>`).join('');
    const none = !me.today ? '正在读记录' : me.today.complete ? '今天没有记到断线。窗口开着的时候才会记。' : '没有记到断线，但有一部分系统记录读不到。';
    return head(seen ? seen.title : '正在检查', seen ? `${seen.text} ${clock(seen.at)} 查的` : '大约需要十秒', again())
      + scene(seen ? seen.stops : blank)
      + `<div class="tri">${tile('域名查询', t.names)}${tile('真实 IP', t.address)}${tile('断线保护', t.guard)}</div>`
      + `<h4>今天发生过什么</h4><div class="ls">${rows || `<div><span>${none}</span></div>`}</div>`
      + (rows && !me.today.complete ? '<p class="sm">有一部分系统记录没读全，可能不止这些。</p>' : '');
  },
  sos() {
    const fine = seen && !seen.broken && seen.stops[3].state === 'ok';
    const own = me.system === 'windows';
    const steps = own ? '<li>请 v2rayN 重启它的网络核心</li><li>等它重新连上</li><li>再查一遍，告诉你好了没有</li>'
      : '<li>打开你的代理软件</li><li>点一次「重启服务」</li><li>回到这里，点重新检查</li>';
    return head(!seen ? '正在检查' : fine ? '现在没有断' : seen.title, seen ? seen.text : '大约需要十秒', own ? button('restart', '一键恢复', 1) : again())
      + scene(seen ? seen.stops : blank)
      + `<div class="two"><div><h4>${own ? '点了会做什么' : '怎么恢复'}</h4><ol>${steps}</ol><p class="sm">${own ? '期间会断网约 15 秒。不换节点，不改设置。只对 v2rayN 有用。' : '这个系统上不能代你点。'}</p></div>`
      + `<div><h4>打开软件后收到的数据</h4>${bars()}</div></div>`
      + `<div class="bt">${own ? button('log', log ? '收起记录' : '查看卡顿前后的记录') : ''}${button('export', '导出给别人看')}</div>`
      + (log ? `<div class="note"><pre>${esc(log)}</pre></div>` : '');
  },
  guard() {
    const t = seen ? seen.tiles : {};
    const open = k => t[k] && ['bad', 'warn'].includes(t[k].state);
    const unsure = ['names', 'six', 'address'].some(k => t[k] && t[k].state === 'unknown'), skipped = t.names && t.names.state === 'off';
    const title = !seen ? '正在检查' : open('address') ? `真实 IP ${t.address.value}` : open('names') ? `域名查询${t.names.value}`
      : open('six') ? 'IPv6 没走代理' : unsure ? '有一项没查出来' : skipped ? '联网检查关着，域名查询没有查' : '电脑这边没有发现泄漏';
    const g = t.guard && t.guard.value === '开着';
    return head(title, '浏览器要单独查，点下面第一格打开检查页。', again())
      + `<div class="tri"><button data-act="leak"><p>浏览器</p><b><i class="dot"></i><span class="link">打开检查页</span></b><small>结果在浏览器里看</small></button>${tile('域名查询', t.names)}${tile('IPv6', t.six)}</div>`
      + `<h4>防护开关</h4><div class="sws">`
      + (me.system === 'windows' || seen?.newer ? `<div><div><b>断线保护</b><p>代理一断，就不让电脑直接上网。</p><p class="effect">会影响整台电脑，国内网站的直连也会被拦。换节点前要先暂停。</p>${t.guard && ['warn', 'unknown'].includes(t.guard.state) ? `<p class="effect">${esc(t.guard.value)}${t.guard.note ? '：' + esc(t.guard.note) : ''}</p>` : ''}</div>${flip('killswitch', g, '断线保护')}</div>`
        : seen ? '<div><div><b>断线保护</b><p>' + (me.system === 'mac' ? '苹果电脑上还没有，还在测。' : '这台电脑用不了，它需要 systemd 和 nftables。') + '</p></div></div>' : '')
      + (me.system === 'windows' && seen?.newer ? `<div><div><b>断网演练</b><p>断开代理约 10 秒，看断线保护拦不拦得住，然后自动恢复。</p>${seen.drill ? `<p class="effect"><i class="dot ${seen.drill.state}"></i>${day(seen.drill.at, true)}：${esc(seen.drill.text)}</p>` : ''}${seen.cut ? '' : '<p class="sm">先打开断线保护，才能演练。</p>'}</div><div class="bt">${button('drill', '演练一次').replace('<button', seen.cut ? '<button' : '<button disabled')}</div></div>` : '')
      + (seen && seen.recovery ? `<div><div><b>掉线自动恢复</b><p>后台看着网络。代理卡住时，先清域名缓存，还不行就让 v2rayN 重启网络核心。</p><p class="effect"><i class="dot ${seen.recovery.state}"></i>${esc(seen.recovery.value)}${seen.recovery.note ? '：' + esc(seen.recovery.note) : ''}</p><p class="sm">不换节点，不改分流。重启核心时会断网几秒。</p></div>${flip('recovery', seen.recovery.mode === 'recover', '掉线自动恢复')}</div>` : '')
      + (me.whole ? `<div><div><b>整机分流</b><p>让所有软件都按分流规则上网，不听系统代理的也管住。</p><p class="effect">会影响整台电脑。已经开着 v2rayN 的 TUN 时不用再开。</p></div><div class="bt"><b class="now"><i class="dot ${me.whole.state}"></i>${esc(me.whole.value)}</b>${me.whole.running ? '' : button('whole', me.whole.set ? '启动' : '设置', '', 'set')}${me.whole.set ? button('whole', '撤销', '', 'undo') : ''}</div></div>` : '')
      + `<div><div><b>掉线提醒</b><p>代理没有回应时，弹一条通知。这个窗口开着时才有用。</p><p class="sm">${me.online ? '不改任何设置。' : '联网检查关着时，只能发现虚拟网卡掉了或系统代理关了，发现不了代理没有回应。'}</p></div>${flip('remind', me.remind, '掉线提醒')}</div>`
      + `<div><div><b>开机自动检查</b><p>开机联网后查一遍，正常就不打扰。</p><p class="sm">只加一个你自己的开机启动项，随时能关。</p></div>${flip('startup', me.startup, '开机自动检查')}</div></div>`
      + (me.system === 'windows' || seen?.newer ? `<div class="note">被断线保护拦住上不了网？<button class="link" data-act="release">点这里立即解除</button></div>` : '');
  },
  backup() {
    if (clean) return clean.lines ? cleaned() : cleaning();
    const rows = me.backups || [];
    const last = kind => rows.find(r => r.kind === kind);
    const card = (kind, name, text) => `<div><b>${name}</b><p>${text}</p><strong>${last(kind) ? day(last(kind).at, true) : '还没有备份'}</strong><div class="bt">${button('backup', '备份', '', kind)}${last(kind) ? button('restore', kind === 'v2rayn' && me.system === 'windows' ? '还原' : '取出', '', last(kind).id) : ''}</div></div>`;
    const both = last('v2rayn') && last('claude');
    const old = rows.slice(0, 12).map(r => `<div><time>${day(r.at)}</time><b>${COPIES[r.kind]}</b><span>${r.kind === 'full' ? '备份时核对过' : r.id in copies ? copies[r.id] ? '核对过，可以用' : '文件对不上，别用这一份' : '正在核对'}</span>${copies[r.id] ? button('restore', r.kind === 'v2rayn' && me.system === 'windows' ? '还原' : '取出', '', r.id) : ''}${r.undo ? button('cleanundo', '撤回清理', '', r.id) : ''}</div>`).join('');
    return head(!me.backups ? '正在读备份' : both ? '两份都备好了' : rows.length ? '还差一份没备份' : '还没有备份', '只存在这台电脑，不上传', button('backupall', '全部备份', 1))
      + `<div class="cards">${card('v2rayn', 'v2rayN 配置', '节点、订阅和分流规则')}${card('claude', 'Claude Code 设置', '不含聊天记录和项目')}</div>`
      + `<div class="sws boxed"><div><div><b>清理 Claude Code</b><p>清缓存和日志，关掉用不上的工具，也可以退出登录。先看清单，你确认了才动。</p></div><div class="bt">${button('clean', '看看能清什么')}</div></div></div>`
      + `<div class="note">备份里有线路口令。别发给别人，也别放进公开仓库。</div>`
      + `<h4>以前的备份</h4><div class="ls">${old || '<div><span>备份之后会列在这里。</span></div>'}</div>`
      + (rows.length ? `<div><button class="link" data-act="open" data-arg="backups">打开备份文件夹</button></div>` : '');
  },
  phone() {
    const p = PHONES[phone], m = me.phones;
    const marks = p.checks.map((_, i) => found[phone + i]);
    const wrong = marks.filter(x => x === 'no').length, open = marks.filter(x => !x).length;
    const verdict = wrong ? `有 ${wrong} 项不对` : open ? `还有 ${open} 项待核实` : '你核对过，都对上了';
    const names = m ? `<ol class="names">${m.rules.map(r => `<li><b>${esc(r.name)}</b><span>${esc(r.way)}</span></li>`).join('')}</ol>` : '';
    const rows = p.checks.map(([title, how, fix], i) => {
      const s = found[phone + i];
      return `<div><div><b>${title}</b><p>${how}</p>${phone === 'android' && !i ? names : ''}${s === 'no' ? `<p class="effect">${fix}</p>` : ''}</div>`
        + `<div class="bt pick">${[['yes', '是'], ['no', '不是']].map(([v, t]) => `<button data-act="saw" data-arg="${i}-${v}" aria-pressed="${s === v}">${t}</button>`).join('')}</div></div>`;
    }).join('');
    return head('手机', '规则用仓库原有的，里面没有线路和订阅。', `<div class="tabs">${Object.entries(PHONES).map(([k, v]) => `<button data-act="phone" data-arg="${k}" aria-pressed="${k === phone}">${v.name}</button>`).join('')}</div>`)
      + `<div class="scan"><div>${m ? `<button class="code" data-act="big" aria-label="放大二维码"><img src="${m[phone]}" alt="${p.name} 二维码"></button>` : ''}<p class="sm">${p.code}</p><div class="bt">${button('savephone', p.save, '', phone)}</div></div>`
      + `<div><h4>怎么装</h4><ol>${p.steps.map(s => `<li>${s.replace('{dns}', m ? esc(m.dns) : '')}</li>`).join('')}</ol>${p.page ? `<button class="link" data-act="open" data-arg="${p.page}">${p.pageName}</button>` : m ? `<p class="sm url">${esc(m.url)}</p>` : ''}</div></div>`
      + `<div class="note"><b>这套规则管什么</b><br>${p.covers}</div>`
      + `<h4>装好后核对：${verdict}</h4><p class="sm">电脑看不到手机里的情况，要你照着手机上看到的点。</p><div class="sws">${rows}</div>`
      + `<div class="note"><b>想改回去</b><br>${p.back}</div>`
      + `<h4>给电脑上的代理软件用</h4><div class="sws"><div><div><b>导出同一套分流规则</b><p>用的是仓库原有的那一套，里面没有线路和订阅。存成文件，自己导入。</p></div><div class="bt">${[['v2rayn', 'v2rayN'], ['clash', 'Clash'], ['singbox', 'sing-box']].map(([k, t]) => button('saverules', t, '', k)).join('')}</div></div></div>`;
  },
  more() {
    const remove = { windows: '', mac: '退出后，把「应用程序」里的 Claude Haven 拖进废纸篓。', linux: '在系统的软件管理里找到 Claude Haven，点移除。断线保护会一起关掉。' }[me.system];
    return head('设置', `Claude Haven ${me.version}`)
      + `<h4>生态分流</h4><p class="sm">Claude 和其他国外网站走代理，国内和局域网直连。规则用仓库原有的，你的线路和订阅不动。</p><div class="sws">${programs()}</div>`
      + `<h4>这个软件</h4><div class="sws"><div><div><b>联网检查</b><p>检查时打开一次 example.com，再问一次域名服务器，看网站和代理通不通。窗口开着时，每 20 秒也会问一次代理。</p><p class="sm">关掉后一次都不发，也不碰代理的端口，只看这台电脑自己的设置。没查的地方会写“没有查”。</p></div>${flip('online', me.online, '联网检查')}</div>`
      + `<div><div><b>时区</b><p>把电脑的时区改成台北（UTC+8），并关掉自动设置时区。不点就不动。</p>${me.zone ? `<p class="effect">${esc(me.zone)}</p>` : ''}</div><div class="bt">${button('zone', '对齐台北时区')}</div></div>`
      + `<div><div><b>检查更新</b><p>点了才去 GitHub 查一次。只告诉你有没有新版和改了什么，不会自己下载安装。</p></div><div class="bt">${button('updates', '检查更新')}</div></div>`
      + `<div><div><b>诊断报告</b><p>断网了要找人帮忙时用。先给你看全文，再存到这台电脑，不上传。</p><p class="sm">里面没有 IP 地址、节点、订阅链接、密码、账号、Wi-Fi 名字、文件路径和聊天内容。</p></div><div class="bt">${button('export', '导出诊断报告')}</div></div>`
      + `<div><div><b>再看一遍缺什么</b><p>回到第一次打开时的检查。</p></div><div class="bt">${button('first', '重新检查环境')}</div></div>`
      + `<div><div><b>卸载</b><p>${remove || '先关掉这个窗口再继续。备份会留着。'}</p></div>${me.system === 'windows' ? `<div class="bt">${button('remove', '卸载')}</div>` : ''}</div></div>`;
  },
};

// --- Cleaning: the list, and what came of it ---

const bytes = n => n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : n >= 2 ** 20 ? `${(n / 2 ** 20).toFixed(1)} MB` : `${n ? Math.max(1, Math.round(n / 1024)) : 0} KB`;

function cleaning() {
  const c = clean.list, busy = working === 'cleanrun';
  const back = busy ? '<button data-act="cleancancel">停下</button>' : button('cleanback', '返回');
  if (!c) return head(clean.text ? '现在不能清理' : '正在看', clean.text || '只看，不动任何东西', back + (clean.text ? button('clean', '再看一次', 1) : ''));
  const two = (group, id, on, yes, no) => `<div class="bt pick">${[[1, yes], [0, no]].map(([v, t]) => `<button data-act="cleanpick" data-arg="${esc(`${group} ${v} ${id}`)}" aria-pressed="${!!on === !!v}"${working ? ' disabled' : ''}>${t}</button>`).join('')}</div>`;
  const row = (name, note, size, pick, warn = '') => `<div><div><b>${esc(name)}</b><p>${esc(note)}</p>${warn && `<p class="effect">${warn}</p>`}</div><div class="amount">${esc(size)}</div>${pick}</div>`;
  const full = c.standard?.desktop;
  const total = c.caches.reduce((n, r) => n + (clean.caches[r.id] ? r.bytes : 0), clean.full_desktop ? full.bytes : clean.data ? c.data.bytes : 0);
  return head(busy ? '正在备份和核对' : clean.reset_id && !total ? '已选重置设备 ID' : `选中了 ${bytes(total)}`, busy ? '还没有清理任何东西' : '现在只是看，什么都没动', back + button('cleanrun', busy ? '已完成 0%' : '备份，然后清理', 1))
    + (c.open ? '<div class="note"><b>Claude 还开着</b><br>先自己关掉所有 Claude Code 窗口，再从菜单里退出 Claude 桌面版。软件不会替你关。</div>' : '')
    + `<h4>缓存和日志</h4><div class="sws">${c.caches.map(r => row(r.title, `${r.note}，${r.count} 个文件`, bytes(r.bytes), two('caches', r.id, clean.caches[r.id], '要清', '留着'))).join('') || '<div><p>没有可以清的，已经很干净。</p></div>'}</div>`
    + (c.standard?.warnings || []).map(note => `<div class="note">${esc(note)}</div>`).join('')
    + '<h4>开局上下文</h4><p>这里只估算说明长度，不读聊天内容或统计使用频率。实际占用可在 Claude Code 输入 /context 查看。</p>'
    + (c.tips?.length ? `<div class="note">${c.tips.map(esc).join('<br>')}</div>` : '')
    + `<div class="sws">${c.switches.map(r => row(`${SWITCHES[r.kind]}：${r.title}`, r.note, r.size === null ? '待核实' : `约 ${r.size} 个字符`, two('switches', r.id, clean.switches[r.id], '开着', '关掉'))).join('') || `<div><p>${esc(c.note) || '没有装能关的插件、技能或外部工具。'}</p></div>`}`
    + (c.own ? `<div><div><b>你自己写的说明</b><p>CLAUDE.md 和规则文件。这里只告诉你有多长，不会改。</p></div><div class="amount">约 ${c.own} 个字符</div></div>` : '') + '</div>'
    + (c.program ? `<h4>退出登录</h4><div class="sws">${row('退出 Claude Code 的登录', '用 Claude 官方的退出方式，默认不退。', '', two('one', 'out', clean.out, '退出', '不退'), '退出后要重新登录，这一步不能撤回。')}</div>` : '')
    + (c.standard && c.reset_available && c.program ? `<div class="sws">${row('清除旧账号缓存', '先用官方方式退出 Claude Code，再清除当前配置和自动备份中列明的 22 项账号缓存。', '', two('one', 'clear_account_cache', clean.clear_account_cache, '清除', '保留'), clean.clear_account_cache ? '已同时选择退出。撤回不会恢复账号缓存，Haven 不删除钥匙串条目。' : '')}</div>` : '')
    + (c.reset_available ? `<h4>本地设备 ID</h4><div class="sws">${row('Claude Code 设备 ID', '只改当前配置和对应的自动备份，不影响电脑硬件或桌面版。', '', two('one', 'reset_id', clean.reset_id, '重置', '保留'), clean.reset_id ? '撤回不会恢复旧 ID。这项只改本地 ID。' : '')}</div>`
      : ['windows', 'mac'].includes(me.system) ? '<div class="note">未找到能安全重置设备 ID 的 Claude Code 配置，已保留原状。</div>' : '')
    + '<h4>Claude 桌面版</h4><div class="sws">'
    + (c.data.count ? row('清理桌面版数据，保留登录', `${c.data.count} 个文件，能撤回。`, bytes(c.data.bytes), two('one', 'data', clean.data, '要清', '留着'),
      '会移走 Code 会话列表、没选文件夹时写的文件、Cowork 会话和记忆等。桌面版保留登录。') : '')
    + (full ? row('清理桌面版数据和本机登录状态', `${full.count} 个文件，之后要重新登录。只处理本机，不会撤销其他设备的登录。`, bytes(full.bytes), two('one', 'full_desktop', clean.full_desktop, '要清', '留着'),
      '会移走会话列表、未选文件夹时写的文件、Cowork 会话、记忆和虚拟机等数据。备份含私人资料，这部分不会随撤回自动恢复。') : '')
    + ({ msix: row('移除桌面版应用', '用 Windows 自己的卸载。', '', two('one', 'app', clean.app, '移除', '留着'), `${c.along ? 'Windows 会连数据一起删，所以上面那些会先备份、移走。' : ''}这一步撤不回，要用得重新安装。`),
      exe: row('移除桌面版应用', '用它自己的卸载程序。', '', two('one', 'app', clean.app, '移除', '留着'), '这一步撤不回，要用得重新安装。'),
      mac: row('移除桌面版应用', '把它移到备份文件夹，能撤回。', '', two('one', 'app', clean.app, '移除', '留着')),
      deb: row('移除桌面版应用', '用系统自己的卸载，会问你管理员密码。', '', two('one', 'app', clean.app, '移除', '留着'), '这一步撤不回，要用得重新安装。') }[c.app]
      || `<div><p>${c.app ? '没读出来桌面版装没装，这一项先不显示。' : '没有找到桌面版应用。'}</p></div>`) + '</div>'
    + '<div class="note"><b>这些都不碰</b><br>Claude Code 的聊天记录、CLAUDE.md、Skills、Hooks 和项目文件。不改系统时区或硬件标识。</div>';
}

function cleaned() {
  const all = !clean.backupFailed && clean.lines.length > 0 && clean.lines.every(l => l[2] === true);
  const moved = clean.lines.length > 0 && clean.moved !== false;
  const backup = clean.backupFailed ? '备份副本未能通过核对，' : '完整备份已保存在这台电脑上，';
  let advice = '请保留这次的完整备份，等核对清楚后再处理。';
  if (clean.backupFailed) advice = '请保留这次的文件夹，重新备份后再清理。';
  else if (all && moved && clean.batch) advice = `用几天没问题，再自己把那个文件夹删掉。<br>只删这次的备份子文件夹「${esc(clean.batch)}」，保留上一级文件夹和其他备份。`;
  return head(all ? '清理好了' : '有一部分没做完', '没选的都没动', (clean.id ? button('cleanundo', '撤回这次清理', '', clean.id) : '') + button('cleanback', '完成', 1))
    + `<div class="ls">${clean.lines.map(([name, text, ok]) => `<div>${mark(ok ? 'ok' : 'warn')}<b>${esc(name)}</b><span>${esc(text)}</span></div>`).join('')}</div>`
    + `<div class="note">${backup}里面可能有登录信息和聊天记录，请勿分享。</div>`
    + '<div class="note">' + (moved ? '移走的文件先放在备份文件夹里，所以现在还没有省出空间。' : '备份文件夹仍会占用磁盘空间。')
    + advice + '</div>'
    + '<div><button class="link" data-act="open" data-arg="backups">打开备份文件夹</button></div>';
}

function routeText(r) {
  const clash = r.id !== 'v2rayn';
  return (clash ? `生态分流会加在 ${r.name} 原来的规则前面。更新订阅后还在，随时能拿掉。` : 'v2rayN 里会多一套生态分流并换成用它。你原来的规则都留着，随时能换回去。')
    + '线路和订阅不动，改之前先留一份备份。' + (r.running && !clash ? '它正在用，换的时候会断网几秒。' : '')
    + (clash && r.groups.length > 1 ? '\n\n国外网站走哪个代理组？不确定就用第一个。' : '');
}

// What can be done with each proxy program this computer has, and what it does now.
function programs() {
  if (!me.routing) return '<div><div><p>正在看这台电脑上的代理软件。</p></div></div>';
  if (!me.routing.length) return '<div><div><b>没找到代理软件</b><p>先装好并打开一次，再回到这里。</p></div></div>';
  return me.routing.map(r => {
    const text = r.why ? r.why : r.on ? '正在用仓库的生态分流。'
      : r.ours ? (r.id === 'verge' ? '已经放进去，还没生效。在它的「订阅」页点右上角的火焰图标。' : '已经放进去，打开它就生效。')
      : { put: '现在用的是它自己的规则。', export: '认得出，也能检查。规则要自己放，另存后在它里面导入。',
        template: '不能代你放。另存配置，在它的「配置」里导入。这份配置全部走代理，只有局域网直连，和电脑上的生态分流不一样。',
        look: '认得出，也能检查。还没有适合它的规则文件。' }[r.can];
    const act = r.can === 'put' ? (r.ours ? button('unroute', '拿掉', '', r.id) : r.on || r.why ? '' : button('route', '放进去', 1, r.id))
      : r.can === 'look' ? '' : button(r.can === 'template' ? 'savephone' : 'saverules', '另存', '', r.file);
    return `<div><div><b>${esc(r.name)}</b><p>${esc(text)}</p>${r.running ? '' : '<p class="sm">现在没有开着。</p>'}</div><div class="bt">${act}</div></div>`;
  }).join('');
}

function day(at, hour) {
  const d = new Date(at * 1000), days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 864e5);
  const name = days === 0 ? '今天' : days === 1 ? '昨天' : `${d.getMonth() + 1} 月 ${d.getDate()} 日`;
  return hour || days < 2 ? `${name} ${clock(at)}` : name;
}

function bars() {
  const rows = (me.now && me.now.bars) || [];
  if (rows.length < 3) return '<p class="sm">刚打开，过一两分钟就有了。</p>';
  // Downloads are thousands of times larger than an idle line, so the height is on a log scale.
  const top = Math.max(...rows.map(r => Math.log10(r.bytes + 1)), 1);
  return `<div class="bars">${rows.map(r => `<i class="${r.bad ? 'bad' : ''}" style="height:${Math.round(Math.log10(r.bytes + 1) / top * 100)}%"></i>`).join('')}</div>`
    + `<div class="axis"><span>${clock(rows[0].at)}</span><span>${me.now.break ? esc(me.now.break) : ''}</span><span>现在</span></div>`;
}

function show() {
  if (me.first) return first();
  const nav = Object.entries(PAGES).map(([k, [i, t]]) => `<button data-page="${k}"${k === page ? ' aria-current="page"' : ''}>${icon(i)}${t}</button>`).join('');
  const top = $('.page')?.scrollTop || 0, focus = document.activeElement?.dataset;
  $('#app').innerHTML = `<nav class="rail"><div class="brand">${logo(46)}Claude Haven</div>${nav}</nav><section class="page">${draw[page]()}</section>`;
  $('.page').scrollTop = top;
  if (focus && (focus.act || focus.page)) {
    const same = [...document.querySelectorAll('[data-act]')].filter(b => b.dataset.act === focus.act);
    (focus.page ? $(`[data-page="${focus.page}"]`) : same.find(b => b.dataset.arg === focus.arg) || same[0])?.focus({ preventScroll: true });
  }
}

// --- The first time ---

function first() {
  const list = me.setup ? me.setup.rows : null;
  const lack = list && me.setup.missing;
  const rows = (list || []).map(r => `<div${r.state === 'add' || r.state === 'self' ? ' class="hi"' : ''}>${mark(r.state)}<b>${esc(r.name)}</b><span>${esc(r.note)}</span>${r.state === 'add' ? `<em class="tag">${working ? '正在处理' : r.install === 'recovery' ? '待打开' : '待安装'}</em>` : ''}${r.page ? `<button data-act="open" data-arg="${r.page}">官方下载页</button>` : ''}</div>`).join('');
  const install = list && list.some(r => r.state === 'add');
  $('#app').innerHTML = `<section class="first">${logo(210)}<h2>第一次打开，<br>先把环境装好</h2><p>只看这台电脑，不上传。</p></section>
<section class="page"><h3>${!list ? '正在检查' : lack ? `检查完了，还差 ${lack} 样` : '检查完了，都齐了'}</h3><div class="ls">${rows || '<div><span>正在看这台电脑上有什么。</span></div>'}</div>
<div class="note"><b>代理线路要你自己有</b><br>我们不提供线路。订阅链接只写进你电脑上的代理软件。</div>
<div class="choice">${flip('firstonline', me.online, '联网检查')}<span>检查网络时，打开一次 example.com，再问一次域名服务器，看看通不通。关掉就一次都不发。以后在设置里能改。</span></div>
<div class="bt">${install ? button('install', '全部装好', 1) + button('enter', '跳过，直接进去') : button('enter', '进入主界面', 1)}</div>
<p class="sm">${install ? '中途失败会自动撤回，不留半截。' : ''}</p></section>`;
}

// --- What happens on a press ---

async function look() {
  if (checking) return;
  checking = true;
  show();
  let fresh = null;
  try {
    fresh = seen = await call('check');
  } catch { toast('这次没有查完，请再试一次。'); }
  checking = false;
  show();
  me.today = await call('today');
  show();
  return fresh;
}

async function work(name, action) {
  if (working) return;
  working = name;
  show();
  let answer = null;
  try { answer = await action(); } catch { answer = { text: '没有完成，请再试一次。' }; }
  working = '';
  show();
  if (answer) toast(answer.text);
  return answer;
}

async function routes() {
  me.routing = await call('routing');
  show();
}

async function copiesNow() {
  me.backups = await call('backups');
  show();
  for (const r of me.backups.slice(0, 12)) if (r.kind !== 'full' && !(r.id in copies)) { copies[r.id] = await call('verified', r.id); if (page === 'backup') show(); }
}

const acts = {
  phone: arg => { phone = arg; show(); $('.page').scrollTop = 0; },
  saw: arg => { const [i, v] = arg.split('-'); found[phone + i] = found[phone + i] === v ? '' : v; show(); },
  // Whole screen pixels for every square of the code: 149 across with its margin, and the small one scales freely.
  big: () => { const box = $('#big'), size = Math.max(2, Math.floor(Math.min(innerHeight - 110, innerWidth - 60) / 149)) * 149; $('img', box).src = me.phones[phone]; $('img', box).width = size; $('button', box).onclick = () => box.close(); box.showModal(); },
  whole: async what => { await work('whole' + what, () => call('whole', what)); wholeNow(); },
  saverules: kind => work('saverules' + kind, () => call('rule_file', kind)),
  savephone: kind => work('savephone' + kind, () => call('phone_file', kind)),
  check: look,
  leak: () => call('open', 'leak'),
  open: arg => call('open', arg),
  async export() {
    let text = '';
    await work('export', async () => { text = await call('report'); });
    if (text && await ask('诊断报告', '下面就是全部内容。存好以后，你自己发给帮你的人。', '存到电脑', [], false, text)) await work('export', () => call('export'));
  },
  async zone() {
    if (!await ask('把时区改成台北？', `电脑的时区会改成台北（UTC+8），自动设置时区会关掉。时钟不动。以后要改回来，在系统设置的时间和日期里改。${asks()}`, '改成台北')) return;
    await work('zone', () => call('set_zone'));
    zoneNow();
  },
  async updates() {
    let found = null;
    await work('updates', async () => { found = await call('updates'); return found.newer ? null : found; });
    if (found?.newer && await ask(found.text, '要更新时，到下载页拿新的安装包，装在旧版上面就行。你的设置和备份都会留着。', '打开下载页', [], false, found.news)) call('open', 'kit');
  },
  async drill() { await work('drill', () => call('drill')); look(); },
  async restart() {
    if (!seen?.broken && !await ask('现在没有查到断线', '还要重启 v2rayN 的网络核心吗？会断网约 15 秒。', '重启')) return;
    const done = await work('restart', async () => {
      const answer = await call('restart');
      if (answer.done) { toast(answer.text + '等 15 秒再查。'); await new Promise(r => setTimeout(r, 15000)); }
      return answer;
    });
    if (done?.done) {
      // Only this new check may say it is over.
      const now = await look();
      toast(!now ? '重启已经请求了，但复查没有查完，有没有恢复待核实。请点重新检查。'
        : now.broken || now.level === 'bad' ? `还没好。${now.title}。${now.text || ''}`
        : now.level === 'good' ? `好了，${now.title}。`
        : now.stops?.[3]?.state === 'ok' ? `测试网站能打开。${now.title}。` : `还不能确认恢复。${now.title}。`);
    }
  },
  async log() {
    if (log) { log = ''; return show(); }
    await work('log', async () => { log = await call('log'); });
  },
  async killswitch() {
    const state = seen?.tiles.guard;
    if (!state || checking) return toast('先等检查完成。');
    if (state.state === 'unknown') return toast('断线保护现在开没开，没读出来。先点下面的「立即解除」，再重新打开。');
    if (state.value === '没开' && !seen.newer) {
      if (await ask('第一次开要先填线路', '断线保护只放行你自己的节点，所以要先填节点的地址和端口。开了以后，代理一断整台电脑都上不了网，国内网站的直连也会被拦。\n\n现在打开设置说明吗？', '打开说明')) call('open', 'killswitch');
      return;
    }
    const on = state.value !== '开着', own = ['没开', '还没生效'].includes(state.value);  // The protection in the background asks or explains itself.
    if (own && me.system !== 'windows' && !await ask('打开断线保护？', `代理一断，整台电脑就断网，不会改走直连。重启后仍然有效，直到你点「立即解除」。国内网站的直连也会一起断。\n\n打开后会马上试一个网页，打不开就自动撤回，可能断网十几秒。Cage 在运行时不会打开。${asks()}`, '打开')) return;
    if (!own && !await ask(on ? '恢复断线保护？' : '暂停断线保护？', on ? '恢复后，代理一断整台电脑都上不了网。' + asks() : '暂停后，代理断开时电脑会直接上网，网站能看到真实 IP。' + asks(), on ? '恢复' : '暂停')) return;
    await work('guard', () => call('guard', on));
    look();
  },
  async recovery() {
    if (checking) return toast('先等检查完成。');
    const on = seen.recovery.mode !== 'recover';
    if (!await ask(on ? '打开掉线自动恢复？' : '关掉掉线自动恢复？', on ? '以后登录电脑就在后台看着网络。代理卡住时会自己处理，每次至少隔 5 分钟。Windows 会先问你允不允许，再确认一次，都点「是」。' : '后台不再看着网络，以前的记录会留着。Windows 会问你要不要允许。', on ? '打开' : '关掉')) return;
    await work('recovery', () => call('recovery', on));
    look();
  },
  async release() {
    if (!await ask('立即解除断线保护？', '解除后，代理没开时电脑会直接上网，网站能看到真实 IP。' + asks() + (me.system === 'windows' ? '装了两种保护时会问两次。' : ''), '解除')) return;
    await work('guard', () => call('guard', false));
    look();
  },
  async remind() { me.remind = await call('remind', !me.remind); show(); },
  async startup() { me.startup = await call('startup', !me.startup); show(); },
  async online() { me.online = await call('online', !me.online); show(); look(); },
  firstonline() { me.online = !me.online; show(); },
  async backup(kind) { await work('backup' + kind, () => call('back_up', kind)); copiesNow(); },
  async backupall() {
    await work('backupall', async () => {
      const a = await call('back_up', 'v2rayn'), b = await call('back_up', 'claude');
      return { text: a.done && b.done ? '两份都备好了，并且核对过。' : [a, b].map(x => x.text).join('') };
    });
    copiesNow();
  },
  async restore(id) {
    const place = me.system === 'windows' && !id.startsWith('claude');
    if (!await ask(place ? '用这份备份换掉现在的配置？' : '把这份备份取出来？', place ? '先从托盘退出 v2rayN。现在的配置会留一份在旁边，不会删。' : '会放进一个新文件夹，现在用的设置不会动。', place ? '还原' : '取出')) return;
    await work('restore' + id, () => call('restore', id));
  },
  async clean() {
    clean = {};
    await work('clean', async () => {
      const list = await call('clean_look');
      if (!list.done) { clean.text = list.text; return; }
      const states = (rows, value) => Object.fromEntries(rows.map(r => [r.id, value(r)]));
      if (list.standard) Object.assign(list, { caches: list.standard.caches, data: list.standard.data });
      clean = { list, caches: states(list.caches, () => true), switches: states(list.switches, r => r.on),
        out: false, reset_id: false, clear_account_cache: false, data: false, full_desktop: false, app: false };
    });
    $('.page').scrollTop = 0;
  },
  cleanpick(arg) {
    const [, group, on, id] = arg.match(/^(\w+) ([01]) (.*)$/s);
    if (group === 'one') clean[id] = on === '1'; else clean[group][id] = on === '1';
    if (id === 'clear_account_cache' && clean.clear_account_cache) clean.out = true;
    if (id === 'out' && !clean.out) clean.clear_account_cache = false;
    if (id === 'data' && clean.data) clean.full_desktop = false;
    if (id === 'full_desktop' && clean.full_desktop) clean.data = false;
    if (clean.list.along && !clean.full_desktop) {  // Windows deletes the data with the app.
      if (id === 'app' && clean.app) clean.data = true;
      if (['data', 'full_desktop'].includes(id) && !clean.data) clean.app = false;
    }
    show();
  },
  cleanback() { clean = null; show(); $('.page').scrollTop = 0; copiesNow(); },
  cleancancel: () => call('clean_cancel'),
  async cleanrun() {
    const before = Object.fromEntries(clean.list.switches.map(r => [r.id, r.on]));
    const choice = { caches: Object.keys(clean.caches).filter(k => clean.caches[k]),
      switches: Object.fromEntries(Object.entries(clean.switches).filter(([k, v]) => v !== before[k])), sign_out: clean.out, reset_id: clean.reset_id, data: clean.data, app: clean.app };
    if (clean.list.standard) Object.assign(choice, { standard: true, clear_account_cache: clean.clear_account_cache, full_desktop: clean.full_desktop });
    const timer = setInterval(async () => {
      const done = await call('clean_progress'), box = $('[data-act="cleanrun"]');
      if (working === 'cleanrun' && box) box.textContent = `已完成 ${done}%`;
    }, 700);
    const copy = await work('cleanrun', async () => { const a = await call('clean_prepare', choice); return a.done ? { ...a, text: '' } : a; });
    clearInterval(timer);
    if (!copy?.done) return;
    $('.page').scrollTop = 0;
    const private_ = `备份里有聊天记录${copy.login ? '和登录信息' : ''}，别发给别人。`;
    const links = copy.links ? `有 ${copy.links} 个链接只记下了指向，链接那头的文件不在备份里。` : '';
    if (!await ask('备份好了，开始清理吗？', `完整备份 ${copy.size}，逐个文件核对过。\n\n${copy.list.map(t => `· ${t}`).join('\n')}\n\n${private_}${links}`, '开始清理')) {
      await call('clean_cancel');
      return toast('没有清理，什么都没动。这份备份留着了，在备份页的列表里。');
    }
    let answer = await work('cleanapply', () => call('clean_apply'));
    while (answer?.again) {
      if (!await ask('先把 Claude 关掉', `${answer.text}\n\n备份还在，不用重做。`, '关好了，开始清理')) return call('clean_cancel');
      answer = await work('cleanapply', () => call('clean_apply'));
    }
    if (answer?.done) {
      clean = { lines: Array.isArray(answer.lines) ? answer.lines : [], moved: answer.moved === true,
        backupFailed: answer.backup_failed === true, batch: answer.id, id: answer.undo === false ? null : answer.id };
      show();
    }
  },
  async cleanundo(id) {
    if (!await ask('撤回清理？', '移走的文件会放回原位，关掉的会打开。已经有新文件的位置不会覆盖。不会恢复旧设备 ID 或登录状态。请先关掉 Claude。', '撤回')) return;
    const answer = await work('cleanundo' + id, () => call('clean_undo', id));
    if (answer?.done) clean = null;
    copiesNow();
  },
  async install() {
    // One question that names everything, then all of it.
    const has = name => me.setup.install.includes(name), id = me.setup.rows.find(r => r.route)?.route;
    me.routing = id ? await call('routing') : me.routing;
    const r = id && me.routing.find(x => x.id === id), all = me.setup.install.length + (r ? 1 : 0);
    const does = [
      has('v2rayn') && '从 GitHub 官方页面下载 v2rayN（163 MB），核对后只装给你这个用户，放进生态分流。订阅能用时，再帮你打开系统代理。',
      r && routeText(r),
      has('recovery') && '打开掉线自动恢复：代理卡住时，让 v2rayN 自己重启网络核心，会断网几秒。不换节点，不改分流，随时能关。Windows 会先问你允不允许，再确认一次，都点「是」。',
      has('claude') && '从 claude.ai 下载 Anthropic 的官方安装程序，只装给你这个用户，大约几分钟。登录要你自己来。',
      has('v2rayn') && '下面填你自己的订阅链接。它只写进你电脑上的 v2rayN，不进记录，也不上传。',
    ].filter(Boolean);
    const answer = await ask(all > 1 ? '把缺的都装好？' : r ? `把生态分流放进 ${r.name}？` : has('v2rayn') ? '安装 v2rayN？' : has('claude') ? '从官方下载 Claude Code？' : '打开掉线自动恢复？',
      does.join('\n\n'), has('v2rayn') || has('claude') ? '下载并安装' : r ? '放进去' : '打开', r && id !== 'v2rayn' ? r.groups : ['yes'], has('v2rayn'));
    if (!answer) return;
    const link = $('#ask input').value;
    $('#ask input').value = '';
    await work('install', async () => {
      let text = '';
      // The proxy first: the next download may need it.
      if (has('v2rayn')) text += (await call('install', 'v2rayn', link)).text;
      if (r) text += (await call('set_routing', id, answer)).text;
      if (has('claude')) text += (await call('install', 'claude')).text;
      if (has('recovery')) text += (await call('install', 'recovery')).text;
      me.setup = await call('setup');
      return { text };
    });
  },
  async route(id) {
    const r = me.routing.find(x => x.id === id);
    const group = await ask(`把生态分流放进 ${r.name}？`, routeText(r), '放进去', id === 'v2rayn' ? ['yes'] : r.groups);
    if (!group) return;
    await work('route' + id, () => call('set_routing', id, group));
    routes();
  },
  async unroute(id) {
    const r = me.routing.find(x => x.id === id);
    if (!await ask(`从 ${r.name} 里拿掉生态分流？`, '换回你原来的规则。线路和订阅不动。' + (r.running && id === 'v2rayn' ? '它正在用，换的时候会断网几秒。' : ''), '拿掉')) return;
    await work('unroute' + id, () => call('set_routing', id, null));
    routes();
  },
  async enter() {
    await call('enter', me.online);
    me.first = false;
    page = 'home';
    await look();
    offer('装好了，要打开断网保护吗？');
  },
  async first() { me.first = true; me.setup = null; show(); me.setup = await call('setup'); show(); },
  async remove() {
    if (await ask('卸载 Claude Haven？', 'Windows 会问你要不要允许，然后卸载程序会再确认一次。备份会留着。请先关掉这个窗口。', '打开卸载程序')) call('open', 'remove');
  },
};

// Once in this computer's life, and only when it can work right away: a line that is not filled in yet means later.
async function offer(title) {
  if (me.online && seen?.stops[3].state !== 'ok' || !await call('guard_offer') || $('#ask').open || working) return;
  const yes = await ask(title, '打开后，代理一断，整台电脑就断网，不会露出真实 IP。重启后也一样。国内网站会一起断，到「防护」页点「立即解除」就能恢复上网。\n\n只问这一次，以后可以在「防护」里改。', '打开');
  await call('guard_asked');
  if (yes) acts.killswitch();
}

const zoneNow = () => call('zone').then(text => { me.zone = text; show(); });
const asks = () => me.system === 'windows' ? 'Windows 会问你要不要允许。' : '系统会要你输入电脑的密码。';
const wholeNow = () => call('whole').then(w => { me.whole = w; show(); });

function go(name) {
  page = name;
  if (!working) clean = null;
  show();
  $('.page').scrollTop = 0;
  if (name === 'backup') copiesNow();
  if (name === 'more') { routes(); zoneNow(); }
  if (name === 'phone' && !me.phones) call('phones').then(p => { me.phones = p; show(); });
  if (name === 'guard') { call('startup').then(on => { me.startup = on; show(); }); wholeNow(); }
}

document.addEventListener('click', e => {
  const to = e.target.closest('[data-page]'), act = e.target.closest('[data-act]');
  if (to) go(to.dataset.page);
  else if (act && !act.disabled) acts[act.dataset.act](act.dataset.arg);
});
document.addEventListener('keydown', e => {
  if (e.ctrlKey && e.key >= '1' && e.key <= '6' && !me.first) go(Object.keys(PAGES)[e.key - 1]);
  if (e.key === 'F5') { e.preventDefault(); if (!me.first) look(); }
});

async function begin() {
  me = await call('start');
  me.first = !me.ready;
  show();
  if (me.first) { me.setup = await call('setup'); show(); } else { await look(); offer('要打开断网保护吗？'); }
  setInterval(async () => {
    const before = me.now?.break;
    me.now = await call('now');
    if (me.first) return;
    if (before !== me.now.break) look();  // A break began or ended: read everything again.
    else if (page === 'sos' && !$('#ask').open) show();
  }, 5000);
}
if (window.pywebview?.api?.start) begin(); else window.addEventListener('pywebviewready', begin);
