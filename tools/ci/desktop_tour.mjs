// Clicks through the installed window over the web view's test port, on a disposable runner only.
import { mkdirSync, writeFileSync } from 'node:fs';
const [, , name, folder, raw] = process.argv;
const options = JSON.parse(raw || '{}');
const pause = ms => new Promise(r => setTimeout(r, ms));
mkdirSync(folder, { recursive: true });

async function target() {
  for (let i = 0; i < 60; i++) {
    try {
      const rows = await (await fetch(`http://127.0.0.1:${options.port || 9333}/json`)).json();
      const page = rows.find(r => r.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* not open yet */ }
    await pause(1000);
  }
  throw new Error('The window did not open');
}
const socket = new WebSocket(await target());
await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail; });
let count = 0;
const waiting = new Map();
socket.onmessage = e => { const m = JSON.parse(e.data); waiting.get(m.id)?.(m); waiting.delete(m.id); };
const send = (method, params = {}) => new Promise(done => { waiting.set(++count, done); socket.send(JSON.stringify({ id: count, method, params })); });
async function read(expression) {
  const { result } = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (result.exceptionDetails) throw new Error(expression + ': ' + JSON.stringify(result.exceptionDetails.exception?.description));
  return result.result.value;
}
async function until(expression, seconds = 60) {
  for (let i = 0; i < seconds * 2; i++) { if (await read(expression)) return; await pause(500); }
  throw new Error('Timed out: ' + expression + ' / ' + await read('document.body.innerText'));
}
const press = selector => read(`document.querySelector(${JSON.stringify(selector)}).click()`);
const text = selector => read(`document.querySelector(${JSON.stringify(selector)})?.innerText || ''`);
async function picture(file) {
  await pause(400);
  const { result } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(`${folder}/${file}.png`, Buffer.from(result.data, 'base64'));
  const small = (await send('Page.captureScreenshot', { format: 'webp', quality: 60 })).result.data;
  console.log(`::group::screenshot ${file}.webp\n${small.replace(/(.{200})/g, '$1\n')}\n::endgroup::`);
}
async function page(key) { await press(`[data-page=${key}]`); await pause(300); }
async function agree() { await until(`document.querySelector('#ask').open`, 10); await press('#ask button[value=yes]'); }
const idle = `!document.querySelector('.busy') && !document.querySelector('#app button[disabled]')`;
const answer = {};

await until(`document.querySelector('#app')?.children.length > 0`);  // The page itself may still be loading.
if (name === 'install') {
  await until(`!!document.querySelector('.ls .mark')`);
  await picture(options.after ? 'first-run-again' : 'first-run');
  await press('[data-act=install]');
  await agree();
  await until(`!!document.querySelector('#toast').textContent`, 800);
  answer.toast = await text('#toast');
  answer.rows = await read(`me.setup.rows.map(r => [r.name, r.state])`);
  await picture(answer.toast.includes('没装上') ? 'first-run-failed' : 'first-run-done');
} else {
  if (await read(`!!document.querySelector('[data-act=enter]')`)) await press('[data-act=enter]');
  await until(`!!document.querySelector('[data-page=home]')`);
  await until(idle, 90);
  answer.title = await text('.head h3');
  if (name === 'pages') {
    await picture('home');
    await page('sos');
    await picture('sos');
    await page('guard');
    answer.guard = [await read(`seen.tiles.guard.value`)];
    await until(`!!me.whole`, 30);
    answer.whole = [await read(`me.whole.value`), await text('.sws')];
    await picture('guard');
    await press('[data-act=startup]');
    await until(`me.startup === true`, 15);
    await press('[data-act=release]');
    await agree();
    await until(`!!document.querySelector('#toast').textContent`, 120);
    await pause(500);
    await until(idle, 90);
    answer.release = await text('#toast');
    answer.guard.push(await read(`seen.tiles.guard.value`));
    await picture('guard-released');
    await page('backup');
    await press('[data-act=backup][data-arg=v2rayn]');
    await until(`document.querySelector('#toast').textContent.includes('备份')`, 60);
    answer.backup = await text('#toast');
    await until(`document.querySelectorAll('.ls [data-act=restore]').length > 0`, 30);
    await picture('backup');
    await page('phone');
    await until(`!!document.querySelector('.code img')?.naturalWidth && document.querySelectorAll('.names li').length === 8`, 15);
    await picture('phone-android');
    await press('[data-act=big]');
    await picture('phone-code');
    await press('#big button');
    await press('[data-act=phone][data-arg=iphone]');
    answer.phone = await text('.page');
    await picture('phone-iphone');
    await page('more');
    answer.settings = await text('.page');
    await picture('settings');
  } else if (name === 'resume') {
    await page('guard');
    await press('[data-act=killswitch]');
    await agree();
    await until(`document.querySelector('#toast').textContent.includes('断线保护')`, 120);
    answer.toast = await text('#toast');
    await pause(500);
    await until(idle, 90);
    await picture(answer.toast.includes('没有') ? 'guard-not-resumed' : 'guard-resumed');
  } else if (name === 'protect' || name === 'release') {  // The background protection, from the same page.
    await page('guard');
    answer.guard = [await read(`seen.tiles.guard.value`)];
    await press(name === 'release' ? '[data-act=release]' : '[data-act=killswitch]');
    if (name === 'release') await agree();
    await until(`!!document.querySelector('#toast').textContent`, 120);
    answer.toast = await text('#toast');
    await pause(500);
    await until(idle, 90);
    answer.guard.push(await read(`seen.tiles.guard.value`));
    answer.shown = await text('.sws');
    await picture(`background-${name}`);
  } else if (name === 'recovery') {
    await page('guard');
    await press('[data-act=recovery]');
    await agree();
    await until(`!!document.querySelector('#toast').textContent`, 120);
    answer.toast = await text('#toast');
    await pause(500);
    await until(idle, 90);
    answer.shown = await text('.sws');
    await picture('recovery-switched');
  } else if (name === 'drill') {
    await page('guard');
    await press('[data-act=drill]');
    await until(`!!document.querySelector('#toast').textContent`, 120);
    answer.toast = await text('#toast');
    await pause(500);
    await until(idle, 90);
    await picture('drill');
  } else if (name === 'settings') {
    await page('guard');
    answer.drill = await read(`document.querySelector('[data-act=drill]').disabled`);
    await page('more');
    await until(`me.zone && me.routing`, 60);
    answer.zone = [await read('me.zone')];
    await picture('settings-tools');
    await press('[data-act=updates]');
    await until(`!!document.querySelector('#toast').textContent || document.querySelector('#ask').open`, 60);
    answer.updates = await read(`document.querySelector('#ask').open ? document.querySelector('#ask').innerText : document.querySelector('#toast').textContent`);
    await picture('updates');
    if (await read(`document.querySelector('#ask').open`)) await press('#ask button[value=no]');
    await until(idle, 30);
    await press('[data-act=export]');
    await until(`document.querySelector('#ask').open`, 90);
    answer.report = await text('#ask pre');
    await picture('report');
    await press('#ask button[value=no]');
    await until(idle, 30);
    await read(`document.querySelector('#toast').textContent = ''`);
    await press('[data-act=zone]');
    await agree();
    await until(`!!document.querySelector('#toast').textContent`, 90);
    await until(`me.zone !== ${JSON.stringify(answer.zone[0])}`, 30);
    answer.zone.push(await read('me.zone'));
    answer.toast = await text('#toast');
    await picture('zone');
  } else if (name === 'state') {  // Only looks.
    await page('guard');
    answer.guard = await read(`seen.tiles.guard.value`);
    answer.shown = await text('.sws');
    await picture('background-state');
  } else if (name === 'restore') {
    await page('backup');
    await until(`document.querySelectorAll('.ls [data-act=restore]').length > 0`, 30);
    await press('.ls [data-act=restore]');
    await agree();
    await until(`document.querySelector('#toast').textContent.length > 5`, 90);
    answer.toast = await text('#toast');
  }
}
console.log(JSON.stringify(answer));
process.exit(0);
