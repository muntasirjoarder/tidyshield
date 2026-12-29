'use strict';
/* TidyShield screens. All text from the PC goes through e(): file and program names can be chosen by an attacker. */
const $ = id => document.getElementById(id);
const e = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const r1 = n => Math.round(n * 10) / 10;
const things = (n, w) => `${n} ${w}${n === 1 ? '' : (w.endsWith('x') ? 'es' : 's')}`;
const names = l => l.length > 1 ? l.slice(0, -1).join(', ') + ' and ' + l.at(-1) : l[0] || '';

/* ---------- host: TidyShield.exe, or demo.js in a browser */
const host = window.TIDYSHIELD_HOST || (() => {
  const wait = new Map(); let n = 0;
  chrome.webview.addEventListener('message', ev => {
    const m = ev.data, w = wait.get(m.id);
    if (m.event === 'closing') { closing = true; queue.length = 0; return render(); }
    if (!w) return;
    if (m.progress) return w.on && w.on(m.progress);
    wait.delete(m.id); w.ok(m.result);
  });
  return {call:(cmd, args = {}, on) => new Promise(ok => { const id = ++n; wait.set(id, {ok, on}); chrome.webview.postMessage({id, cmd, args}); })};
})();
let last = Promise.resolve();   // TidyShield.exe takes one engine command at a time
const engine = (name, args, on) => last = last.then(() => host.call('engine', {name, args}, on));

/* ---------- state. st is saved; the rest lives until the app closes */
const SETTINGS = {online:false, tell:true, ask:false, share:true, to:'', low:'15', keep:'365'};
let st, scan, space, speed, info = {}, items = [], view = 'scan', area, drive, task = null, queue = [], cur = null, total = 0, doneN = 0;
let sel = null, filt = 'all', open = false, stopNote = '', backedUp = false, closing = false, unsel = new Set(), picks = new Set(), errs = {}, sessionLog = [];

function save(){ host.call('save', {text:JSON.stringify(st)}).then(r => { if (!r.ok) tell('Your progress could not be saved', r.text, 'Saving progress'); }); }
const kinds = {setting:1, update:1};
function build(){
  const add = (src, d) => (d?.items || []).forEach(i => {
    const x = {...i}, done = st.done[i.id], fresh = done && new Date(done.t) > new Date(d.time);
    x.state = i.kind === 'boot' ? (fresh ? (done.off ? 'done' : 'todo') : i.on ? 'todo' : 'done') : fresh ? 'done' : st.ignored[i.id] ? 'ignored' : 'todo';
    x.word = fresh ? done.word : 'Off'; x.err = errs[i.id]; if (x.err && x.state === 'todo') x.state = 'failed';
    x.on = i.kind in kinds || i.sel || (i.kind === 'boot' && i.rec) ? !unsel.has(i.id) : picks.has(i.id);
    items.push(x);
  });
  const running = items.filter(i => i.state === 'queued' || i.state === 'running');
  items = []; add('fix', scan); add('space', space); add('speed', speed);
  const left = flagged().length;
  if (scan && left) items.push({id:'review', sec:'fix', kind:'review', area:'intr', name:`Look over ${things(left, 'flagged item')}`, why:'Checked twice and still not explained. Often it is normal software, so see if you recognise it.', level:'', state:st.ignored.review ? 'ignored' : 'todo'});
  running.forEach(r => { const i = get(r.id); if (i) i.state = r.state; });
}
const by = f => items.filter(f), get = id => items.find(i => i.id === id);
const isDone = i => i.state === 'done', busy = i => i.state === 'queued' || i.state === 'running', ignored = i => i.state === 'ignored';
const needs = i => !isDone(i) && !ignored(i), todo = i => needs(i) && !busy(i), hand = i => i.kind === 'manual' || i.kind === 'review';
const urgentFirst = l => [...l].sort((a, b) => (b.level === 'urgent') - (a.level === 'urgent'));
const fixes = () => by(i => i.sec === 'fix');
const auto = () => urgentFirst(fixes().filter(i => i.kind in kinds && todo(i)));
const picked = () => urgentFirst(fixes().filter(i => !hand(i) && i.on && todo(i)));
const sum = (a, k = 'gb') => r1(a.reduce((t, i) => t + (i[k] || 0), 0));
const idle = () => !cur && !queue.length && !task && !closing;
const after = (a, b) => a && (!b || new Date(a) > new Date(b));
const pending = () => Object.entries(st.done).filter(([id, d]) => d.restart && after(d.t, info.boot)).map(([id, d]) => d.name);

/* possible break-in: strong signs the user has not explained. Blocked ones stay listed until a newer scan */
const flagged = () => (scan?.signs || []).filter(s => !s.ok && !st.known[s.fp] && !st.blocked[s.fp]);
const cleared = () => (scan?.signs || []).filter(s => s.ok);   // false alarms, found by checking a second time
const strong = () => (scan?.signs || []).filter(s => s.strong && !st.known[s.fp]);
const blockedNow = s => after(st.blocked[s.fp], scan.time);
const alarmOn = () => strong().some(s => !st.blocked[s.fp] || blockedNow(s));

/* ---------- time */
const day = t => { const d = new Date(t), n = new Date(), k = x => x.toDateString(); if (k(d) === k(n)) return 'Today'; n.setDate(n.getDate() - 1);
  return k(d) === k(n) ? 'Yesterday' : d.toLocaleDateString('en-AU', {day:'numeric', month:'long', ...(d.getFullYear() === new Date().getFullYear() ? {} : {year:'numeric'})}); };
const clock = t => new Date(t).toLocaleTimeString('en-AU', {hour:'numeric', minute:'2-digit'});
const when = t => { const d = day(t); return `${d === 'Today' || d === 'Yesterday' ? d.toLowerCase() : 'on ' + d} at ${clock(t)}`; };

/* ---------- history */
const entry = n => st.hist.find(h => h.n === n);
function record(x){ const h = {n:++st.uid, t:new Date().toISOString(), ...x}; st.hist.unshift(h); if (st.hist.length > 500) st.hist.length = 500; return h; }
const lastScan = () => st.hist.find(h => h.sec === 'scan' && !h.stopped && h.open);
function recordScan(){
  if (!scan || st.logged === scan.time) return; st.logged = scan.time;   // kept apart from the list, so clearing it does not bring the scan back
  const now = fixes().filter(needs), ign = fixes().filter(ignored), p = lastScan(), o = Object.fromEntries([...now, ...ign].map(i => [i.id, i.name]));
  const bad = alarmOn() ? strong().filter(s => !blockedNow(s)).map(s => `${s.what}: ${s.item}`) : null;
  // counts in the review item change every time, so it is not compared
  record({t:scan.time, sec:'scan', found:now.length, open:o, alarm:bad, online:scan.online, report:scan.report, first:!p,
    fresh:p ? now.filter(i => i.id !== 'review' && !(i.id in p.open)).map(i => i.name) : [], gone:p ? Object.keys(p.open).filter(id => id !== 'review' && !(id in o)).map(id => p.open[id]) : []});
}
function did(title, r = 'Done'){ record({sec:'fix', title, items:[{name:title, r}]}); save(); }

/* ---------- reports: Scan, Space and Speed only read */
const TASK = {scan:'Scan', space:'Space', speed:'Speed'};
async function measure(what){
  if (!idle()) return; task = {what, p:0, text:'Getting ready'}; if (what === 'scan') view = 'scan'; render();
  const mine = task, r = await engine(TASK[what], {online:st.set.online}, p => { mine.p = Math.max(mine.p, p.p); if (mine.text !== p.text) { mine.text = p.text; render(); } else paint(); });
  if (r.ok) await load();
  task = null;
  if (mine.stopped) { record({sec:'scan', stopped:true}); save(); return render(); }
  if (!r.ok) { render(); return tell(what === 'scan' ? 'The scan did not finish' : 'This could not be measured', r.text, {scan:'Scanning', space:'Measuring space', speed:'Measuring startup speed'}[what]); }
  if (what === 'scan') { errs = {}; build(); recordScan(); save(); if (+st.set.keep) engine('Prune', {days:+st.set.keep}); }
  render();
}
async function load(){ const d = await host.call('load'); scan = d.scan; space = d.space; speed = d.speed; info = d; build(); return d; }

/* ---------- one work queue for every screen */
const DOING = i => i.verb === 'Uninstall' ? 'Uninstalling' : ({setting:'Fixing', update:'Updating', choice:'Changing', clean:'Cleaning', move:'Moving', boot:'Turning off'})[i.kind];
const DONE = i => ({setting:'Fixed', update:'Updated', choice:{Update:'Updated', Uninstall:'Uninstalled'}[i.verb] || 'Changed', clean:'Cleaned', move:`Moved to ${target()}`, manual:'Done', boot:'Off'})[i.kind];
const CMD = {clean:'Clean', move:'Move', boot:'StartOff'};
const cmdOf = i => i.id.startsWith('update:') ? 'Update' : i.id.startsWith('uninstall:') ? 'Uninstall' : i.sec === 'fix' ? 'Fix' : CMD[i.kind];
const target = () => { const d = (space?.drives || []).filter(x => x.id !== space.sys); return d.some(x => x.id === st.set.to) ? st.set.to : d.sort((a, b) => b.free - a.free)[0]?.id || ''; };
function run(list){ list = list.filter(todo); if (!list.length || closing) return;
  if (task) return tell('One moment', 'TidyShield is still checking this PC. Try again when it has finished.');
  if (!cur && !queue.length) total = doneN = 0; stopNote = '';
  const h = record({sec:list[0].sec, items:list.map(i => ({id:i.id, name:i.name, r:'Waiting', undo:!!i.undo && !hand(i)}))});
  list.forEach((i, k) => { i.state = 'queued'; delete errs[i.id]; i.err = ''; queue.push({id:i.id, h:h.n, k}); }); total += list.length; save(); next(); }
async function next(){
  if (cur) return render(); const j = queue.shift(); if (!j) { save(); return render(); }
  const i = get(j.id), out = entry(j.h).items[j.k]; if (!i) return next();
  i.state = 'running'; cur = {id:j.id, text:`${DOING(i)}: ${i.name}`}; render();
  if (cmdOf(i) === 'Fix' && !backedUp) {
    cur.text = 'Saving a backup first'; render(); const b = await engine('Backup', {});
    if (!b.ok) { out.r = 'Not changed'; get(j.id).state = 'todo'; cur = null; clearQueue('The backup failed, so nothing was changed.'); return tell('Nothing was changed', `The backup failed, so TidyShield stopped. ${b.text}`, 'Saving a backup before a fix'); }
    backedUp = true; cur.text = `${DOING(i)}: ${i.name}`; render();
  }
  const r = await engine(cmdOf(i), {id:j.id, to:target()}); cur = null; doneN++; const x = get(j.id);
  if (r.ok) {
    const word = r.text || DONE(i); out.r = word; out.ok = true; if (r.gb != null) out.gb = r.gb;
    st.done[j.id] = {t:new Date().toISOString(), word, name:i.name, off:i.kind === 'boot', restart:i.kind === 'boot' || !!i.restart || !!r.restart};
    if (x) { x.state = 'done'; x.word = word; if (r.gb != null) x.gb = r.gb; }
    if (r.free != null) space.drives.find(d => d.id === space.sys).free = r.free;
  } else { errs[j.id] = r.text; out.r = 'Did not work'; out.why = r.text; if (x) { x.state = 'failed'; x.err = r.text; } }
  sessionLog.unshift({t:i.name, s:out.r, h:j.h, k:j.k}); save(); next();
}
function clearQueue(note){ queue.forEach(j => { get(j.id).state = 'todo'; entry(j.h).items[j.k].r = 'Not changed'; }); total -= queue.length; queue = []; stopNote = note; save(); render(); }
/* any other single change: network, blocking, undo */
async function single(text, name, args, ok){ if (!idle()) return tell('One moment', 'Wait until the current job has finished.');
  cur = {id:null, text}; total = 1; doneN = 0; stopNote = ''; render(); const r = await engine(name, args); cur = null;
  if (r.ok) { ok(r); save(); } render(); if (!r.ok) tell('That did not work', r.text, text); }
function undo(h, k){ const x = entry(h).items[k]; const boot = x.id.startsWith('boot:');
  const back = () => { x.ok = false; x.undo = false; x.r = `Undone at ${clock(new Date())}`; if (boot) st.done[x.id] = {t:new Date().toISOString(), name:x.name, off:false, restart:true}; else delete st.done[x.id]; build(); };
  if (x.id.startsWith('manual:')) { back(); save(); return render(); }
  single(`Undoing: ${x.name}`, boot ? 'StartOn' : 'Undo', {id:x.id}, back); }

/* ---------- shared row */
function action(i){
  if (i.state === 'running') return `<span class="st">${e(DOING(i))}…<div class="mini wait"><i></i></div></span>`;
  if (i.state === 'queued') return '<span class="st mute">Waiting</span>';
  if (ignored(i)) return '<span class="st mute">Ignored</span>';
  if (isDone(i)) return `<span class="st good">✓ ${e(i.word)}</span>`;
  if (i.kind === 'review') return '<button class="btn" data-do="review">Look over</button>';
  if (i.kind === 'manual') { const n = (st.ticks[i.id] || []).filter(Boolean).length; return `<button class="btn" data-do="steps" data-id="${e(i.id)}">${n ? `Continue (${n} of ${i.steps.length})` : 'Show steps'}</button>`; }
  return `${i.state === 'failed' && i.steps?.length ? `<button class="btn quiet" data-do="steps" data-id="${e(i.id)}">Show steps</button>` : ''}<button class="btn" data-do="one" data-id="${e(i.id)}" aria-label="${e(i.verb)}: ${e(i.name)}">${i.state === 'failed' ? 'Try again' : e(i.verb)}</button>`; }
const tag = i => i.level && needs(i) ? `<span class="tag ${e(i.level)}">${i.level === 'urgent' ? 'Urgent' : 'Optional'}</span>` : '';
const size = g => g == null ? 'Size not known' : g < 0.1 ? 'Under 0.1 GB' : `${g.toFixed(1)} GB`;
function row(i, check = true){ const c = check && !hand(i) && i.kind !== 'move';
  return `<li class="row ${check && i.kind !== 'move' ? '' : 'nocheck'}">${check && hand(i) ? '<span></span>' : c ? `<input type="checkbox" data-do="pick" data-id="${e(i.id)}" aria-label="Select ${e(i.name)}" ${i.on && !isDone(i) ? 'checked' : ''} ${todo(i) ? '' : 'disabled'}>` : ''}
    <div><b>${e(i.name)}</b>${tag(i)}<small class="${i.err ? 'err' : ''}">${e(i.err || i.why)}</small>${i.err ? `<button class="link" data-do="problem" data-id="${e(i.id)}" aria-label="Report this problem: ${e(i.name)}">Report this problem</button>` : ''}${i.cant && needs(i) ? `<small>Why the app can’t: ${e(i.cant)}</small>` : ''}</div><span class="num">${i.sec === 'space' ? size(i.gb) : ''}</span><span class="ra">${view === 'fix' && todo(i) ? `<button class="btn quiet" data-do="ignore" data-id="${e(i.id)}" aria-label="Ignore: ${e(i.name)}">Ignore</button>` : ''}${action(i)}</span></li>`; }
const group = (h, hint, list, check) => list.length ? `<section><h2>${h}</h2><p class="hint">${hint}</p><ul class="rows">${list.map(i => row(i, check)).join('')}</ul></section>` : '';
const progress = (h, sub, stop) => [h, `<span>${e(task.text)}</span><div class="bar"><i data-prog style="width:${task.p}%"></i></div>`, stop ? '<button class="ghost" data-do="stopscan">Stop scan</button>' : '', `<section><h2>${h.replace('…', '')}</h2><p class="hint">${sub}</p></section>`];

/* ---------- areas on the Scan screen */
const AREAS = {intr:'Signs of a break-in', win:'Windows protection', acc:'Sign-in and accounts', app:'Apps and updates', net:'Network', brow:'Browsers and Office'};
function areaData(id){
  const mine = fixes().filter(i => i.area === id);
  if (id !== 'intr') { const done = mine.filter(isDone), rest = mine.filter(i => !isDone(i)); return {mine, left:mine.filter(needs).length, ok:scan.ok[id] || [], tiles:[...rest.map(i => [i.name, ignored(i) ? 'skip' : 'todo']), ...done.map(i => [i.name, '']), ...(scan.ok[id] || []).map(n => [n, ''])]}; }
  const f = flagged(), look = !st.ignored.review, bad = scan.tactics.filter(t => f.some(s => s.tactic === t.id)), ok = scan.tactics.filter(t => !bad.includes(t));
  return {mine, left:look ? bad.length : 0, ok:ok.map(t => t.name), bad, tiles:scan.tactics.map(t => [t.name, bad.includes(t) ? (look ? 'todo' : 'skip') : ''])};
}

/* ---------- possible break-in */
function alarm(){
  const l = strong().filter(s => !st.blocked[s.fp] || blockedNow(s)), open = l.filter(s => !st.blocked[s.fp]), A = st.alarm; let k = 0;
  const step = (ok, h, p, btn) => { k++; return `<li class="${ok ? 'done' : ''}"><span class="no">${ok ? '✓' : k}</span><div><b>${h}</b><small>${p}</small></div>${btn || '<span></span>'}</li>`; };
  const b = (d, t, x = '', id = '') => `<button class="btn ${x}" data-do="${d}" data-id="${e(id)}">${t}</button>`;
  return [open.length ? 'Someone may have got into this PC.' : 'The findings are dealt with. Scan again to check.', open.length ? `${things(open.length, 'thing')} look${open.length === 1 ? 's' : ''} wrong. It can be a false alarm, but work through the steps to be safe.` : 'Finish the steps below too, in case a password was taken.',
    info.net ? '<button class="big" data-do="net">Reconnect to the internet</button><button class="ghost" data-do="rescan">Scan again</button>' : open.length ? '<button class="big" data-do="net">Disconnect from the internet</button><button class="ghost" data-do="rescan">Scan again</button>' : '<button class="big" data-do="rescan">Scan again</button>',
    `<div class="scan"><section><h2>What we found</h2><ul class="found rows">${l.map(s => `<li><b>${e(s.what)}</b><small class="mono">${e(s.item)}</small><small>${e(s.detail)}</small><small>${e(s.action)}</small><div class="ra">${
      st.blocked[s.fp] ? `<span class="st good">✓ Blocked</span>${b('unblock', 'Undo', 'quiet', s.fp)}` : (s.canBlock ? b('block', 'Block it', '', s.fp) : '') + b('known', 'This was me', 'quiet', s.fp)}</div></li>`).join('')}</ul>
      <p class="passed">Nothing is deleted. Blocking locks the program away, so an expert can still look at it. If there is no Block button, use the deep virus scan.</p></section>
    <section style="margin-top:0"><h2>What to do, in this order</h2><ol class="steps">${
      step(info.net, 'Disconnect from the internet', 'Stops anyone controlling this PC or copying files.', b('net', info.net ? 'Reconnect' : 'Disconnect'))}${
      step(!open.length, 'Deal with each finding', 'Use the buttons on the left.')}${
      step(A.pw, 'Change your passwords on another device', 'Use your phone, not this PC. Start with email, then your bank.', b('pw', A.pw ? 'Not done' : 'I’ve done this'))}${
      step(A.deep, 'Run a deep virus scan', 'Your PC restarts and checks itself before Windows opens. About 15 minutes.', b('deep', 'Restart and scan'))}${
      step(false, 'Reconnect, then scan again', 'If the warning comes back, ask an expert before using this PC for banking.', b('export', 'Save a report'))}</ol></section></div>`]; }

/* found again at every scan; the notes say what is different about this PC */
function thisPC(){ const p = scan.pc; if (!p) return '';
  const notes = [...(info.other ? [`The app runs as ${info.other[0]}, but you are signed in as ${info.other[1]}. Settings for the whole PC are checked. Personal ones, like startup apps and files to clean, are those of ${info.other[0]}.`] : []), ...[p.notes].flat().filter(Boolean)];
  return `<section id="pc"><h2>This PC</h2><p class="hint">${e([p.facts].flat().join(' · '))}</p>${notes.length ? `<ul class="rows">${notes.map(n => `<li class="row nocheck"><div><small>${e(n)}</small></div></li>`).join('')}</ul>` : ''}</section>`; }

/* ---------- screens: each returns [headline, subline, actions, body] */
const V = {
  scan(){
    if (task?.what === 'scan') return progress('Checking your PC…', 'This only looks. Nothing is changed. It takes a few minutes, and you can keep using your PC.', true);
    const online = `<label class="opt"><input type="checkbox" data-do="online" ${st.set.online ? 'checked' : ''}><span>Also look up known security flaws online<small class="hint" style="display:block">Sends your app names and versions to nvd.nist.gov and first.org. Takes longer.</small></span></label>`;
    if (!scan) return ['This PC has not been checked yet.', 'A scan takes a few minutes and only looks. Nothing is changed.', '<button class="big" data-do="rescan">Run first scan</button>', `<section><h2>What it checks</h2><ul class="rows">${Object.values(AREAS).map(a => `<li class="row nocheck"><b>${a}</b></li>`).join('')}</ul>${online}</section>`];
    if (alarmOn()) return alarm();
    const left = fixes().filter(needs), urg = left.filter(i => i.level === 'urgent').length, D = Object.fromEntries(Object.keys(AREAS).map(k => [k, areaData(k)]));
    if (!area) area = left[0]?.area || 'win';
    const n = Object.values(D).reduce((t, d) => t + d.tiles.length, 0), d = D[area];
    const list = Object.keys(AREAS).map(k => `<li><button class="area" data-do="area" data-id="${k}" aria-pressed="${k === area}"><span><b>${AREAS[k]}</b><span class="st ${D[k].left ? 'warn' : 'good'}">${D[k].left ? `${D[k].left} to ${k === 'intr' ? 'check' : 'fix'}` : 'All good'}</span></span>
      <div class="tiles" aria-hidden="true">${D[k].tiles.map(t => `<i class="${t[1]}" title="${e(t[0])}">${t[1] === 'todo' ? '!' : t[1] ? '–' : '✓'}</i>`).join('')}</div></button></li>`).join('');
    const hint = area === 'intr' ? (d.left ? `No strong signs, but some things are worth a look: ${e(names(d.bad.map(t => t.name.toLowerCase())))}.` : 'Nothing suspicious found.') : d.left ? things(d.left, 'item') + ' to fix here.' : 'Everything here looks good.';
    return [`No strong signs of a break-in. ${left.length ? things(left.length, 'thing') + ' to do' + (urg ? `, ${urg} urgent.` : '.') : 'Nothing left to do.'}`, `Checked ${when(scan.time)}. ${n} checks.`,
      left.length ? '<button class="big" data-do="go" data-id="fix">See what to fix</button><button class="ghost" data-do="rescan">Scan again</button>' : '<button class="big" data-do="rescan">Scan again</button>',
      `<div class="scan"><div><ul>${list}</ul></div><div aria-live="polite"><h2>${AREAS[area]}</h2><p class="hint">${hint}</p>${d.mine.length ? `<ul class="rows">${d.mine.map(i => row(i, false)).join('')}</ul>` : ''}${d.ok.length ? `<p class="passed">Passed: ${e(d.ok.join(', '))}.</p>` : ''}${area === 'intr' && cleared().length ? `<p class="passed">${things(cleared().length, 'false alarm')} left out after a second check. <button class="btn quiet" data-do="cleared">See why</button></p>` : ''}${online}</div></div>${thisPC()}`]; },

  fix(){
    if (!scan) return ['Run a scan first.', 'The scan finds what needs fixing on this PC.', '<button class="big" data-do="rescan">Run first scan</button>', ''];
    const F = fixes(), a = auto(), p = picked(), m = F.filter(i => hand(i) && needs(i)), c = F.filter(i => i.kind === 'choice' && todo(i)), w = F.filter(busy), ig = F.filter(ignored);
    const f = k => F.filter(i => i.kind === k && !ignored(i) && i.level !== 'urgent'), u = F.filter(i => i.level === 'urgent' && !ignored(i)), you = m.length ? ` ${m.length} need${m.length === 1 ? 's' : ''} you.` : '';
    const head = w.length ? `Working on ${things(w.length, 'item')}.` : a.length ? `${things(a.length, 'fix')} ready to apply.${you}` : m.length ? `Nothing left to fix automatically.${you}` : c.length ? 'Only your choices are left.' : 'Everything is fixed.';
    return [head, (c.length ? `${things(c.length, 'more change')} ${c.length === 1 ? 'is' : 'are'} your choice. ` : '') + 'A backup is saved before any setting is changed.',
      `<button class="big" data-do="all" ${a.length ? '' : 'disabled'}>${a.length ? a.length > 1 ? `Fix all ${a.length}` : 'Fix 1 item' : 'Nothing to fix'}</button><button class="ghost" data-do="picked" ${p.length ? '' : 'disabled'}>Fix selected (${p.length})</button>`,
      group('Do these first', 'The biggest risks on this PC.', u) + group('Settings to fix', 'Safe to change.', f('setting')) + group('Updates to install', 'Newer versions, some with security fixes. Close the app first.', f('update')) +
      group('Your choice', 'These change how you use the PC, so “Fix all” leaves them out.', f('choice')) + group('Check yourself', 'Only you know which programs are yours.', f('review'), false) + group('Only you can do these', 'No app can safely do these for you. Each has steps written for this PC.', f('manual'), false) +
      (ig.length ? `<section><h2>Ignored</h2><p class="hint">You chose to leave these. Scans still check them, but don’t count them.</p><ul class="rows">${ig.map(i => `<li class="row nocheck"><div><b>${e(i.name)}</b><small>${e(st.ignored[i.id])}</small></div><span></span><button class="btn" data-do="unignore" data-id="${e(i.id)}" aria-label="Stop ignoring: ${e(i.name)}">Stop ignoring</button></li>`).join('')}</ul></section>` : '')]; },

  space(){
    if (task?.what === 'space') return progress('Measuring this PC…', 'This only looks. It takes a minute or two.');
    if (!space) return ['See what fills this PC.', 'This only looks. Nothing is deleted.', '<button class="big" data-do="measure" data-id="space">Check space</button>', ''];
    const cl = by(i => i.kind === 'clean'), mv = by(i => i.kind === 'move'), left = cl.filter(i => !isDone(i)), sl = cl.filter(i => i.on && todo(i)), junk = sum(left), n = sum(sl);
    if (!space.drives.some(d => d.id === drive)) drive = space.sys; const sys = space.drives.find(d => d.id === space.sys), d = space.drives.find(x => x.id === drive);
    const j = drive === space.sys ? junk : 0, used = d.size - d.free, files = Math.min(d.files, used), rest = Math.max(0, r1(used - files - j)), low = sys.free / sys.size < .15;
    const segs = [['Windows and apps', rest, 's1'], ['Your files', r1(files), 's3'], ...(j ? [['Can be cleaned', j, 's4']] : []), ['Free', r1(d.free), 'free']]; if (drive !== space.sys) segs[0][0] = 'Everything else';
    return [`${space.sys} has ${r1(sys.free)} GB free.${junk >= .1 ? ` You can get back about ${junk} GB.` : ''}`, `${low ? `That is low. Windows runs best with at least ${Math.round(sys.size * .15)} GB free.` : 'That is enough room for Windows to run well.'} Checked ${when(space.time)}.`,
      `<button class="big" data-do="clean" ${sl.length ? '' : 'disabled'}>${sl.length ? n >= .1 ? `Free up ${n} GB` : `Clean ${things(sl.length, 'item')}` : left.length ? 'Select items to clean' : 'All clean'}</button><button class="ghost" data-do="measure" data-id="space">Check again</button>`,
      `<section><div class="drives">${space.drives.map(x => `<button data-do="drive" data-id="${e(x.id)}" aria-pressed="${x.id === drive}">${e(x.id)} ${e(x.label || (x.id === space.sys ? 'Windows' : 'Storage'))}</button>`).join('')}</div>
        <div class="disk" aria-hidden="true">${segs.map(s => `<i title="${e(s[0])}: ${s[1]} GB" style="flex:${Math.max(s[1], .001)} 1 0;background:var(--${s[2]})"></i>`).join('')}</div>
        <ul class="key">${segs.map(s => `<li><i style="background:var(--${s[2]})"></i><span>${e(s[0])}</span><b>${s[1]} GB</b></li>`).join('')}</ul></section>` +
      group('Safe to clean', 'Tick what you want gone. Your own files are never in this list, except the Recycle Bin.', cl) + (target() ? group(`Move to ${e(target())}`, `Keeps working, but stops filling ${e(space.sys)}. Close the programs that use it first.`, mv, false) : '') +
      `<section><h2>Big files to look at</h2><p class="hint">Your files of 1 GB or more. TidyShield never deletes these.</p>${space.big.length ? `<ul class="rows">${space.big.map((b, i) => `<li class="row nocheck"><div><b>${e(b.name)}</b><small>${e(b.path)}</small></div><span class="num">${b.gb.toFixed(1)} GB</span><button class="btn" data-do="reveal" data-id="${i}">Open folder</button></li>`).join('')}</ul>` : '<p class="passed">None in your Desktop, Documents, Downloads, Pictures, Videos or Music folders.</p>'}</section>`]; },

  speed(){
    if (task?.what === 'speed') return progress('Checking what slows this PC…', 'This only looks. It takes under a minute.');
    if (!speed) return ['See what slows this PC down.', 'This only looks. Nothing is changed.', '<button class="big" data-do="measure" data-id="speed">Check speed</button>', ''];
    const b = by(i => i.kind === 'boot'), on = b.filter(i => !isDone(i)), rec = b.filter(i => i.rec && todo(i)), boots = [...speed.boots].reverse(), top = Math.max(1, ...boots.map(x => x.s)), max = Math.max(1, ...b.map(i => i.s || 0)), last = speed.boots[0];
    const line = i => { const off = isDone(i); return `<li class="${off ? 'off' : ''}"><span>${e(i.name)}<small>${e(i.why)}</small></span><div class="lane">${i.s ? `<i title="${i.s} seconds on average" style="width:${100 * i.s / max}%"></i>` : ''}</div><span class="num">${i.s ? `${i.s} sec` : off ? '' : '<span class="mute">Not slow</span>'}</span>${
      i.state === 'running' ? '<span class="st">Changing…</span>' : i.state === 'queued' ? '<span class="st mute">Waiting</span>' : i.keep && !off ? '<span class="mute">Keep on</span>' : `<button class="btn" data-do="${off ? 'starton' : 'one'}" data-id="${e(i.id)}" aria-label="Turn ${off ? 'on' : 'off'} ${e(i.name)} at startup">Turn ${off ? 'on' : 'off'}</button>`}</li>`; };
    return [last ? `Your PC took ${last.s} seconds to be ready last time.` : `${things(on.length, 'app')} start${on.length === 1 ? 's' : ''} with Windows.`, `${rec.length ? `${things(rec.length, 'app')} can safely start later, when you open ${rec.length === 1 ? 'it' : 'them'}.` : 'Nothing more is recommended to turn off.'} Checked ${when(speed.time)}.`,
      `<button class="big" data-do="boot" ${rec.length ? '' : 'disabled'}>${rec.length ? `Turn off ${rec.length} recommended` : 'Startup is tidy'}</button><button class="ghost" data-do="measure" data-id="speed">Check again</button>`,
      (boots.length ? `<section><h2>Your last ${things(boots.length, 'start')}</h2><p class="hint">Seconds until Windows had settled down. Windows only keeps some starts, mainly the slow ones.</p><ul class="trend">${boots.map(x => `<li title="${e(when(x.time))}: ${x.s} seconds"><b>${x.s}</b><i style="height:${x.s / top * 64}px"></i></li>`).join('')}</ul><ul class="trend-d" aria-hidden="true">${boots.map(x => `<li>${new Date(x.time).toLocaleDateString('en-AU', {day:'numeric', month:'short'})}</li>`).join('')}</ul></section>` : '') +
      `<section><h2>Apps that start with Windows</h2><p class="hint">The bar shows how long an app took to start, when Windows noticed it was slow. Apps still work when you open them yourself.</p><ul class="rows boot2">${on.map(line).join('') || '<li><span>No apps are on.</span></li>'}</ul></section>` +
      (b.length > on.length ? `<section><h2>Already off</h2><ul class="rows boot2">${b.filter(isDone).map(line).join('')}</ul></section>` : '') +
      `<section><h2>Is anything else slowing it down?</h2><ul class="rows">${speed.health.map(h => `<li class="row nocheck"><div><b>${e(h.name)}</b><small>${e(h.text)}</small></div><span class="st ${h.ok ? 'good' : 'warn'}">${h.ok ? '✓ Good' : '! Look at this'}</span><span></span></li>`).join('')}</ul></section>`]; },

  history(){
    if (!st.hist.length) return ['Nothing here yet.', 'Every scan, fix, clean-up and speed-up will be listed here.', '<button class="big" data-do="rescan">Run a scan</button>', ''];
    const ok = s => st.hist.filter(h => h.sec === s && h.items).flatMap(h => h.items).filter(x => x.ok), fixed = ok('fix').length, gb = sum(ok('space'));
    const title = h => { if (h.sec === 'scan') return h.stopped ? 'Scan stopped' : h.alarm ? 'Scan found signs of a break-in' : `Scan found ${things(h.found, 'thing')} to do`; if (h.title) return h.title;
      const g = h.items.filter(x => x.ok), w = h.items.some(x => x.r === 'Waiting') ? 'Working: ' : ''; return w + (h.sec === 'fix' ? `${things(g.length, 'item')} fixed` : h.sec === 'space' ? `${sum(g)} GB freed` : `${things(g.length, 'app')} turned off at startup`); };
    const note = h => { if (h.sec === 'scan') return h.alarm ? '<span class="bad">Urgent</span>' : h.stopped ? 'Not finished' : h.first ? 'First scan' : [h.fresh.length ? h.fresh.length + ' new' : '', h.gone.length ? h.gone.length + ' solved' : ''].filter(Boolean).join(', ') || 'No change';
      const c = w => h.items.filter(x => x.r.startsWith(w)).length; return c('Did not') ? `<span class="warn">${c('Did not')} did not work</span>` : c('Not') ? c('Not') + ' not changed' : c('Undone') ? c('Undone') + ' undone' : ''; };
    const H = st.hist.filter(h => filt === 'all' || h.sec === filt), h = H.find(x => x.n === sel) || H[0]; let dd;
    const list = H.map(x => `${day(x.t) !== dd ? `<li class="day">${dd = day(x.t)}</li>` : ''}<li><button class="area" data-do="entry" data-id="${x.n}" aria-pressed="${x === h}"><span><b>${e(title(x))}</b><span class="st mute">${note(x)}</span></span><small>${NAV[x.sec]}, ${clock(x.t)}</small></button></li>`).join('');
    const lines = (t, l) => l?.length ? `<h2 style="margin-top:20px">${t}</h2><ul class="rows">${l.map(x => `<li class="row nocheck"><b>${e(x)}</b></li>`).join('')}</ul>` : '';
    const rep = h?.report ? `<p style="margin-top:18px"><button class="btn" data-do="report" data-id="${e(h.report)}">Open full report</button></p>` : '';
    const detail = !h ? '' : `<h2>${e(title(h))}</h2><p class="hint">${day(h.t)}, ${clock(h.t)}${h.online ? '. Included the online flaw check' : ''}</p>` + (h.sec === 'scan'
      ? h.stopped ? '<p class="passed">You stopped this scan before it finished.</p>' : lines('Signs found', h.alarm) + lines('New since the scan before', h.fresh) + lines('Solved since the scan before', h.gone) + (h.alarm || h.fresh.length || h.gone.length ? '' : `<p class="passed">${h.first ? 'This was the first scan, so there is nothing to compare it with.' : 'Nothing changed since the scan before.'}</p>`) + rep
      : `<ul class="rows">${h.items.map((x, k) => `<li class="row nocheck"><div><b>${e(x.name)}</b>${x.why ? `<small class="err">${e(x.why)}</small>` : x.note ? `<small>${e(x.note)}</small>` : x.gb != null ? `<small>${size(x.gb)}</small>` : ''}</div><span class="st ${x.ok ? 'good' : x.why ? 'bad' : 'mute'}">${x.ok ? '✓ ' : ''}${e(x.r)}</span>${x.ok && x.undo ? `<button class="btn quiet" data-do="undo" data-id="${h.n}/${k}" aria-label="Undo: ${e(x.name)}">Undo</button>` : '<span></span>'}</li>`).join('')}</ul>`);
    const sc = st.hist.filter(x => x.sec === 'scan' && x.open && !x.alarm).slice(0, 8).reverse(), top = Math.max(1, ...sc.map(x => x.found));
    return [`${things(fixed, 'thing')} fixed and ${gb} GB freed since ${dayLow(st.hist.at(-1).t)}.`, 'Kept on this PC only. Nothing here is uploaded.', '<button class="ghost" data-do="export">Save as a file</button>',
      `${sc.length > 1 ? `<section><h2>Things to do at each scan</h2><ul class="trend">${sc.map(x => `<li title="${e(when(x.t))}: ${x.found}"><b>${x.found}</b><i style="height:${x.found / top * 64}px"></i></li>`).join('')}</ul><ul class="trend-d" aria-hidden="true">${sc.map(x => `<li>${day(x.t) === 'Today' ? clock(x.t) : new Date(x.t).toLocaleDateString('en-AU', {day:'numeric', month:'short'})}</li>`).join('')}</ul></section>` : ''}
      <section><div class="drives">${[['all','Everything'],['scan','Scans'],['fix','Fixes'],['space','Space'],['speed','Speed']].map(x => `<button data-do="filt" data-id="${x[0]}" aria-pressed="${filt === x[0]}">${x[1]}</button>`).join('')}</div>
      ${H.length ? `<div class="scan"><ul>${list}</ul><div aria-live="polite">${detail}</div></div>` : '<p class="passed">Nothing of this kind yet.</p>'}</section>`]; },

  settings(){
    const S = {...st.set, every:info.every || 'never', to:target()}, line = (n, w, end) => `<li class="row nocheck"><div><b>${n}</b><small>${w}</small></div><span></span>${end}</li>`;
    const pick = (k, n, w, o) => `<li class="row nocheck"><div><b id="l-${k}">${n}</b><small>${w}</small></div><span></span><select data-set="${k}" data-id="${k}" data-do="none" aria-labelledby="l-${k}">${o.map(x => `<option value="${e(x[0])}" ${String(S[k]) === x[0] ? 'selected' : ''}>${e(x[1])}</option>`).join('')}</select></li>`;
    const sw = (k, n, w) => `<li><label class="row nocheck"><span><b>${n}</b><small>${w}</small></span><span></span><input type="checkbox" role="switch" class="sw" data-do="sw" data-id="${k}" ${S[k] ? 'checked' : ''}></label></li>`;
    const sec = (h, ...l) => `<section><h2>${h}</h2><ul class="rows">${l.join('')}</ul></section>`, other = (space?.drives || []).filter(d => d.id !== space.sys);
    return [{never:'TidyShield scans only when you ask.', week:'TidyShield scans once a week.', month:'TidyShield scans every 4 weeks.'}[S.every], 'Automatic scans only look. TidyShield never fixes or deletes anything by itself.', '', '<div class="set">' +
      sec('Scanning', pick('every', 'Scan automatically', 'On Mondays at 12:30 pm, or when the PC is next on.', [['never','Never'],['week','Every week'],['month','Every 4 weeks']]), sw('online', 'Look up known security flaws online', 'Sends your app names and versions to nvd.nist.gov and first.org.'),
        sw('tell', 'Tell me when something needs fixing', 'One message after an automatic scan.')) +
      nvdSection() +
      sec('Making changes', sw('ask', 'Ask before every single change', 'When off, only bigger or permanent changes ask first.'), line('Back up settings before a fix', 'This can’t be turned off. It lets you undo setting changes.', '<span class="st good">✓ Always on</span>')) +
      sec('Free space', other.length ? pick('to', 'Move big items to', 'Only other drives in this PC are listed.', other.map(d => [d.id, `${d.id} ${d.label}`.trim()])) : '', pick('low', 'Warn me when the Windows drive is nearly full', 'Checked after each automatic scan.', [['10','Below 10%'],['15','Below 15%'],['20','Below 20%'],['0','Never']])) +
      sec('Sharing', sw('share', 'Show Share buttons', 'TidyShield never posts anything by itself.')) +
      sec('History', pick('keep', 'Keep history for', 'Older entries and their reports are deleted after a scan.', [['90','3 months'],['365','1 year'],['0','Always']]), line('Clear history', 'Your fixes stay in place.', `<button class="btn" data-do="clear" ${idle() && st.hist.length ? '' : 'disabled'}>Clear</button>`)) + '</div>']; },

  about(){
    const link = (n, w, k, b) => `<li class="row nocheck"><div><b>${n}</b><small>${w}</small></div><span></span><button class="btn" data-do="openset" data-id="${k}">${b}</button></li>`, text = (n, w) => `<li class="row nocheck"><div><b>${n}</b><small>${w}</small></div></li>`;
    return ['About TidyShield', `Version ${e(info.version)}. Free and open source, made by Muntasir Joarder.`, `<button class="ghost shr" data-do="openset" data-id="source">${STAR}Star on GitHub</button>`, `<div class="set">
      <section><h2>What it does</h2><p class="hint">Checks this PC for signs of a break-in, fixes weak settings, frees up space and speeds up startup. It changes nothing until you say so. It does not replace your antivirus.</p></section>
      <section><h2>Your privacy</h2><ul class="rows">${text('Everything stays on this PC', 'Your reports, history and backups are in C:\\ProgramData\\TidyShield. TidyShield has no account, no ads and no tracking.')}${text('When it goes online', 'To look for app and Windows updates. If you turn on the online look-up, it also sends your app names and versions to nvd.nist.gov and first.org. If you press Check for updates, it asks github.com for the newest version number. If you share a result, your browser opens the website you pick with the text you see. If you report a problem, it opens GitHub with the text you see.')}</ul></section>
      <section><h2>Help and updates</h2><ul class="rows"><li class="row nocheck"><div><b>Updates</b><small role="status" class="${upd.bad ? 'err' : ''}">${e(upd.text || `You have version ${info.version}. TidyShield does not update itself.`)}</small></div><span></span>${upd.newer ? `<button class="btn fill" data-do="openset" data-id="latest">Get version ${e(upd.newer)}</button>` : `<button class="btn" data-do="update" ${upd.busy ? 'disabled' : ''}>${upd.busy ? 'Checking…' : 'Check for updates'}</button>`}</li>${link('All versions', 'See what changed in each one.', 'releases', 'See versions')}${link('Report a problem', 'Opens a public page on GitHub. Don’t post your reports there: they list your PC’s weak points.', 'issues', 'Report')}${link('Source code', 'See how it works, or help improve it.', 'source', 'Open GitHub')}</ul></section>
      <section><h2>Legal</h2><ul class="rows">${text('MIT license', 'Free to use, change and share. It comes without any warranty.')}${text('Made with', 'Microsoft Edge WebView2 and Inno Setup. This product uses the NVD API but is not endorsed or certified by the NVD.')}</ul></section></div>`]; }
};
const dayLow = t => { const d = day(t); return d === 'Today' || d === 'Yesterday' ? d.toLowerCase() : d; };
const NAV = {scan:'Scan', fix:'Fix', space:'Free space', speed:'Speed up', history:'History', settings:'Settings', about:'About'};
const ICON = {
  scan:'<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>', fix:'<path d="M13.500 6.500a4 4 0 0 1 5-1l-3 3 1 2 2 .5 2-2a4.500 4.500 0 0 1-6.500 4.500L7 20.500a2.100 2.100 0 0 1-3-3l7-7a4 4 0 0 1 2.500-4z"/>',
  space:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 14h18M7 16.500h5"/>', speed:'<path d="M4 18a9 9 0 1 1 16 0"/><path d="M12 14l4-5"/>',
  history:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.500 2"/>', settings:'<path d="M4 7h9M19 7h1M4 17h1M11 17h9"/><circle cx="16" cy="7" r="2.500"/><circle cx="8" cy="17" r="2.500"/>', about:'<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 7.500v.1"/>'};

/* ---------- render */
function render(){
  const f = document.activeElement?.dataset || {}, al = !!scan && alarmOn(), gb = sum(by(i => i.kind === 'clean' && i.on && !isDone(i))), rec = by(i => i.kind === 'boot' && i.rec && !isDone(i)).length;
  const badge = {scan:al ? '!' : '', fix:fixes().filter(needs).length || '', space:gb >= .1 ? gb + ' GB' : '', speed:rec ? `${rec} app${rec > 1 ? 's' : ''}` : ''};
  $('nav').innerHTML = Object.keys(NAV).map(k => `<button data-do="go" data-id="${k}" ${k === view ? 'aria-current="page"' : ''}><svg viewBox="0 0 24 24" aria-hidden="true">${ICON[k]}</svg>${NAV[k]}<span class="n">${badge[k] || ''}</span></button>`).join('');
  $('win').classList.toggle('alarm', al && task?.what !== 'scan' && view === 'scan');
  const [h, s, a, b] = V[view](); $('band').innerHTML = `<div><h1>${h}</h1><p>${s}</p></div><div class="acts">${a}</div>`; $('sheet').innerHTML = b; shareButton(); strip();
  if (f.do && !$('dlg').open) ([...document.querySelectorAll('#win [data-do]')].find(x => x.dataset.do === f.do && x.dataset.id === f.id) || $('sheet')).focus({preventScroll:true});
}
function paint(){ document.querySelectorAll('[data-prog]').forEach(x => x.style.width = task.p + '%'); }
function strip(){ const s = $('strip'), pend = pending(), bad = sessionLog.filter(l => l.s === 'Did not work' && get(entry(l.h)?.items[l.k]?.id)?.state === 'failed').length;
  s.hidden = !cur && !sessionLog.length && !stopNote && !pend.length && !closing && !(info.net && !(scan && alarmOn())); if (s.hidden) return;
  const text = closing ? 'Finishing this one, then TidyShield closes.' : cur ? `${cur.text}${total > 1 ? ` (${doneN + 1} of ${total})` : ''}` : [stopNote || (sessionLog.length ? bad ? `Finished. ${things(bad, 'item')} did not work.` : 'Finished.' : ''), info.net ? 'The internet is disconnected.' : '', pend.length ? `Restart to finish ${things(pend.length, 'change')}.` : ''].filter(Boolean).join(' ');
  s.innerHTML = `<div class="now"><span role="status">${e(text)}</span>${cur ? `<div class="bar wait"><i></i></div>${queue.length ? '<button class="ghost" data-do="stop">Stop after this one</button>' : ''}` : (info.net ? '<button class="go" data-do="net">Reconnect</button>' : '') + (pend.length ? '<button class="go" data-do="reboot">Restart now</button>' : '')}
    ${sessionLog.length || queue.length ? `<button class="ghost" data-do="log" aria-expanded="${open}">${open ? 'Hide activity' : 'Show activity'}</button>` : ''}</div>
    ${open ? `<ul class="log">${[...queue.map(j => ({t:get(j.id).name, s:'Waiting'})), ...sessionLog].map(l => { const x = l.h && entry(l.h)?.items[l.k]; return `<li><span>${e(l.t)}</span><span>${e(x ? x.r : l.s)}</span>${x?.ok && x.undo ? `<button data-do="undo" data-id="${l.h}/${l.k}">Undo</button>` : ''}</li>`; }).join('')}</ul>` : ''}`; }

/* ---------- dialogs. Titles and notes are plain text unless built here */
let onYes;
function dialog(html, wide){ const d = $('dlg'); d.className = wide ? 'wide' : ''; d.innerHTML = html; if (!d.open) d.showModal(); }
function ask(title, list, note, yes, fn, extra = ''){ onYes = fn;
  dialog(`<h2 id="dlgh">${e(title)}</h2>${list.length ? `<ul>${list.map(i => `<li>${e(i.name)}<small>${i.sec === 'space' ? size(i.gb) : e(i.why)}</small></li>`).join('')}</ul>` : ''}<p>${e(note)}</p>${extra}<div class="dact"><button class="btn" data-do="close">Cancel</button><button class="btn fill" data-do="yes">${e(yes)}</button></div>`); }
let oops;   // what the open message is about: [what the app was doing, the error]
function tell(title, text, doing){ oops = [doing, `${title}. ${text}`]; dialog(`<h2 id="dlgh">${e(title)}</h2><p style="margin-top:10px">${e(text)}</p><div class="dact">${doing ? '<button class="btn" data-do="problem">Report this problem</button>' : ''}<button class="btn fill" data-do="close">OK</button></div>`); }
function askFix(l){ const upd = l.some(i => i.verb === 'Update'), rem = l.some(i => i.verb === 'Uninstall'), set = l.some(i => cmdOf(i) === 'Fix'), n = things(l.length, 'fix');
  ask(`Apply ${n}?`, l, `${set ? 'Your current settings are saved first, so you can undo setting changes. Windows also makes a restore point if it can. ' : ''}${upd ? 'Updates can’t be undone here, and may close the app. ' : ''}${rem ? 'Uninstalled apps can’t be put back here. Copy out anything you saved in them first. An app’s own uninstall window may open. ' : ''}`, `Apply ${n}`, () => run(l)); }
const OPEN = {encryption:'Open encryption settings', accounts:'Open account settings', security:'Open Windows Security', network:'Open network settings', update:'Open Windows Update', store:'Open Microsoft Store', signin:'Open sign-in settings'};
function steps(i){ const t = st.ticks[i.id] ||= [];
  dialog(`<h2 id="dlgh">${e(i.name)}</h2><p class="hint">${e(i.why)}</p><div class="rb">${i.now ? `<p><b>On this PC now</b> ${e(i.now)}</p>` : ''}${i.risk ? `<p class="risk"><b>Take care</b> ${e(i.risk)}</p>` : ''}
    <ol>${i.steps.map((s, n) => `<li><label><input type="checkbox" data-do="tick" data-id="${e(i.id)}" data-n="${n}" ${t[n] ? 'checked' : ''}><span>${n + 1}. ${e(s)}</span></label></li>`).join('')}</ol></div>
    <div class="dact"><button class="btn quiet" data-do="print" data-id="${e(i.id)}" style="margin-right:auto">Save steps</button>${i.open ? `<button class="btn" data-do="openset" data-id="${e(i.open)}">${OPEN[i.open]}</button>` : ''}<button class="btn fill" data-do="markdone" data-id="${e(i.id)}">Mark as done</button></div><button class="x" data-do="close" aria-label="Close, finish later">✕</button>`, true); }
// NVD's own steps: https://nvd.nist.gov/developers/request-an-api-key
const NVD_STEPS = ['Select “Open NVD’s page” below.', 'Fill in your email address. For the organisation name, your own name is fine. For the type, choose “Personal Use / Not Listed”.', 'Scroll to the end of the terms, tick “I agree to the Terms of Use”, then select Submit.', 'Open the email from NVD and select its link within 7 days. The link works only once.', 'Copy the key from that page straight away. NVD never shows it again.', 'Paste it below (Ctrl+V), then select Save key.'];
let nvdEdit = false, nvdText = '', nvdNote = '', nvdBusy = false;   // kept here, because a finished job redraws the page while someone types
function nvdSection(){ const has = info.nvd === 'app', form = nvdEdit || !info.nvd;
  return `<section id="nvd"><h2>NVD key for the online look-up</h2><p class="hint">Optional and free. NVD is the US government’s list of known security flaws. With a key, the look-up is about 10 times faster. The key is personal: don’t share it.</p>
    ${form ? `<ol class="plain">${NVD_STEPS.map(s => `<li>${e(s)}</li>`).join('')}</ol><button class="btn" data-do="openset" data-id="nvd">Open NVD’s page</button>
      <label class="why">Paste your key<input id="nvdkey" type="text" data-do="none" data-id="nvdkey" autocomplete="off" spellcheck="false" maxlength="60" placeholder="1a2b3c4d-1a2b-1a2b-1a2b-1a2b3c4d5e6f" value="${e(nvdText)}"></label><p id="nvdmsg" class="err" role="alert">${e(nvdNote)}</p>
      <div class="nvdact"><button class="btn fill" data-do="nvdsave" ${nvdBusy ? 'disabled' : ''}>${nvdBusy ? 'Checking…' : 'Save key'}</button>${info.nvd ? '<button class="btn quiet" data-do="nvdedit">Cancel</button>' : ''}</div>`
    : `<ul class="rows"><li class="row nocheck"><div><b>Your key</b><small>${has ? 'Saved on this PC, encrypted. Only this Windows account can read it.' : 'Set in Windows as NVD_API_KEY. A key you save here is used instead.'}</small></div><span class="st good">✓ ${has ? 'Saved' : 'Found'}</span><span class="ra">${has ? '<button class="btn quiet" data-do="nvdremove">Remove</button>' : ''}<button class="btn" data-do="nvdedit">Change</button></span></li></ul>`}</section>`; }
async function setNvd(text){ nvdBusy = true; nvdNote = ''; render(); const r = await host.call('nvdKey', {text}); nvdBusy = false;
  if (r.ok) { info.nvd = (await host.call('load')).nvd; nvdEdit = false; nvdText = ''; if (r.text) tell('Key saved', r.text); } else nvdNote = r.text; render(); }
const sign = s => `<small class="mono">${e(s.item)}</small><small>${e(s.detail)}</small><small>${e(s.action)}</small>`;
// files with one cause (same kind, same folder) are looked over together
function signGroups(){ const m = new Map(); flagged().forEach(s => { const k = s.group && !s.strong ? `${s.what}|${s.sev}|${s.group}` : s.fp; m.set(k, [...(m.get(k) || []), s]); }); return [...m.values()]; }
function review(){ const l = flagged(); if (!l.length) { $('dlg').close(); return; }
  dialog(`<h2 id="dlgh">Look over ${things(l.length, 'flagged item')}</h2><p class="hint">Is it software you installed, at a time you did something? Then it is probably harmless. If you don’t recognise it, don’t delete it: search for its name first.</p>
    <ul class="found long">${signGroups().map(g => { const s = g[0], one = g.length === 1; return `<li><b>${e(s.what)}${one ? '' : `: ${g.length} files in ${e(s.group)}`}</b>${g.some(x => x.sev === 'High') ? '<span class="tag urgent">Look closely</span>' : ''}${one ? sign(s) : `<details><summary>Show all ${g.length}</summary>${g.map(sign).join('')}</details>`}<div class="ra"><button class="btn" data-do="recognise" data-id="${e(s.fp)}">I recognise ${one ? 'this' : `all ${g.length}`}</button></div></li>`; }).join('')}</ul>${cleared().length ? `<p class="passed">${things(cleared().length, 'false alarm')} left out after a second check. <button class="btn quiet" data-do="cleared">See why</button></p>` : ''}
    <div class="dact"><button class="btn fill" data-do="close">Finish later</button></div>`, true); }
function saveSteps(i){ return `${i.name}\r\n\r\n${i.why}\r\n${i.risk ? `Take care: ${i.risk}\r\n` : ''}\r\n${i.steps.map((s, n) => `${n + 1}. ${s}`).join('\r\n')}\r\n`; }
function exportText(){
  const o = ['TidyShield history', 'This lists weak spots on this PC. Only share it with someone you trust.', ''];
  if (scan && alarmOn()) o.push('SIGNS OF A BREAK-IN', ...strong().map(s => `- ${s.what}: ${s.item}\r\n  ${s.detail}`), '');
  st.hist.forEach(h => { o.push(`${new Date(h.t).toLocaleString('en-AU')}  ${NAV[h.sec]}`); if (h.sec === 'scan') o.push(h.stopped ? '  Stopped' : `  ${h.found} to do${h.alarm ? '. Signs of a break-in: ' + h.alarm.join('; ') : ''}`, ...(h.fresh || []).map(x => `  new: ${x}`), ...(h.gone || []).map(x => `  solved: ${x}`)); else o.push(...h.items.map(x => `  ${x.name}: ${x.r}${x.why ? ` (${x.why})` : ''}`)); });
  return o.join('\r\n'); }

/* ---------- sharing: only results the app confirmed, only totals, and only when someone presses the button */
const LINK = 'https://github.com/muntasirjoarder/tidyshield', openedAt = new Date().toISOString(), whole = n => n >= 10 ? Math.floor(n) : n;
function shareable(v){
  if (!st.set.share || !idle() || scan && alarmOn() && v !== 'about') return null;
  if (v === 'about') return {button:'Tell a friend', kind:'fix', count:22, big:'Tidy up', line:'and check your Windows PC in plain English', text:'I use this free app to check my Windows PC, clean it up and speed up startup. It explains everything in plain English. Windows 10 and 11 only. It’s new, so Windows may warn you. The page explains why.'};
  const good = (sec, all) => st.hist.filter(h => h.sec === sec && h.items && (all || h.t > openedAt)).flatMap(h => h.items).filter(x => x.ok && x.id);
  const gbOf = all => sum(good('space', all).filter(x => !x.r.startsWith('Moved'))), count = l => new Set(l.map(x => x.id)).size;   // a moved file still fills this PC
  if (v === 'space') { const n = whole(gbOf()); return n < 1 ? null : {button:`Share ${n} GB freed`, kind:'space', big:`${n} GB`, line:'freed on my Windows PC', text:`Just got ${n} GB back on my Windows PC with TidyShield. It’s free, with no ads and no account.`}; }
  if (v === 'fix') { const n = count(good('fix').filter(x => !x.id.includes(':')));   // app updates, uninstalls and steps done by hand are not security issues the app fixed
    return n < 3 ? null : {button:`Share ${n} fixes`, kind:'fix', count:n, big:`${n}`, line:'security issues fixed on my Windows PC', text:`I just fixed ${n} security issues on my Windows PC with TidyShield. It explains each one in plain English, and it’s free.`}; }
  if (v === 'speed') { const n = by(i => i.kind === 'boot' && isDone(i) && st.done[i.id]?.off && st.done[i.id].t > openedAt).length;
    return n < 3 ? null : {button:'Share this', kind:'speed', big:`${n} apps`, line:'stopped from opening when my Windows PC starts', text:`I stopped ${n} apps from opening every time my Windows PC starts. TidyShield showed me which ones. Free and open source.`}; }
  if (v === 'history') { const gb = whole(gbOf(true)), n = count(good('fix', true).filter(x => !x.id.startsWith('manual:'))), G = gb >= 1, N = n >= 3; if (!G && !N) return null;
    return {button:'Share my total', kind:G ? 'space' : 'fix', count:n, big:G ? `${gb} GB` : `${n} things`, line:`${G ? N ? `freed and ${n} things fixed` : 'freed' : 'fixed'} on my Windows PC`, text:`So far TidyShield has ${[N && `fixed ${n} things`, G && `freed ${gb} GB`].filter(Boolean).join(' and ')} on my Windows PC. Free and open source.`}; }
  return null; }
const STAR = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5l2.600 5.300 5.900.900-4.300 4.100 1 5.800-5.200-2.700-5.200 2.700 1-5.800-4.300-4.100 5.900-.900z"/></svg>';   // opens the project page: only the person, signed in there, can give the star
const SHARE_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V4M8 8l4-4 4 4M5 13v6h14v-6"/></svg>';
function shareButton(){ const p = shareable(view); if (!p) return;
  const acts = document.querySelector('#band .acts'), main = acts.querySelector('.big'), b = document.createElement('button');
  b.className = `${main && !main.disabled ? 'ghost' : 'big'} shr`; b.dataset.do = 'share'; b.dataset.id = view; b.innerHTML = SHARE_ICON + e(p.button);
  if (!main) acts.prepend(b); else if (main.disabled) main.replaceWith(b); else acts.append(b); }
function drawCard(p){ const c = $('pic').getContext('2d'), H = 'Bahnschrift, "Segoe UI", sans-serif', B = '"Segoe UI", sans-serif';
  const text = (t, x, y, color, font) => { c.fillStyle = color; c.font = font; c.fillText(t, x, y); }, bar = (x, y, w, h, color) => { c.fillStyle = color; c.fillRect(x, y, w, h); };
  bar(0, 0, 1080, 1080, '#0d4451'); text('TidyShield', 80, 130, '#fff', `600 50px ${H}`);
  if (p.kind === 'space') [[80, 324, '#257de0'], [410, 144, '#f47230'], [560, 84, '#00b894'], [650, 344, '#ffcf4a']].forEach(s => bar(s[0], 230, s[1], 96, s[2]));
  else if (p.kind === 'speed') [240, 640, 420].forEach((w, i) => bar(80, 220 + i * 42, w, 28, i ? '#2b6472' : '#ffcf4a'));
  else for (let i = 0; i < Math.min(p.count, 22); i++) { const x = 80 + i % 11 * 84, y = 215 + Math.floor(i / 11) * 84; c.fillStyle = '#d3e9dc'; c.beginPath(); c.roundRect(x, y, 70, 70, 12); c.fill();
    c.strokeStyle = '#14733f'; c.lineWidth = 8; c.lineCap = 'round'; c.beginPath(); c.moveTo(x + 20, y + 37); c.lineTo(x + 31, y + 48); c.lineTo(x + 51, y + 24); c.stroke(); }
  let size = 250; do c.font = `400 ${size}px ${H}`; while (c.measureText(p.big).width > 920 && (size -= 10)); text(p.big, 72, 610, '#ffcf4a', c.font);
  c.font = `400 58px ${B}`; const lines = ['']; p.line.split(' ').forEach(w => { const t = `${lines.at(-1)} ${w}`.trim(); if (c.measureText(t).width > 920) lines.push(w); else lines[lines.length - 1] = t; });
  lines.forEach((l, i) => text(l, 80, 742 + i * 74, '#fff', `400 58px ${B}`));
  bar(0, 880, 1080, 200, '#083641'); text('Free and open source. Windows 10 and 11.', 80, 960, '#fff', `600 38px ${B}`); text(LINK.slice(8), 80, 1018, '#c3d9dd', `400 36px ${B}`); }
const SITES = {whatsapp:'WhatsApp', facebook:'Facebook', x:'X', reddit:'Reddit'};
function share(v){ const p = shareable(v); if (!p) return;
  dialog(`<h2 id="dlgh">${v === 'about' ? 'Tell a friend' : 'Share your result'}</h2><button class="x" data-do="close">Close</button><div class="share"><div><canvas id="pic" width="1080" height="1080" role="img" aria-label="${e(`Picture to share: ${p.big} ${p.line}`)}"></canvas><p class="hint">Websites only get the text. To add this picture, save it and attach it to your post.</p></div>
    <div><label for="post">Your post</label><textarea id="post" maxlength="500">${e(p.text)}\n${LINK}</textarea>
    <h3>Post it on</h3><div class="to">${Object.keys(SITES).map(k => `<button class="btn" data-do="shareto" data-id="${k}">${SITES[k]}</button>`).join('')}</div>
    <h3>Or use it anywhere, like Instagram or TikTok</h3><div class="to"><button class="btn" data-do="copypost">Copy text</button><button class="btn" data-do="savepic">Save picture</button></div>
    <p id="said" class="said" role="status"></p></div></div><p class="passed">Only what you see here is shared, and nothing is posted until you press Post on the website. Your PC’s name, your apps and anything still to fix are left out.</p><div class="dact"><button class="btn quiet shr" data-do="openset" data-id="source">${STAR}Star on GitHub</button></div>`, true); drawCard(p); }
async function shareVia(cmd, args, done){ const r = await host.call(cmd, args), s = $('said'); if (!s) return; s.className = `said ${r.ok ? 'good' : 'bad'}`; s.textContent = r.ok ? done : r.text; }

/* ---------- problem reports: the person sees, edits and posts the exact text */
async function problem(doing, text){ const r = await host.call('describe', {text:`${doing}: did not work\n\nWhat went wrong:\n${text.slice(0, 600)}`});
  dialog(`<h2 id="dlgh">Report this problem</h2><p class="hint">This opens GitHub in your browser with the text below. You need a free GitHub account, and nothing is posted until you press Create there.</p>
    <div class="share one"><div><label for="post">Your report</label><textarea id="post">${e(r.text)}\n\nWhat I was doing:\n</textarea></div></div>
    <p class="passed">Anyone can read reports on GitHub. Your name and PC name were taken out where TidyShield found them. Please check the text, and remove anything private.</p><p id="said" class="said" role="status"></p>
    <div class="dact"><button class="btn" data-do="close">Cancel</button><button class="btn" data-do="copypost">Copy text</button><button class="btn fill" data-do="sendissue">Open on GitHub</button></div>`, true); }

/* ---------- new versions: asked only when someone presses the button */
let upd = {};
async function checkUpdate(){ upd = {busy:true}; render(); const r = await host.call('checkUpdate');
  upd = !r.ok ? {bad:true, text:r.text} : r.newer ? {newer:r.text, text:`Version ${r.text} is out. You have ${info.version}. Download it, then run it to update. Your history and settings stay.`} : {text:`You have the newest version, ${info.version}.`}; render(); }

/* ---------- clicks */
function show(v){ view = v; render(); $('sheet').scrollTop = 0; if ((v === 'space' && !space || v === 'speed' && !speed) && idle()) measure(v); }
const ACT = {
  go:show, area:i => { area = i; render(); }, drive:i => { drive = i; render(); }, measure:i => measure(i), rescan:() => measure('scan'),
  stopscan:() => { if (task) { task.stopped = true; task.text = 'Stopping'; render(); host.call('cancelScan'); } },
  pick:(id, el) => { const i = get(id); i.on = el.checked; el.checked ? (picks.add(id), unsel.delete(id)) : (picks.delete(id), unsel.add(id)); render(); },
  online:(i, el) => { st.set.online = el.checked; save(); }, sw:(i, el) => { st.set[i] = el.checked; save(); render(); },
  one:id => { const x = get(id), go = () => run([x]); if (x.kind === 'choice') return askFix([x]);
    if (id === 'space:RecycleBin') return ask('Empty the Recycle Bin?', [], 'Everything in it is deleted for good. This cannot be undone.', 'Empty Recycle Bin', go);
    if (x.kind === 'move') return ask(`Move to ${target()}?`, [x], 'Close the programs that use these files first. Restart them afterwards, so they look in the new place. TidyShield can’t undo this.', 'Move', go);
    if (!st.set.ask) return go(); x.sec === 'fix' ? askFix([x]) : ask(`${x.verb}: ${x.name}?`, [], x.kind === 'clean' ? 'These files are deleted for good.' : 'You can turn it back on here.', x.verb, go); },
  all:() => askFix(auto()), picked:() => askFix(picked()),
  clean:() => { const l = by(i => i.kind === 'clean' && i.on && todo(i)), n = sum(l); ask(n >= .1 ? `Free up ${n} GB?` : `Clean ${things(l.length, 'item')}?`, l, 'These files are deleted for good. Windows and your apps make new ones when they need them.' + (l.some(i => i.id === 'space:RecycleBin') ? ' Your Recycle Bin is included.' : ''), 'Clean', () => run(l)); },
  boot:() => { const l = by(i => i.kind === 'boot' && i.rec && todo(i)), n = things(l.length, 'app'); ask(`Turn off ${n} at startup?`, l, 'They stay installed and open normally when you click them. You can turn them back on here.', `Turn off ${n}`, () => run(l)); },
  starton:id => { const x = get(id); single(`Turning on: ${x.name}`, 'StartOn', {id}, () => { st.done[id] = {t:new Date().toISOString(), name:x.name, off:false, restart:true}; record({sec:'speed', title:`${x.name} starts with Windows again`, items:[{name:x.name, r:'Turned on'}]}); build(); }); },
  undo:i => { const [h, k] = i.split('/').map(Number); undo(h, k); }, stop:() => clearQueue('Stopped. The rest were not changed.'), log:() => { open = !open; strip(); $('strip').querySelector('[data-do=log]')?.focus(); },
  steps:i => steps(get(i)), tick:(i, el) => { st.ticks[i][el.dataset.n] = el.checked; save(); render(); }, review,
  cleared:() => dialog(`<h2 id="dlgh">${things(cleared().length, 'false alarm')} left out</h2><p class="hint">These looked suspicious at first. A second check found a harmless reason.</p><ul class="found long">${cleared().map(s => `<li><b>${e(s.what)}</b><small class="mono">${e(s.item)}</small><small>✓ ${e(s.ok)}</small></li>`).join('')}</ul><div class="dact"><button class="btn fill" data-do="close">Close</button></div>`, true),
  recognise:fp => { const g = signGroups().find(l => l[0].fp === fp); g.forEach(s => st.known[s.fp] = s.item); record({sec:'fix', title:`${things(g.length, 'flagged item')} recognised`, items:g.map(s => ({name:`${s.what}: ${s.item}`, r:'You recognised this'}))}); build(); save(); render(); review(); },
  markdone:id => { const x = get(id); st.done[id] = {t:new Date().toISOString(), word:'Done', name:x.name}; record({sec:'fix', items:[{id, name:x.name, r:'Done by you', ok:true, undo:true}]}); build(); save(); $('dlg').close(); render(); },
  print:async id => { const i = get(id), r = await host.call('saveFile', {name:'TidyShield steps.txt', text:saveSteps(i)}); if (!r.ok && r.text) tell('The file could not be saved', r.text); },
  export:async () => { const r = await host.call('saveFile', {name:'TidyShield history.txt', text:exportText()}); if (!r.ok && r.text) tell('The file could not be saved', r.text); },
  nvdremove:() => ask('Remove your NVD key?', [], 'The online look-up still works, but takes longer. NVD can’t show you the same key again.', 'Remove key', () => setNvd('')),
  nvdedit:() => { nvdEdit = !nvdEdit; nvdText = nvdNote = ''; render(); }, nvdsave:() => { if (nvdText.trim()) return setNvd(nvdText.trim()); nvdNote = 'Paste your key first.'; render(); $('nvdkey').focus(); },
  openset:k => host.call('open', {key:k}), reveal:i => host.call('reveal', {path:space.big[i].path}), report:async f => { const r = await host.call('report', {file:f}); if (!r.ok) tell('The report is gone', r.text); },
  ignore:id => { const x = get(id); ask(`Ignore “${x.name}”?`, [], `${x.level === 'urgent' ? 'This is one of the biggest risks on this PC. ' : ''}It won’t be counted or shown as a warning any more. You can bring it back at any time.`, 'Ignore', () => { st.ignored[id] = $('reason').value; delete errs[id]; record({sec:'fix', title:'1 item ignored', items:[{name:x.name, r:'Ignored', note:st.ignored[id]}]}); build(); save(); render(); },
    '<label class="why">Why?<select id="reason"><option>I need it the way it is</option><option>It doesn’t apply to me</option><option>I protect against this another way</option></select></label>'); },
  unignore:id => { const x = get(id); delete st.ignored[id]; record({sec:'fix', title:'1 item no longer ignored', items:[{name:x.name, r:'Back on the list'}]}); build(); save(); render(); },
  reboot:() => { const l = pending(); ask('Restart your PC?', [], `This finishes ${things(l.length, 'change')}: ${l.join(', ')}. Save your work and close your apps first.`, 'Restart now', () => { did('PC restarted'); single('Restarting', 'Restart', {}, () => { stopNote = 'Restarting…'; }); }); },
  net:() => { const off = !info.net, go = () => single(off ? 'Disconnecting' : 'Reconnecting', 'Net', {off}, () => { info.net = off; did(off ? 'Internet disconnected' : 'Internet reconnected'); });
    off ? ask('Disconnect from the internet?', [], 'Turns off every network connection on this PC, including Wi-Fi and VPNs. They stay off until you choose Reconnect here, even after a restart.', 'Disconnect', go) : go(); },
  block:fp => { const s = scan.signs.find(x => x.fp === fp); ask('Block this program?', [], `${s.path} is stopped and locked away. You can undo this.`, 'Block it', () => single('Blocking', 'Block', {id:fp}, () => { st.blocked[fp] = new Date().toISOString(); did(`Blocked ${s.path.split('\\').pop()}`); build(); })); },
  unblock:fp => single('Unblocking', 'Unblock', {id:fp}, () => { delete st.blocked[fp]; did('Unblocked a program'); build(); }),
  known:fp => { const s = scan.signs.find(x => x.fp === fp); ask('Are you sure this was you?', [], `${s.what}: ${s.item}. Only say yes if you remember doing or installing this yourself.`, 'Yes, this was me', () => { st.known[fp] = s.item; did(`Marked as yours: ${s.item}`); build(); render(); }); },
  pw:() => { st.alarm.pw = !st.alarm.pw; save(); render(); },
  deep:() => ask('Restart and run a deep virus scan?', [], 'Save your work first. The PC restarts, scans for about 15 minutes, then opens Windows again.', 'Restart and scan', () => single('Starting the deep scan', 'DeepScan', {}, () => { st.alarm.deep = true; did('Deep virus scan started'); })),
  clear:() => ask('Clear all history?', [], 'The list and its reports are deleted, and past changes can no longer be undone from here. Your fixes stay in place.', 'Clear history', async () => { st.hist = []; sessionLog = []; save(); render(); const r = await engine('Prune', {days:0}); if (!r.ok) tell('The reports could not be deleted', r.text); }),
  update:checkUpdate, share, shareto:k => $('post').value.trim() ? shareVia('share', {site:k, text:$('post').value}, k === 'facebook' ? 'Facebook opens with the link. Your text is copied, so press Ctrl+V there to paste it.' : `${SITES[k]} opens in your browser with your text and link.`) : $('post').focus(),
  copypost:() => $('post').value.trim() ? shareVia('copy', {text:$('post').value}, 'Text copied. Now paste it where you want it.') : $('post').focus(),
  savepic:() => shareVia('savePicture', {png:$('pic').toDataURL('image/png').split(',')[1]}, 'Picture saved.'),
  problem:id => { const x = id && get(id); x ? problem(`${DOING(x)}: ${x.name}`, x.err) : problem(...oops); }, sendissue:() => shareVia('issue', {text:$('post').value}, 'Opened in your browser. Press Create there to post it.'),
  close:() => $('dlg').close(), yes:() => { const f = onYes; onYes = null; $('dlg').close(); if (f) f(); },
};
document.addEventListener('click', ev => { const b = ev.target.closest('[data-do]'); if (b && !b.disabled) ACT[b.dataset.do]?.(b.dataset.id, b); });
document.addEventListener('change', async ev => { const k = ev.target.dataset.set, v = ev.target.value; if (!k) return;
  if (k === 'every') { if (!idle()) { render(); return tell('One moment', 'Wait until the current job has finished.'); }
    const r = await engine('Schedule', {every:v}); if (r.ok) info.every = v; else tell('The schedule was not changed', r.text, 'Changing the scan schedule'); return render(); }
  st.set[k] = v; save(); render(); });
document.addEventListener('input', ev => { if (ev.target.id === 'nvdkey') nvdText = ev.target.value; });
window.addEventListener('contextmenu', ev => ev.preventDefault());

(async () => {
  const d = await host.call('load'), s = d.state || {};
  st = {hist:[], uid:0, done:{}, ignored:{}, ticks:{}, known:{}, blocked:{}, alarm:{}, ...s, set:{...SETTINGS, ...s.set}};
  // an app closed in the middle of a list left items waiting: they were never changed
  st.hist.forEach(h => h.items?.forEach(x => { if (x.r === 'Waiting') x.r = 'Not changed'; }));
  if (+st.set.keep) { const cut = Date.now() - st.set.keep * 864e5; st.hist = st.hist.filter(h => new Date(h.t) > cut); }
  scan = d.scan; space = d.space; speed = d.speed; info = d; build(); recordScan(); save(); render();
})();
