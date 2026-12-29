'use strict';
// Pretend PC for testing the screens in a browser: demo.html, or demo.html?new, ?alarm, ?fail, ?update. Not part of the installed app.
(() => {
  const on = k => new URLSearchParams(location.search).has(k), ago = d => new Date(Date.now() - d * 864e5).toISOString();
  const fix = (id, kind, area, name, why, level = '', x = {}) => ({id, sec:'fix', kind, area, name, why, level, verb:'Fix', undo:kind !== 'update', ...x});
  const man = (key, area, name, why, level, open = '', risk = '') => fix('manual:' + key, 'manual', area, name, why, level, {now:'Off', cant:'It is in the BIOS.', steps:['Open the settings page.', 'Turn it on.', 'Restart when asked.'], open, risk});
  const scan = {time:ago(on('new') ? 0 : .1), online:false, report:'AttackSurface-DEMO-2026-01-01_10-00.html', pc:{facts:['Windows 11 Home 25H2', 'Laptop', 'Antivirus: Demo <b>AV</b>'], notes:['This is a laptop, so encrypting the drive matters more: it can be lost or stolen.']}, items:[
    fix('RdpOff', 'choice', 'net', 'Turn off Remote Desktop', 'You will not be able to connect to this PC from another one.', 'urgent', {verb:'Turn off'}),
    fix('Llmnr', 'setting', 'net', 'Turn off an old way of finding other PCs', 'Attackers on the same network can use it to steal passwords.'),
    fix('AutoRun', 'setting', 'win', 'Stop USB sticks from opening by themselves', 'Blocks a common way for malware to start.'),
    fix('update:Demo.App', 'update', 'app', 'Demo app', 'Version 1.0 to 1.2.', '', {verb:'Update'}),
    fix('update:Demo.Bad', 'update', 'app', 'Bad name <img src=x onerror="window.PWNED=1">', 'Version 1.0 to 2.0.', '', {verb:'Update'}),
    fix('MicrosoftUpdates', 'setting', 'app', 'Get updates for other Microsoft products', 'Updates Office too.', '', {steps:['Open Windows Update.', 'Turn it on.'], restart:true}),
    fix('UacAlwaysNotify', 'choice', 'win', 'Always ask before apps make changes', 'You will see more permission prompts.', '', {verb:'Turn on'}),
    fix('uninstall:Old App', 'choice', 'app', 'Old App', 'No run recorded since 2025-01-01.', 'optional', {verb:'Uninstall', undo:false}),
    man('Drive encryption', 'win', 'Encrypt your drive', 'Keeps your files private if the PC is stolen.', 'urgent', 'encryption', 'Save the recovery key before you start.'),
    man('Hello', 'acc', 'Use a standard account day to day', 'Malware can do less when you are not an administrator.', '', 'accounts')],
    signs:[{fp:'a1', sev:'Medium', tactic:'Execution', what:'Program ran from a temp folder', item:'C:\\Temp\\<b>setup</b>.exe', detail:'Unsigned program.', action:'Check that you know it.', strong:false, path:'C:\\Temp\\setup.exe', canBlock:true},
      ...[1, 2, 3].map(n => ({fp:'g' + n, sev:'Medium', tactic:'Execution', what:'User execution', item:`C:\\Temp\\tool\\f${n}.js`, detail:'unsigned', action:'Look it up.', strong:false, group:'Temp\\tool', path:'', canBlock:false})),
      {fp:'c1', sev:'High', tactic:'Execution', what:'Suspicious process', item:'Notepad.exe', detail:'Long text', action:'', strong:false, ok:'The real Windows Notepad.', path:'', canBlock:false},
      {fp:'a2', sev:'High', tactic:'Execution', what:'Encoded command', item:'powershell -enc AAAA', detail:'Hidden command line.', action:'Check what ran it.', strong:false, path:'', canBlock:false},
      ...(on('alarm') ? [{fp:'s1', sev:'High', tactic:'Persistence', what:'Winlogon changed', item:'C:\\Users\\Public\\svch0st.exe', detail:'Starts before you sign in.', action:'Block it, then scan again.', strong:true, path:'C:\\Users\\Public\\svch0st.exe', canBlock:true}] : [])],
    ok:{intr:[], win:['LSA protection', 'SmartScreen'], acc:['Guest account disabled'], app:['Git', 'Python'], net:['Firewall (Public)'], brow:['Brave']},
    tactics:[['Initial Access', 'Risky downloads and Office macros'], ['Execution', 'Programs and scripts that ran'], ['Persistence', 'Things that start by themselves'], ['Impact', 'Ransomware and coin miners']].map(x => ({id:x[0], name:x[1]}))};
  const sp = (id, kind, name, gb, sel = true) => ({id:'space:' + id, sec:'space', kind, name, why:'Older than 2 days.', gb, verb:kind === 'move' ? 'Move' : 'Clean', undo:false, sel});
  const space = {time:ago(.1), sys:'C:', items:[sp('UserTemp', 'clean', 'Your temporary files', 6.4), sp('RecycleBin', 'clean', 'Recycle Bin', 2.1, false), sp('ComponentStore', 'clean', 'Old Windows components', null, false), sp('ollama', 'move', 'Downloaded AI models', 31.5)],
    drives:[{id:'C:', label:'', size:222.6, free:24.1, files:61}, {id:'E:', label:'Data', size:931.5, free:829.7, files:1.4}], big:[{name:'holiday.mp4', path:'C:\\Users\\me\\Videos\\holiday.mp4', folder:'Videos', gb:4.2}]};
  const bt = (n, name, s, rec, keep = false, isOn = true) => ({id:'boot:' + n, sec:'speed', kind:'boot', name, why:'Demo Ltd', on:isOn, keep, rec, s, times:s ? 3 : 0, undo:true, verb:'Turn off'});
  const speed = {time:ago(.1), boots:[105, 98, 133, 107].map((s, i) => ({s, time:ago(i + 1)})), items:[bt(1, 'Steam', 14.2, true), bt(2, 'Slack', 6.1, true), bt(3, 'Antivirus', null, false, true), bt(4, 'Proton VPN', null, false), bt(5, 'Teams', null, true, false, false)],
    health:[{name:'Disk: Demo SSD', ok:true, text:'No problems reported. 37 \u00b0C.'}, {name:'Unexpected shutdowns', ok:false, text:'6 in the last 30 days.'}]};
  const D = {state:null, scan, space, speed, every:'never', net:false, version:'1.3.1', nvd:'', boot:ago(1)};
  if (on('new')) D.scan = D.space = D.speed = null;
  const log = window.DEMO_LOG = []; let live = 0, cancel = false;
  const pause = ms => new Promise(r => setTimeout(r, ms));
  window.TIDYSHIELD_HOST = {async call(cmd, a = {}, progress) {
    log.push([cmd, a.name, a.args]);
    if (cmd === 'load') return structuredClone(D);
    if (cmd === 'save') { D.state = JSON.parse(a.text); return {ok:true}; }
    if (cmd === 'cancelScan') { cancel = true; return {ok:true}; }
    if (cmd === 'nvdKey') { if (a.text === 'bad') return {ok:false, text:'NVD does not accept <b>this</b> key.'}; D.nvd = a.text ? 'app' : ''; return {ok:true, text:''}; }
    if (cmd === 'checkUpdate') { await pause(300); return on('fail') ? {ok:false, text:'GitHub could not be reached.'} : {ok:true, text:on('update') ? '9.0.0' : D.version, newer:on('update')}; }
    if (cmd === 'describe') return {ok:true, text:`${a.text}\n\nTidyShield ${D.version}, Windows build 26200 (25H2), en-AU`};
    if (cmd !== 'engine') return {ok:true, text:''};
    if (live) return {ok:false, text:'OVERLAP'};   // the screens must never ask for two at once
    live++; cancel = false;
    try {
      const n = a.name;
      for (let p = 0; p < 4 && !cancel; p++) { progress?.({p:p * 25, text:'Checking step ' + (p + 1)}); await pause(60); }
      if (cancel) return {ok:false, text:'Stopped'};
      if (n === 'Scan') D.scan = {...scan, time:new Date().toISOString(), items:scan.items.slice(1)};
      if (n === 'Space') D.space = {...space, time:new Date().toISOString()};
      if (n === 'Speed') D.speed = {...speed, time:new Date().toISOString()};
      if (n === 'Backup' && on('fail')) return {ok:false, text:'No restore point.'};
      if (n === 'Fix' && a.args.id === 'MicrosoftUpdates') return {ok:false, text:'The change did not stay.'};
      if (n === 'Update' && a.args.id === 'update:Demo.Bad') return {ok:false, text:'Close the app <i>first</i>.'};
      return n === 'Clean' ? {ok:true, gb:5.9, free:30} : {ok:true};
    } finally { live--; }
  }};
})();
