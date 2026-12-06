/* The capability exists only in the URL fragment, an input field, or volatile memory.
   Only a nonextractable, decrypt-only CryptoKey is eligible for explicit retention. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const uiHash = document.querySelector('meta[name="reader-interface"]').content;
  const base = new URL('./', location.href);
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  const decoder = new TextDecoder('utf-8', {fatal:true});
  const encoder = new TextEncoder();
  const allowedViews = new Set(['rehoboam','atlas','logos','api','morning','activity','live','brains','protocol']);
  let dbPromise, sessionKey, snapshot, generation = 0, refreshing = false, remembered = false;
  let deviceChannel;
  try { deviceChannel = new BroadcastChannel('atlas-reader-device'); } catch {}
  deviceChannel?.addEventListener('message', e => { if(e.data === 'forgotten') location.reload(); });
  if (standalone) {
    $('gate-guide').textContent = 'If this icon opens locked, paste your original private link here once. After it opens, choose Remember this device.';
    $('install-help').hidden = true;
    $('device-install').hidden = true;
  }
  if ('serviceWorker' in navigator) {
    const workers = navigator.serviceWorker;
    const registration = workers.register(new URL('sw.js', base), {scope:base.pathname, updateViaCache:'none'}).catch(()=>null);
    const edition = document.querySelector('meta[name="reader-edition"]').content;
    let applyUntil = 0, lastCheck = 0;
    const askEdition = () => workers.controller?.postMessage('atlas-edition?');
    async function onReturn() {
      if (document.hidden || !navigator.onLine || !remembered || !sessionKey) return;
      applyUntil = Date.now()+30000;
      askEdition();
      const reg = await registration;
      if (reg && Date.now()-lastCheck > 60000) {
        lastCheck = Date.now();
        reg.update().catch(()=>{});
      }
    }
    // A return from the app switcher need not navigate. Check for a verified edition
    // then, but never reload over someone's next tap, an open dialog or a temporary unlock.
    const leaveAlone = () => { applyUntil = 0; };
    for (const event of ['pointerdown','keydown','wheel']) {
      addEventListener(event,leaveAlone,{capture:true,passive:true});
    }
    document.addEventListener('visibilitychange',()=>document.hidden ? leaveAlone() : onReturn());
    addEventListener('pageshow',e=>{if(e.persisted)onReturn();});
    workers.addEventListener('controllerchange',()=>{if(applyUntil>Date.now())askEdition();});
    workers.addEventListener('message',e=>{
      const next = e.data?.atlasEdition;
      if (e.source!==workers.controller || typeof next!=='string' || !/^[0-9a-f]{24}$/.test(next)
        || next===edition || document.hidden || !remembered || !sessionKey || applyUntil<Date.now()
        || document.querySelector('dialog[open]') || !$('console-host')) return;
      // A CDN edge can still serve the previous shell briefly. At most one retry
      // per edition per minute; neither the routing fragment nor the unlock is stored here.
      try {
        const marker = 'atlas-last-upgrade';
        const [previous, at] = (sessionStorage.getItem(marker) || '').split(':');
        if (previous===next && Date.now()-Number(at)<60000) return;
        sessionStorage.setItem(marker,next+':'+Date.now());
      } catch { return; }
      leaveAlone();
      location.reload();
    });
  }

  function openDb() {
    if (!dbPromise) dbPromise = new Promise((resolve,reject) => {
      const request = indexedDB.open('atlas-reader-device-v1', 1);
      request.onupgradeneeded = () => request.result.createObjectStore('vault');
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(Error('Storage blocked'));
      request.onsuccess = () => {
        request.result.onversionchange = () => { request.result.close(); dbPromise = null; };
        resolve(request.result);
      };
    }).catch(error => { dbPromise = null; throw error; });
    return dbPromise;
  }
  async function storage(mode, action) {
    const db = await openDb();
    return new Promise((resolve,reject) => {
      const tx = db.transaction('vault',mode);
      const request = action(tx.objectStore('vault'));
      tx.oncomplete = () => resolve(request?.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || Error('Storage interrupted'));
    });
  }
  function validKey(key) {
    return key instanceof CryptoKey && key.type === 'secret' && !key.extractable &&
      key.algorithm.name === 'AES-GCM' && key.algorithm.length === 256 &&
      key.usages.length === 1 && key.usages[0] === 'decrypt';
  }
  function fromBase64(text) {
    return Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
  }
  function takeFragment() {
    const fragment = new URLSearchParams(location.hash.slice(1));
    if (!fragment.has('k')) return null;
    const secret = fragment.get('k');
    const target = fragment.get('view');
    history.replaceState(null,'',base.pathname + (allowedViews.has(target) ? '#'+target : standalone ? '#morning' : '#rehoboam'));
    return secret;
  }
  function fromInput(text) {
    const trimmed = String(text || '').trim();
    if (/^[A-Za-z0-9_-]{43}$/.test(trimmed)) return trimmed;
    const frag = trimmed.startsWith('#') ? trimmed : new URL(trimmed).hash;
    return new URLSearchParams(frag.slice(1)).get('k') || '';
  }
  async function importCapability(text) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw Error('Invalid private link');
    const raw = fromBase64(text);
    try { return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']); }
    finally { raw.fill(0); }
  }
  async function bytes(name) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(new URL(name,base), {method:'GET',credentials:'omit',referrerPolicy:'no-referrer',
        cache:'no-store',redirect:'error',signal:controller.signal});
      if (!response.ok) throw Error('Unavailable');
      const data = await response.arrayBuffer();
      if (data.byteLength < 29 || data.byteLength > 8 * 1024 * 1024) throw Error('Invalid size');
      return data;
    } finally { clearTimeout(timer); }
  }
  async function openJson(sealed, key, label) {
    const data = new Uint8Array(sealed);
    const zipped = await crypto.subtle.decrypt({name:'AES-GCM',iv:data.subarray(0,12),
      additionalData:encoder.encode('atlas-phone/'+label+'/v1')},key,data.subarray(12));
    const stream = new Blob([zipped]).stream().pipeThrough(new DecompressionStream('gzip'));
    return JSON.parse(decoder.decode(await new Response(stream).arrayBuffer()));
  }
  async function loadUI(key) {
    const sealed = await bytes('ui.bin?v='+uiHash);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',sealed));
    if (Array.from(digest,x=>x.toString(16).padStart(2,'0')).join('') !== uiHash) throw Error('Interface update incomplete');
    const ui = await openJson(sealed,key,'ui');
    if (ui.version !== 1 || !Array.isArray(ui.scripts) || !ui.body || !ui.style) throw Error('Interface invalid');
    return ui;
  }
  async function openState(sealed, key) {
    const data = await openJson(sealed,key,'state');
    const at = Date.parse(data?.generatedAt);
    if (!Number.isFinite(at) || data.phoneProjection !== true || !data.periods ||
        !Array.isArray(data.brains) || !Array.isArray(data.lanes) || !Array.isArray(data.events) ||
        !Array.isArray(data.workers) || Object.keys(data.subscription || {}).length ||
        data.workers.some(worker => Object.hasOwn(worker,'reported_tokens'))) throw Error('Invalid evidence');
    return {data,at};
  }
  async function previousState(key) {
    const saved = await storage('readonly', s=>s.get('state'));
    if (!saved) return null;
    return openState(saved.sealed,key);
  }
  async function saveState(sealed, at) {
    // Read/compare/write in one transaction: a slower tab cannot roll back a newer good copy.
    await storage('readwrite', store => {
      const read = store.get('state');
      read.onsuccess = () => { if (!read.result || read.result.at <= at) store.put({sealed,at},'state'); };
      return read;
    });
  }
  async function loadEvidence(key) {
    const cached = previousState(key).catch(()=>null);
    let fresh, sealed;
    try { sealed = await bytes('state.bin'); fresh = await openState(sealed,key); } catch {}
    const previous = await cached;
    const inMemory = key === sessionKey && snapshot ? {data:snapshot.data,at:Date.parse(snapshot.data.generatedAt)} : null;
    const lastGood = !previous || (inMemory && inMemory.at >= previous.at) ? inMemory : previous;
    const useNew = fresh && (!lastGood || fresh.at >= lastGood.at);
    const selected = useNew ? fresh : lastGood;
    if (!selected) throw Error('No authenticated evidence');
    let storageError = false;
    if (useNew) {
      try { await saveState(sealed, fresh.at); } catch { storageError = true; }
    }
    const checkedAt = new Date().toISOString();
    return {data:selected.data,source:useNew ? 'network':'cached',checkedAt,storageError,
      stale:Date.now()-selected.at > 26*60*60*1000 || selected.at-Date.now() > 5*60*1000};
  }


  // The observation channel has its own collection clock. It never causes a shell
  // upgrade or claims the half-hour summary is evidence of a currently running job.
  const publicObserver = 'https://raw.githubusercontent.com/j0xrdan777/secure-study-reader/observer-feed/';
  const publicReader = base.origin === 'https://j0xrdan777.github.io';
  const activityPollMs = 15000;
  let watchTimer, watchEpoch = 0, watchPending = false, lastActivity = null;
  let lastActivityRead = {data:null,source:'loading',checkedAt:null,stale:true};

  function activity() {
    const {data,source} = lastActivityRead;
    const age = Date.now() - Date.parse(data?.observedAt);
    const limit = data?.actors.some(a=>a.status === 'active') ? 90000 : 360000;
    return {...lastActivityRead,stale:source !== 'network' || !Number.isFinite(age) || age < -30000 || age > limit};
  }
  function activityUpdate(source) {
    lastActivityRead = {data:lastActivity?.data || null,source,checkedAt:new Date().toISOString()};
    window.dispatchEvent(new Event('atlas-activity-update'));
  }
  async function decodePulse(pulse,key) {
    const info = await openJson(pulse,key,'pulse');
    if (info?.schema !== 1 || !/^[a-f0-9]{64}$/.test(info.body) ||
        !Number.isFinite(Date.parse(info.observedAt)) || Date.parse(info.observedAt) > Date.now()+30000)
      throw Error('Invalid observation time');
    return info;
  }
  async function decodeActivity(body,info,key) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',body));
    if (Array.from(digest,x=>x.toString(16).padStart(2,'0')).join('') !== info.body)
      throw Error('Observation edition changed');
    const data = await openJson(body,key,'activity');
    if (data?.schema !== 1 || !Array.isArray(data.actors) || !Array.isArray(data.events) || !data.coverage)
      throw Error('Invalid observation');
    return {...data,observedAt:info.observedAt};
  }
  async function savedActivity(key) {
    const saved = await storage('readonly',s=>s.get('observer'));
    if (!saved) return null;
    const info = await decodePulse(saved.pulse,key);
    return {...saved,data:await decodeActivity(saved.body,info,key),hash:info.body};
  }
  async function pollActivity() {
    if (!watchTimer || watchPending || document.hidden || !sessionKey) return;
    const epoch = watchEpoch, key = sessionKey;
    const current = ()=>watchEpoch===epoch && sessionKey===key && !document.hidden;
    watchPending = true;
    try {
      if (!lastActivity) {
        const saved = await savedActivity(key).catch(()=>null);
        if (!current()) return;
        if (saved) { lastActivity=saved; activityUpdate('cached'); }
      }
      if (!navigator.onLine) throw Error('Offline');
      // Some raw CDN edges ignore queries. Select a pre-existing path alias that
      // does not repeat until the five-minute CDN lifetime has elapsed.
      const bucket = Math.floor(Date.now()/activityPollMs);
      const observerBase = publicReader ? publicObserver+'slots/'+String(bucket%32).padStart(2,'0')+'/' : base;
      const pulse = await bytes(new URL('pulse.bin?v='+bucket,observerBase));
      const info = await decodePulse(pulse,key);
      const at = Date.parse(info.observedAt);
      if (lastActivity && at < Date.parse(lastActivity.data.observedAt)) throw Error('Older observation');
      const same = info.body===lastActivity?.hash;
      const body = same ? lastActivity.body : await bytes(new URL('activity.bin?v='+bucket,observerBase));
      const data = same ? {...lastActivity.data,observedAt:info.observedAt} : await decodeActivity(body,info,key);
      if (!current()) return;
      const changed = !same || lastActivity.data.observedAt!==info.observedAt;
      lastActivity={data,body,pulse,hash:info.body};
      activityUpdate('network');
      if (changed) await storage('readwrite',s=>{
        const read=s.get('observer');
        read.onsuccess=()=>{ if (!read.result || read.result.at<=at) s.put({pulse,body,at},'observer'); };
        return read;
      }).catch(()=>{});
    } catch {
      if (current()) activityUpdate(lastActivity ? 'cached' : 'unavailable');
    } finally {
      if (epoch===watchEpoch) watchPending=false;
    }
  }
  function watchActivity(watch) {
    if (!watch || document.hidden) {
      clearInterval(watchTimer); watchTimer=null; watchPending=false; watchEpoch++;
      return;
    }
    if (!watchTimer && sessionKey) {
      watchTimer=setInterval(pollActivity,activityPollMs);
      pollActivity();
    }
  }
  addEventListener('offline',()=>{ if(watchTimer)activityUpdate(lastActivity ? 'cached':'unavailable'); });
  addEventListener('online',()=>{ if(watchTimer)pollActivity(); });

  function settings() {
    $('remember-message').textContent = remembered
      ? 'This browser can unlock the atlas automatically. Forgetting removes its saved unlock and offline evidence.'
      : 'Remembering lets anyone who can open this browser read the atlas, including its saved offline copy.';
    $('remember').hidden = remembered;
    $('device-status').textContent = '';
    if (!$('device-panel').open) $('device-panel').showModal();
  }
  async function remember() {
    if (!validKey(sessionKey)) return;
    try {
      await storage('readwrite', s=>s.put(sessionKey,'key'));
      if (!validKey(await storage('readonly', s=>s.get('key')))) throw Error('Key not retained');
      remembered = true;
      $('vault-prompt')?.remove();
      settings();
      $('device-status').textContent = 'Remembered. Future opens in this browser unlock automatically.';
    } catch {
      settings();
      $('device-status').textContent = 'This browser cannot remember the unlock. Your original link still works.';
    }
  }
  async function forget() {
    $('forget').disabled = true;
    try {
      await storage('readwrite', s=>s.clear());
      watchActivity(false); lastActivity=null; lastActivityRead={data:null,source:'unavailable',checkedAt:null};
      sessionKey = null; snapshot = null; generation++;
      try {
        for (const name of [location.pathname,base.pathname,base.pathname+'index.html',base.pathname+'classic.html']) {
          sessionStorage.removeItem('sealed-review:'+name);
        }
        localStorage.removeItem('voltron.neural.morning.seen.v1');
        localStorage.removeItem('neural-atlas/signals');
        localStorage.removeItem('neural-atlas/orbit');
      } catch {}
      deviceChannel?.postMessage('forgotten');
      location.replace(base.pathname+'#morning');
      location.reload();
    } catch { $('device-status').textContent = 'Storage could not be cleared. Try again or remove this site’s data in browser settings.'; }
    finally { $('forget').disabled = false; }
  }
  function promptForDevice() {
    if (remembered) return;
    const banner = document.createElement('aside'); banner.id='vault-prompt'; banner.className='vault-prompt';
    const copy = document.createElement('span'); copy.textContent='Allow this browser to open the atlas without the link?';
    const yes = document.createElement('button'); yes.type='button'; yes.textContent='Remember this device'; yes.onclick=remember;
    const later = document.createElement('button'); later.type='button'; later.textContent='Not now'; later.onclick=()=>banner.remove();
    banner.append(copy,yes,later);
    const main = $('app')?.querySelector('main') || $('console-host');
    main.prepend(banner);
  }
  async function openClassic() {
    try {
      const envelope = new DOMParser().parseFromString(decoder.decode(await bytes('classic.html')), 'text/html');
      const payload = envelope.getElementById('sealed');
      const html = await crypto.subtle.decrypt({name:'AES-GCM',iv:fromBase64(payload.dataset.iv)},sessionKey,fromBase64(payload.textContent.trim()));
      const url = new URL('classic.html',base);
      // Preserve the real original path and browser Back. No raw key in history, storage or HTTP.
      history.pushState(null,'',url.pathname);
      document.open(); document.write(decoder.decode(html)); document.close();
      addEventListener('popstate',()=>{ if(location.pathname !== url.pathname) location.reload(); });
    } catch {
      settings();
      $('device-status').textContent='The original atlas could not be opened. Reconnect and try again.';
    }
  }
  function mount(ui) {
    window.AtlasPhone = Object.freeze({snapshot:()=>snapshot,settings,openClassic,activity,watchActivity});
    const style = document.createElement('style'); style.textContent = ui.style; document.head.append(style);
    const host = $('console-host'); host.innerHTML = ui.body;
    $('gate').hidden = true; host.hidden = false;
    for (const code of ui.scripts) {
      const script = document.createElement('script'); script.textContent = code; document.body.append(script);
    }
    promptForDevice();
  }
  async function unlock(value, stored=false, legacySlot=null) {
    const token = ++generation;
    $('gate-status').textContent='Opening private reader…';
    try {
      const key = stored ? value : await importCapability(fromInput(value));
      if (!validKey(key)) throw Error('Invalid key');
      const [ui,evidence] = await Promise.all([loadUI(key),loadEvidence(key)]);
      if (token !== generation) return;
      sessionKey = key; snapshot = evidence;
      if (legacySlot) { try { sessionStorage.removeItem(legacySlot); } catch {} }
      remembered = stored || validKey(await storage('readonly',s=>s.get('key')).catch(()=>null));
      if (token !== generation) return;
      mount(ui);
    } catch {
      if (token !== generation) return;
      $('gate-status').textContent='Could not unlock. Paste the complete original link. For the first open, connect to the internet.';
    }
  }
  async function refresh() {
    if (!sessionKey || refreshing || document.hidden || !$('console-host')) return;
    refreshing = true;
    const key = sessionKey;
    try {
      const next = await loadEvidence(key);
      if (sessionKey !== key) return;
      snapshot = next;
      window.dispatchEvent(new Event('atlas-phone-update'));
    } finally { refreshing = false; }
  }
  $('unlock').onsubmit = event => {
    event.preventDefault();
    const value = $('private-link').value; $('private-link').value = '';
    unlock(value);
  };
  $('remember').onclick = remember;
  $('forget').onclick = forget;
  $('close-device').onclick = ()=>$('device-panel').close();
  addEventListener('hashchange',() => { const text=takeFragment(); if(text !== null && !sessionKey) unlock(text); });
  addEventListener('online', refresh);
  addEventListener('focus', refresh);
  document.addEventListener('visibilitychange', refresh);
  setInterval(refresh,60000);
  (async () => {
    const text = takeFragment();
    if (text !== null) return unlock(text);
    const sequence = generation;
    const saved = await storage('readonly',s=>s.get('key')).catch(()=>null);
    if (sequence !== generation) return;
    if (saved) return unlock(saved,true);
    // A tab from the original reader can migrate its existing tab-only unlock.
    // Remove its raw legacy entry only after authentication; never re-save that string.
    const slot = 'sealed-review:'+location.pathname;
    try {
      const legacy = sessionStorage.getItem(slot);
      if (legacy) unlock(legacy,false,slot);
    } catch {}
  })();
})();
