/* Immutable, digest-verified bundles. The current evidence is NEVER served by Cache
   Storage: reader.js authenticates state.bin before recording it in the device vault. */
'use strict';
const base = new URL('./',self.location.href);
const prefix = 'atlas-shell:'+base.pathname+':';
const cacheName = prefix+'454e85e46589e765f6dd0bfa';
const assets = {"classic.html":"9325a2d6621216db73b3ce577205f400226b584df223719041e1fa6492eff34b","icon-180.png":"543f5428627c60abdd3f2aeaa882fc9ac4a09b63276e5e88d9d76f79362a48f9","icon-192.png":"ebb0d31e8dfa90a304650467a3ce40a96f5cc6598fb30e78fbfd68d59cbee5ba","icon-512.png":"301c6a55eedc5edbee7c470b2e0846091006bd369cbaf7f6450a36c615b9455d","index.html":"f52c16481032b6198686452b0d7ed2c57c9b82ac1ba73b2e7d64de49582a3567","manifest.webmanifest":"984148730dbd66579a723c309f5cc3824ab2097835c7681be5f182a86311821e","reader.css":"ea5fa865764fbdaad5e06598bd54c51b7ce977a81ffaadbf9315adf2dac3628c","reader.js":"934edd863a6200ae8b0b258b4cb2b2f8910002c294d8b3689c3ead53865c7730","ui.bin":"0b3a7126dd620f7cb90b19d53aa3ed605456cf745c3937d570b30d5384daad4e"};
const tuples = Object.entries(assets);
// Reply from the controlling worker only after its entire release is installed.
self.addEventListener('message',event=>{
  if(event.data==='atlas-edition?')event.source?.postMessage({atlasEdition:'454e85e46589e765f6dd0bfa'});
});
const keyFor = name => new URL(name,base).href;
const isNavigation = url => url.pathname===base.pathname || url.pathname===base.pathname+'index.html';
async function sha(response){
  const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',await response.arrayBuffer()));
  return Array.from(hash,x=>x.toString(16).padStart(2,'0')).join('');
}
async function coherentNavigation(response, cache){
  const candidate=await sha(response.clone());
  if(candidate===assets['index.html'])return response;
  // A new shell must not point an old or half-published deployment at missing assets.
  // Install validates every digest, including ui.bin; retain the last full release on failure.
  try{
    const reg=await self.registration.update();
    const worker=reg.installing;
    if(worker && worker.state==='installing')await new Promise(resolve=>{
      const finish=()=>{clearTimeout(timer);worker.removeEventListener('statechange',changed);resolve();};
      const changed=()=>{if(worker.state!=='installing')finish();};
      const timer=setTimeout(finish,5000);
      worker.addEventListener('statechange',changed);changed();
    });
    for(const name of (await caches.keys()).filter(n=>n.startsWith(prefix)&&n!==cacheName)){
      const staged=await (await caches.open(name)).match(keyFor('index.html'));
      if(staged && await sha(staged.clone())===candidate)return staged;
    }
  }catch{}
  return await cache.match(keyFor('index.html')) || Response.error();
}
const safeRequest = url => new Request(url,{cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'});

self.addEventListener('install', e=>e.waitUntil((async()=>{
  const cache = await caches.open(cacheName);
  try {
    async function cacheVerified([name,digest]){
      const response=await fetch(safeRequest(keyFor(name)));
      if(!response.ok || response.type==='opaque') throw Error('Missing asset');
      if(await sha(response.clone())!==digest) throw Error('Inconsistent release');
      await cache.put(keyFor(name),response);
    }
    await Promise.all(tuples.filter(([name])=>name!=='index.html').map(cacheVerified));
    // The index is the commit marker for coherentNavigation.
    await cacheVerified(['index.html',assets['index.html']]);
    await self.skipWaiting();
  } catch (error) { await caches.delete(cacheName); throw error; }
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{
  const previous=(await caches.keys()).filter(n=>n.startsWith(prefix) && n!==cacheName);
  // One previous complete release lets tabs opened during publication finish loading.
  for(const old of previous.slice(0,-1)) await caches.delete(old);
  await self.clients.claim();
})()));
self.addEventListener('fetch',e=>{
  const req=e.request, url=new URL(req.url);
  if(req.method!=='GET'||url.origin!==base.origin||req.headers.has('Authorization')||req.headers.has('Range')) return;
  if(req.mode==='navigate' && isNavigation(url) && (!url.search || /^\?v=[a-f0-9]{8,64}$/.test(url.search))){
    e.respondWith((async()=>{
      const cache=await caches.open(cacheName);
      try{
        const response=await fetch(safeRequest(keyFor('index.html')));
        if(response.ok && response.headers.get('content-type')?.includes('text/html')) return await coherentNavigation(response,cache);
      }catch{}
      return await cache.match(keyFor('index.html')) || Response.error();
    })());
    return;
  }
  const name=url.pathname.slice(base.pathname.length);
  if(url.pathname!==base.pathname+name || !Object.hasOwn(assets,name) || name==='index.html')return;
  const version=url.searchParams.get('v');
  if(url.search && (!version || url.search!=='?v='+version || !/^[a-f0-9]{64}$/.test(version)))return;
  e.respondWith((async()=>{
    if(!version || version===assets[name]){
      const cache=await caches.open(cacheName),entry=await cache.match(keyFor(name));
      if(entry)return entry;
    }
    // A tab may belong to a just-published or previous coherent release.
    const expected=version || assets[name];
    try{
      const response=await fetch(safeRequest(url));
      if(response.ok && await sha(response.clone())===expected)return response;
    }catch{}
    for(const old of (await caches.keys()).filter(n=>n.startsWith(prefix)&&n!==cacheName)){
      const cached=await (await caches.open(old)).match(keyFor(name));
      if(cached && await sha(cached.clone())===expected)return cached;
    }
    return Response.error();
  })());
});
