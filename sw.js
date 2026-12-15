/* Immutable, digest-verified bundles. The current evidence is NEVER served by Cache
   Storage: reader.js authenticates state.bin before recording it in the device vault. */
'use strict';
const base = new URL('./',self.location.href);
const prefix = 'atlas-shell:'+base.pathname+':';
const cacheName = prefix+'e834f57ddaab9df96528d40a';
const assets = {"classic.html":"9325a2d6621216db73b3ce577205f400226b584df223719041e1fa6492eff34b","icon-180.png":"fdf11c5598874d3178ef8954af76f0e89ab1c07fddea7e3f3abf01734e0c36c9","icon-192.png":"ec8b8b8728311d41e8d55c67ed0172a804c269abd1ba095321afddc8fab18e9a","icon-512.png":"63aab8ca8d9335750b2112eb5d865f87d50058e72f26578496903d58b831c43f","index.html":"91d218c7ed19657e0795a22993142f50dcaa70cd95aa76b2570275b7267eef22","manifest.webmanifest":"028148f07c2db0cbe7d26f27d0fa210f13bb28517bf2538a89818fffa923068a","reader.css":"bff22090234c9a450be9d5c13a449ae49fbd2e63b02c3051c05a2369b1f5a7d3","reader.js":"aa611c03a287725c5d6449ceba4e064d023c11f8708846b5ed073b6cb81c46c5","ui.bin":"54a6a6d07457b8b85e4ac066ea935253f4dcf20cd43995b45a87ec997a31619e"};
const tuples = Object.entries(assets);
// Reply from the controlling worker only after its entire release is installed.
self.addEventListener('message',event=>{
  if(event.data==='atlas-edition?')event.source?.postMessage({atlasEdition:'e834f57ddaab9df96528d40a'});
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
    // Bound the check, not the installation. Only an exact, verified cached index may be selected.
    let timer;
    let reg;
    try {
      reg=await Promise.race([self.registration.update(),new Promise(resolve=>{timer=setTimeout(()=>resolve(self.registration),1800)})]);
    } finally { clearTimeout(timer); }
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
