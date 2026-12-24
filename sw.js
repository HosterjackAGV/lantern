/* Guardia dell'ingresso: sta tra l'app e la rete.
   Sul telefono tiene solo file cifrati. La chiave la chiede alla pagina aperta e la tiene finché il browser non lo spegne; senza chiave risponde soltanto con il guscio pubblico. */
"use strict";
/* le due righe qui sotto le riscrive tools/cassaforte.mjs: versione del guscio e impronta di ogni suo file */
const V = "68cf6f834e";
const GUSCIO = {"index.html":"3e6df62be0a80ac5","ingresso.js":"596afc107f42bf93","ingresso.css":"3476d7907fbbb072","icon.svg":"7894170c5105eefb","icon-180.png":"9f438fbc31139f7e","fonts/archivo-latin.woff2":"e3a28eade21a900c","vendor/firma.js":"2486270f0dbade9f"};

const BASE = new URL("./", self.registration.scope), NOME = "ingresso " + BASE.pathname + " ", CG = NOME + V, CX = NOME + "x", CM = NOME + "mappa";
const S = crypto.subtle, te = new TextEncoder(), td = new TextDecoder(), hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const via = (f) => BASE.href + (f === "index.html" ? "" : f), ha = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/* --- guscio --- */
/* una copia vale solo con l'impronta giusta: dopo una pubblicazione la rete può dare ancora per un po' i file vecchi */
async function prendi(f) {
  for (const [q, cache] of [["", "no-cache"], ["?v=" + GUSCIO[f], "reload"]]) {
    const r = await fetch(via(f) + q, { cache }); if (!r.ok) continue; const b = await r.arrayBuffer();
    if (!GUSCIO[f] || hex(await S.digest("SHA-256", b)).startsWith(GUSCIO[f])) return new Response(b, { headers: { "content-type": r.headers.get("content-type") || "application/octet-stream" } });
  }
  throw new Error("guscio incompleto: " + f);
}
async function guscio(f, q) { const c = await caches.open(CG), r = await c.match(via(f)); return r || fetch(q); }
self.addEventListener("install", (e) => e.waitUntil((async () => { const c = await caches.open(CG); await Promise.all(Object.keys(GUSCIO).map(async (f) => c.put(via(f), await prendi(f)))); await self.skipWaiting(); })()));
self.addEventListener("activate", (e) => e.waitUntil((async () => { for (const k of await caches.keys()) if (k.startsWith(NOME) && ![CG, CX, CM].includes(k)) await caches.delete(k); await self.clients.claim(); })()));

/* --- chiave: una per finestra, solo in memoria --- */
const noti = new Map(); let mappe = null;
self.addEventListener("message", (e) => {
  const t = e.data && e.data.t; if (t === "ciao" && e.ports[0]) e.ports[0].postMessage({ v: V }); else if (t === "prendi") e.waitUntil(self.clients.claim()); else if (t === "chiudi") noti.clear();
});
const domanda = (c) => new Promise((ok) => { const m = new MessageChannel(), t = setTimeout(() => ok(null), 12000); m.port1.onmessage = (e) => { clearTimeout(t); m.port1.close(); ok(e.data && e.data.K ? e.data : null); }; c.postMessage({ t: "chiave?" }, [m.port2]); });
const primo = (l) => new Promise((ok) => { let n = l.length; if (!n) ok(null); for (const p of l) p.then((x) => { if (x) ok(x); else if (!--n) ok(null); }); });
async function chiedi(id) {
  const c = id ? await self.clients.get(id).catch(() => null) : null;
  /* le richieste che arrivano da un operaio (worker) non hanno una pagina da interrogare: risponde una finestra aperta */
  const r = await primo((c && c.type === "window" ? [c] : await self.clients.matchAll({ type: "window", includeUncontrolled: true })).map(domanda)); if (!r) return null;
  const base = await S.importKey("raw", r.K, "HKDF", false, ["deriveBits"]); mappe = new Set(r.indice.mappa || []); return { base, file: r.indice.file };
}
function stato(id) {
  if (!id) return chiedi("").catch(() => null); let p = noti.get(id); if (p) return p; p = chiedi(id).catch(() => null); noti.set(id, p); p.then((s) => { if (!s) noti.delete(id); });
  if (noti.size > 30) self.clients.matchAll({ type: "all", includeUncontrolled: true }).then((l) => { const vivi = new Set(l.map((c) => c.id)); for (const k of noti.keys()) if (!vivi.has(k)) noti.delete(k); });
  return p;
}
const deriva = async (base, info, bit) => new Uint8Array(await S.deriveBits({ name: "HKDF", hash: "SHA-256", salt: te.encode("ingresso/1"), info: te.encode(info) }, base, bit));
const aes = (k, u) => S.importKey("raw", k, "AES-GCM", false, u);

/* --- file dell'app: dalla memoria, poi dalla rete; si decifrano qui. Una copia rovinata si butta e si riprende una volta --- */
async function apri(e, s, v) {
  const c = await caches.open(CX), u = BASE.href + "x/" + v.x + ".bin"; let r = await c.match(u), nuova = false;
  for (const cache of ["no-store", "reload"]) {
    if (!r) { r = await fetch(u, { cache }).catch(() => null); nuova = true; }
    if (r && r.ok) {
      const b = await r.arrayBuffer();
      try {
        const k = await deriva(s.base, "file " + v.x, 352), p = await S.decrypt({ name: "AES-GCM", iv: k.slice(32), additionalData: te.encode(v.x) }, await aes(k.slice(0, 32), ["decrypt"]), b);
        if (nuova) e.waitUntil(c.put(u, new Response(b, { headers: { "content-type": "application/octet-stream" } })).catch(() => {}));
        return new Response(v.gz ? await new Response(new Response(p).body.pipeThrough(new DecompressionStream("gzip"))).arrayBuffer() : p, { headers: { "content-type": v.tipo, "cache-control": "no-store", "x-content-type-options": "nosniff", "x-cassa": "1" } });
      } catch (x) { await c.delete(u); }
    }
    r = null;
  }
  return Response.error();
}

/* --- pezzi di mappa già visti: restano disponibili senza rete, cifrati anche loro, con un nome che non dice dove sono --- */
async function tessera(e, s) {
  const k = s.mappa || (s.mappa = (async () => ({ aes: await aes(await deriva(s.base, "mappa", 256), ["encrypt", "decrypt"]), mac: await S.importKey("raw", await deriva(s.base, "mappa-nomi", 256), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]) }))()), { aes: a, mac } = await k;
  const c = await caches.open(CM), n = BASE.href + "m/" + hex(await S.sign("HMAC", mac, te.encode(e.request.url))).slice(0, 32), hit = await c.match(n);
  if (hit) try {
    const u = new Uint8Array(await hit.arrayBuffer()), p = new Uint8Array(await S.decrypt({ name: "AES-GCM", iv: u.slice(0, 12) }, a, u.slice(12))), l = p[0];
    return new Response(p.slice(1 + l), { headers: { "content-type": td.decode(p.slice(1, 1 + l)) || "application/octet-stream" } });
  } catch (x) { await c.delete(n); }
  const r = await fetch(e.request).catch(() => Response.error());
  if (r.status === 200) { const q = r.clone(); e.waitUntil((async () => {
    const t = te.encode((q.headers.get("content-type") || "").slice(0, 200)), b = new Uint8Array(await q.arrayBuffer()), p = new Uint8Array(1 + t.length + b.length), iv = crypto.getRandomValues(new Uint8Array(12)); p[0] = t.length; p.set(t, 1); p.set(b, 1 + t.length);
    await c.put(n, new Response(new Blob([iv, await S.encrypt({ name: "AES-GCM", iv }, a, p)]))); const l = await c.keys(); if (l.length > 900) for (const x of l.slice(0, 150)) await c.delete(x);
  })().catch(() => {})); }
  return r;
}

async function servi(e, f) { const s = await stato(e.clientId); return !s ? fetch(e.request) : ha(s.file, f) ? apri(e, s, s.file[f]) : new Response("", { status: 404, statusText: "Not Found" }); }
self.addEventListener("fetch", (e) => {
  const q = e.request; if (q.method !== "GET") return; const u = new URL(q.url);
  if (u.origin !== BASE.origin) {
    /* mappe è vuoto solo quando il browser ha appena riacceso questo programma: allora si chiede prima alla pagina */
    if (/^https?:$/.test(u.protocol) && (mappe ? mappe.has(u.hostname) : q.mode !== "navigate")) e.respondWith(stato(e.clientId).then((s) => (s && mappe.has(u.hostname) ? tessera(e, s) : fetch(q)))); return;
  }
  if (!u.pathname.startsWith(BASE.pathname)) return; let f; try { f = decodeURIComponent(u.pathname.slice(BASE.pathname.length)); } catch (x) { return; }
  if (f.startsWith("x/") || f === "sw.js") return;
  /* i file del guscio si danno senza chiedere la chiave: la pagina li domanda quando non può ancora rispondere */
  if (q.mode === "navigate") e.respondWith(guscio("index.html", q)); else if (f !== "index.html" && ha(GUSCIO, f)) e.respondWith(guscio(f, q)); else e.respondWith(servi(e, f || "index.html"));
});
