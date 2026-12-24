/* L'ingresso: pagina pubblica che non sa niente di quello che custodisce.
   La chiave sta nella passkey del telefono (campo user.id) e torna solo dopo il viso o l'impronta: apre l'indice, i file e la memoria.
   Un invito serve a chiedere di entrare. Da solo non apre niente, vale una volta e per il solo telefono che si registra. */
(function () {
  "use strict";
  /* <canale> questo pezzo è uguale in ingresso/ingresso.js e in app/accesso.js: messaggi cifrati su ripetitori pubblici, con chiavi che nascono dall'invito */
  const SU = crypto.subtle, te = new TextEncoder(), td = new TextDecoder(), caso = (n) => crypto.getRandomValues(new Uint8Array(n)), EC = { name: "ECDH", namedCurve: "P-256" };
  const RIPETITORI = ["wss://relay.primal.net", "wss://nos.lol", "wss://nostr.mom", "wss://relay.damus.io", "wss://offchain.pub"];
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""), b64 = (u) => { let s = ""; for (const x of u) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const un64 = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)), sha = async (u) => new Uint8Array(await SU.digest("SHA-256", u));
  const unisci = (...l) => { const r = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { r.set(x, i); i += x.length; } return r; };
  const nasce = async (seme, sale, info, bit) => new Uint8Array(await SU.deriveBits({ name: "HKDF", hash: "SHA-256", salt: typeof sale === "string" ? te.encode(sale) : sale, info: te.encode(info) }, await SU.importKey("raw", seme, "HKDF", false, ["deriveBits"]), bit));
  const aes = (k) => SU.importKey("raw", k, "AES-GCM", false, ["encrypt", "decrypt"]);
  const sigilla = async (k, dati, chi) => { const iv = caso(12); return unisci(iv, new Uint8Array(await SU.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(chi) }, k, dati))); };
  const dissigilla = async (k, u, chi) => new Uint8Array(await SU.decrypt({ name: "AES-GCM", iv: u.slice(0, 12), additionalData: te.encode(chi) }, k, u.slice(12)));
  /* dallo scambio nascono il numero da confrontare e due chiavi, una per direzione. d, nd: telefono nuovo; a, na: chi approva */
  async function patto(priv, loro, t, d, nd, a, na) {
    const z = new Uint8Array(await SU.deriveBits({ name: "ECDH", public: await SU.importKey("raw", loro, EC, false, []) }, priv, 256)), s = await sha(unisci(te.encode("ingresso/1"), t, d, nd, a, na)), v = new DataView((await sha(unisci(te.encode("numero"), s))).buffer);
    return { numero: String(v.getBigUint64(0) % 1000000n).padStart(6, "0"), consegna: await aes(await nasce(z, s, "consegna", 256)), conferma: await aes(await nasce(z, s, "conferma", 256)) };
  }
  /* o: scade, rete(n), ripetitori, WebSocket, passo. su(m): messaggio arrivato, già decifrato */
  async function Canale(t, o, su) {
    const s = "ingresso/1 invito", busta = await aes(await nasce(t, s, "busta", 256)), sk = await nasce(t, s, "firma", 256), tag = await nasce(t, s, "indirizzo", 128), firma = (typeof self !== "undefined" ? self : globalThis).Schnorr, pk = hex(firma.pub(sk));
    const WS = o.WebSocket || WebSocket, me = { vivi: 0 }, fuori = new Map(), visti = new Set(), socks = (o.ripetitori || RIPETITORI).map((u) => ({ u, n: 0 })), ok1 = (w) => w && w.readyState === 1, chiede = (w) => w.send(JSON.stringify(["REQ", "i", { authors: [pk], kinds: [30078], limit: 100 }])); let stop = false, ora = 0, sveglie = [];
    const conta = () => { const n = socks.filter((x) => ok1(x.ws)).length; if (n !== me.vivi) { me.vivi = n; if (o.rete && !stop) o.rete(n); } };
    async function leggi(e) { if (!e || e.pubkey !== pk || typeof e.content !== "string" || e.content.length > 8000 || visti.has(e.content)) return; visti.add(e.content); let m; try { m = JSON.parse(td.decode(await dissigilla(busta, un64(e.content), "busta"))); } catch (x) { return; } if (!stop && m && typeof m === "object") su(m); }
    const arrivato = () => { if ([...fuori.values()].every((f) => f.ok)) { sveglie.forEach((f) => f(true)); sveglie = []; } };
    /* ogni passo ha il suo indirizzo: il ripetitore lo conserva, così le due persone non devono essere collegate nello stesso momento. La chiusura (passo 0) dura due giorni anche se l'invito è già scaduto */
    me.manda = async (q, p, x) => {
      const d = hex(await sha(unisci(tag, te.encode(q + "." + p)))).slice(0, 32); ora = Math.max(Math.floor(Date.now() / 1000), ora + 1);
      const e = { pubkey: pk, created_at: ora, kind: 30078, tags: [["d", d], ["expiration", String(Math.floor((p ? o.scade : Math.max(o.scade, Date.now() + 1728e5)) / 1000) + 3600)]], content: b64(await sigilla(busta, te.encode(JSON.stringify({ q, p, ...x })), "busta")) }, id = await sha(te.encode(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content])));
      e.id = hex(id); e.sig = hex(await firma.sign(id, sk)); if (stop) return; fuori.set(d, { e, ok: 0, no: new Set() }); socks.forEach((w) => { if (ok1(w.ws)) w.ws.send(JSON.stringify(["EVENT", e])); });
    };
    /* tutti quelli collegati hanno detto di no: succede quando data e ora del telefono sono sbagliate */
    me.respinto = () => me.vivi > 0 && [...fuori.values()].some((f) => !f.ok && f.no.size >= me.vivi);
    /* vero quando almeno un ripetitore ha preso tutto, falso se passa il tempo */
    me.arrivato = (ms) => new Promise((si) => { sveglie.push(si); setTimeout(() => si(false), ms); arrivato(); });
    function apri(w) {
      if (stop || (w.ws && w.ws.readyState < 2)) return; let ws; try { ws = w.ws = new WS(w.u); } catch (e) { return dopo(w); }
      ws.onopen = () => { w.n = 0; chiede(ws); for (const f of fuori.values()) ws.send(JSON.stringify(["EVENT", f.e])); conta(); };
      ws.onmessage = (m) => { if (typeof m.data !== "string" || m.data.length > 20000) return; let d; try { d = JSON.parse(m.data); } catch (e) { return; } if (d[0] === "EVENT") leggi(d[2]); else if (d[0] === "OK") { for (const f of fuori.values()) if (f.e.id === d[1]) { if (d[2]) f.ok++; else f.no.add(w.u); } if (d[2]) arrivato(); else if (o.rete && !stop) o.rete(me.vivi); } };
      ws.onclose = () => { conta(); dopo(w); }; ws.onerror = () => { try { ws.close(); } catch (e) { /* già chiuso */ } };
    }
    const dopo = (w) => { if (stop) return; clearTimeout(w.t); w.n = Math.min(w.n + 1, 5); w.t = setTimeout(() => apri(w), Math.min(30000, 1500 * 2 ** (w.n - 1)) * (o.passo || 1)); };
    /* si richiede tutto da capo ogni tanto: qualche ripetitore lascia cadere gli ascolti senza dirlo */
    const giro = setInterval(() => socks.forEach((w) => { if (ok1(w.ws)) chiede(w.ws); }), 20000 * (o.passo || 1)); if (giro.unref) giro.unref();
    me.sveglia = () => socks.forEach((w) => { if (!w.ws || w.ws.readyState > 1) { clearTimeout(w.t); w.n = 0; apri(w); } });
    me.fine = () => { stop = true; clearInterval(giro); sveglie.forEach((f) => f(false)); sveglie = []; socks.forEach((w) => { clearTimeout(w.t); try { w.ws.close(); } catch (e) { /* mai aperto */ } }); };
    socks.forEach(apri); return me;
  }
  /* </canale> */

  const GIORNI2 = 1728e5;
  /* --- telefono nuovo: chiede di entrare ---
     o: t, nome, memoria {get, fissa, set}, su(fase, dati), e quello che serve al canale. Fasi: attesa, numero, dati, chiuso.
     Prima si manda solo l'impegno, cioè l'impronta delle proprie chiavi; si scoprono dopo aver visto quelle dell'altro: chi si mette in mezzo non può scegliere le sue in modo che il numero torni */
  async function Nuovo(o) {
    const t = un64(o.t), me = {}; let R = await o.memoria.get(), P = null, coda = Promise.resolve(), finito = false; const avuti = {};
    if (!R || R.t !== o.t || !(Date.now() - R.quando < GIORNI2)) {
      const k = await SU.generateKey(EC, false, ["deriveBits"]), d = new Uint8Array(await SU.exportKey("raw", k.publicKey)), n = caso(32), i = await sha(unisci(d, n));
      R = await o.memoria.fissa({ t: o.t, quando: Date.now(), priv: k.privateKey, d, n, h: b64(i), q: hex(i.slice(0, 8)), nome: o.nome });
    }
    const salva = () => o.memoria.set(R), fermo = (perche) => { finito = true; o.memoria.set(null); setTimeout(() => c.fine(), 1500); o.su("chiuso", { perche }); };
    const c = await Canale(t, { ...o, scade: R.quando + GIORNI2 }, (m) => { coda = coda.then(() => arriva(m)).catch(() => { /* messaggio fatto male */ }); });
    async function arriva(m) {
      if (finito) return;
      if (m.p === 0) { if (m.tranne !== R.q && !R.c) fermo(["no", "usato", "scaduto", "due", "annullato", "strano"].includes(m.perche) ? m.perche : "annullato"); return; }
      if (m.q !== R.q) return; if (m.p === 2 && R.a && (b64(R.a) !== m.a || b64(R.na) !== m.n)) return fermo("strano"); /* due risposte diverse: qualcuno si è messo in mezzo */
      if (m.p === 2 || (m.p === 4 && m.c)) avuti[m.p] = m; await avanza();
    }
    async function avanza() {
      if (avuti[2] && !R.a) { const a = un64(avuti[2].a), n = un64(avuti[2].n); if (a.length !== 65 || n.length !== 32) return; await patto(R.priv, a, t, R.d, R.n, a, n); R.a = a; R.na = n; await salva(); }
      if (R.a && !P) { P = await patto(R.priv, R.a, t, R.d, R.n, R.a, R.na); await c.manda(R.q, 3, { d: b64(R.d), n: b64(R.n) }); if (!R.c && !avuti[4]) o.su("numero", { numero: P.numero }); }
      if (P && !me.dati && (R.c || avuti[4])) { const x = R.c || avuti[4].c; let u; try { u = await dissigilla(P.consegna, un64(x), R.q); } catch (e) { delete avuti[4]; return; } if (u[0] !== 1 || (u.length !== 34 && u.length !== 50)) return; me.dati = u; R.c = x; await salva(); o.su("dati", { dati: u, fatta: !!R.fatta }); }
    }
    me.q = R.q; me.nome = R.nome; me.sveglia = c.sveglia; me.respinto = c.respinto; me.vivi = () => c.vivi; me.finito = () => finito;
    /* la passkey c'è: dopo un ricaricamento si riparte dalla prova, non dalla creazione */
    me.fatta = () => { R.fatta = true; return salva(); };
    /* dice a chi ha approvato che è andata; se la rete manca rende il messaggio, da rimandare più tardi */
    me.fine = async (come) => { finito = true; const x = { c: b64(await sigilla(P.conferma, te.encode(JSON.stringify({ come, nome: R.nome })), R.q)) }; await c.manda(R.q, 5, x); await o.memoria.set(null); const si = await c.arrivato(6000); c.fine(); return si ? null : { t: o.t, q: R.q, x, scade: R.quando + GIORNI2 }; };
    /* chi si registra ci ripensa: lo dice, così dall'altra parte non resta un numero appeso */
    me.lascia = async () => { finito = true; await o.memoria.set(null); await c.manda(R.q, 6, {}); c.arrivato(5000).then(() => c.fine()); };
    if (R.a) coda = coda.then(avanza); else { o.su("attesa", {}); } await c.manda(R.q, 1, { h: R.h, nome: R.nome }); return me;
  }

  if (typeof module === "object" && module.exports) { module.exports = { Nuovo, Canale, patto, b64, un64, caso, sha, unisci, hex }; return; }
  if (window.top !== window.self) { document.documentElement.replaceChildren(); return; } /* dentro la cornice di un altro sito non si entra */

  /* --- testi --- */
  const LINGUE = { it: ["Italiano", "it"], en: ["English", "en-GB"], zh: ["繁體中文", "zh-Hant-TW"] };
  const TESTI = {
    it: {
      titolo: "Privato", chiaveRp: "App privata", chiave: "Solo noi due", lingua: "Lingua",
      portaT: "Questa app è privata", portaS: "La aprono solo i telefoni registrati, con il viso o l'impronta.", entra: "Entra", portaN: "È la prima volta su questo telefono? Apri il link di invito che hai ricevuto.",
      aspetta: "Aspetto il telefono…", no1: "Non si è aperta. Riprova.", no2: "Ancora niente. Se questo telefono non è registrato serve un invito nuovo.", usaCodice: "Usa il codice di 8 cifre", usaViso: "Usa il viso o l'impronta",
      vecchia: "Questa chiave non apre più l'app. Se ne vedi una con una data più recente scegli quella, altrimenti serve un nuovo invito.", vecchiaI: "La chiave di prima non apre più l'app. Registra di nuovo questo telefono.", senzaViso: "Questo browser non può usare il viso o l'impronta. Prova con Safari su iPhone o con Chrome su Android.",
      apro: "Apro l'app", scarico: "Scarico quello che manca.", fermo: "La rete va a rilento. Quello che è già arrivato non si perde.",
      reteT: "Serve la connessione", reteS: "La prima volta l'app va scaricata. Controlla la rete e riprova.", guastoT: "Qualcosa non si è caricato", guastoS: "Riprova tra poco. Se continua, chiudi la pagina e riaprila.", riprova: "Riprova",
      tappe: ["Numero", "Conferma", "Viso o impronta"],
      invitoT: "Registra questo telefono", invitoS: "Tra poco vedrai un numero da confrontare con chi ti ha invitato. Poi attivi il viso o l'impronta, e da lì in avanti basta quello.", comincia: "Comincia", giaS: "Questo telefono risulta già registrato. Se l'invito è per te, registralo di nuovo.", rifai: "Registralo di nuovo",
      attesaT: "Aspetto una risposta", attesaS: "Chi ti ha invitato deve tenere aperta l'app, o la pagina sul computer.", attesaL: "Ancora nessuna risposta. Scrivi a chi ti ha invitato di aprire l'app, e lascia aperta questa pagina: riprovo da solo.", attesaR: "Cerco la rete…", attesaO: "I messaggi non partono. Guarda che data e ora di questo telefono siano giuste.", lascia: "Annulla",
      numeroT: "È lo stesso numero?", numeroS: "Confrontalo con chi ti ha invitato, a voce o guardando i due schermi. Se è uguale, la conferma la dà l'altra persona.", numeroA: "Aspetto la conferma…",
      creaT: "Confermato", creaS: "Ora salva l'accesso su questo telefono.", creaB: "Usa il viso o l'impronta", crea1: "Non si è salvato. Riprova.", provaT: "Salvato", provaS: "Ancora un tocco per provarlo: da ora si entra così.", prova1: "Non è andata. Riprova.", altra: "Hai scelto un'altra chiave. Riprova con quella appena salvata.",
      chiusoT: "Questo invito non vale più", chiuso: { no: "La richiesta è stata rifiutata. Se è stato uno sbaglio, fatti mandare un altro invito.", usato: "È già stato usato, e vale per un telefono solo.", scaduto: "È scaduto. Chiedine un altro.", due: "È stato aperto da due telefoni, o da due browser, quindi è stato annullato. Chiedine un altro.", annullato: "È stato annullato. Chiedine un altro.", strano: "I conti non tornano: qualcuno potrebbe essersi messo in mezzo. Usate un invito nuovo." },
      codiceT: "Scegli un codice di 8 cifre", codiceS: "Su questo telefono il viso e l'impronta non si possono usare. Il codice vale solo qui: tienilo a mente.", codiceV: "Il codice vale solo su questo telefono: tienilo a mente.", codice: "Codice", ripeti: "Di nuovo", salva: "Salva", otto: "Servono 8 cifre.", facile: "Troppo facile da indovinare: scegline un altro.", diversi: "I due codici non sono uguali.",
      scriviT: "Scrivi il codice", scriviB: "Apri", sbagliato: (n) => (n === 1 ? "Codice sbagliato. Resta un tentativo." : `Codice sbagliato. Restano ${n} tentativi.`), finiti: "Troppi errori: il codice è stato cancellato. Serve un nuovo invito.", persa: "Il codice non è più su questo telefono. Serve un nuovo invito.",
      altroveT: (b) => `Aprila in ${b}`, altroveS: (a) => (a ? `Il browser dentro ${a} non può usare il viso o l'impronta.` : "Questo browser non può usare il viso o l'impronta."), altroveI: "Tocca i tre puntini e scegli di aprire la pagina nel browser. Oppure copia il link e incollalo in Safari.", altroveB: (b) => `Apri in ${b}`, copia: "Copia il link", copiato: "Copiato", vecchioB: "Aggiorna il browser, oppure usa Safari su iPhone e Chrome su Android. In navigazione privata l'app non si apre.",
    },
    en: {
      titolo: "Private", chiaveRp: "Private app", chiave: "Just the two of us", lingua: "Language",
      portaT: "This app is private", portaS: "Only registered phones can open it, with face or fingerprint.", entra: "Open", portaN: "First time on this phone? Open the invitation link you received.",
      aspetta: "Waiting for your phone…", no1: "That didn't work. Try again.", no2: "Still no luck. If this phone isn't registered, you need a new invitation.", usaCodice: "Use the 8-digit code", usaViso: "Use face or fingerprint",
      vecchia: "This key no longer opens the app. If you see one with a later date, choose that. Otherwise you need a new invitation.", vecchiaI: "The old key no longer opens the app. Register this phone again.", senzaViso: "This browser can't use face or fingerprint. Try Safari on iPhone or Chrome on Android.",
      apro: "Opening the app", scarico: "Downloading what's missing.", fermo: "The connection is slow. What has already arrived is kept.",
      reteT: "You need a connection", reteS: "The app has to be downloaded the first time. Check your connection and try again.", guastoT: "Something didn't load", guastoS: "Try again in a moment. If it keeps happening, close the page and open it again.", riprova: "Try again",
      tappe: ["Number", "Confirmation", "Face or fingerprint"],
      invitoT: "Register this phone", invitoS: "In a moment you'll see a number to compare with the person who invited you. Then you turn on face or fingerprint, and that's all you'll need from now on.", comincia: "Start", giaS: "This phone is already registered. If the invitation is for you, register it again.", rifai: "Register it again",
      attesaT: "Waiting for a reply", attesaS: "The person who invited you needs to keep the app open, or the page on their computer.", attesaL: "No reply yet. Ask the person who invited you to open the app, and keep this page open: it retries by itself.", attesaR: "Looking for a connection…", attesaO: "Messages aren't going out. Check that this phone's date and time are right.", lascia: "Cancel",
      numeroT: "Is it the same number?", numeroS: "Compare it with the person who invited you, out loud or by looking at both screens. If it matches, they confirm it on their side.", numeroA: "Waiting for them to confirm…",
      creaT: "Confirmed", creaS: "Now save your sign-in on this phone.", creaB: "Use face or fingerprint", crea1: "It wasn't saved. Try again.", provaT: "Saved", provaS: "One more tap to try it: this is how you'll get in from now on.", prova1: "That didn't work. Try again.", altra: "You picked a different key. Try again with the one you just saved.",
      chiusoT: "This invitation no longer works", chiuso: { no: "The request was turned down. If that was a mistake, ask for another invitation.", usato: "It has already been used, and it only works for one phone.", scaduto: "It has expired. Ask for another one.", due: "Two phones or two browsers opened it, so it was cancelled. Ask for another one.", annullato: "It was cancelled. Ask for another one.", strano: "Something doesn't add up: someone may be interfering. Use a new invitation." },
      codiceT: "Choose an 8-digit code", codiceS: "Face and fingerprint can't be used on this phone. The code only works here, so remember it.", codiceV: "The code only works on this phone, so remember it.", codice: "Code", ripeti: "Once more", salva: "Save", otto: "It needs 8 digits.", facile: "Too easy to guess: choose another one.", diversi: "The two codes don't match.",
      scriviT: "Enter your code", scriviB: "Open", sbagliato: (n) => (n === 1 ? "Wrong code. One try left." : `Wrong code. ${n} tries left.`), finiti: "Too many wrong tries: the code has been deleted. You need a new invitation.", persa: "The code is no longer on this phone. You need a new invitation.",
      altroveT: (b) => `Open it in ${b}`, altroveS: (a) => (a ? `The browser inside ${a} can't use face or fingerprint.` : "This browser can't use face or fingerprint."), altroveI: "Tap the three dots and choose to open the page in your browser. Or copy the link and paste it into Safari.", altroveB: (b) => `Open in ${b}`, copia: "Copy the link", copiato: "Copied", vecchioB: "Update the browser, or use Safari on iPhone and Chrome on Android. The app doesn't open in private browsing.",
    },
    zh: {
      titolo: "私人", chiaveRp: "私人 App", chiave: "只有我們兩個", lingua: "語言",
      portaT: "這是私人 App", portaS: "只有登記過的手機能打開，用臉部或指紋就行。", entra: "打開", portaN: "第一次在這支手機上打開嗎？請點開你收到的邀請連結。",
      aspetta: "等待手機回應…", no1: "沒有打開，請再試一次。", no2: "還是打不開。如果這支手機還沒登記，就需要新的邀請。", usaCodice: "改用 8 位數密碼", usaViso: "改用臉部或指紋",
      vecchia: "這把鑰匙已經打不開 App 了。如果看到日期比較新的，請選那一把，不然就需要新的邀請。", vecchiaI: "之前的鑰匙已經打不開 App 了，請重新登記這支手機。", senzaViso: "這個瀏覽器不能使用臉部或指紋。iPhone 請用 Safari，Android 請用 Chrome。",
      apro: "正在打開 App", scarico: "正在下載缺少的內容。", fermo: "網路有點慢，已經下載的部分會保留。",
      reteT: "需要網路連線", reteS: "第一次使用要先下載 App。請檢查網路後再試一次。", guastoT: "有些內容沒有載入", guastoS: "請稍後再試。如果還是不行，關掉這一頁再重新打開。", riprova: "再試一次",
      tappe: ["數字", "確認", "臉部或指紋"],
      invitoT: "登記這支手機", invitoS: "等一下會出現一組數字，請和邀請你的人核對。接著啟用臉部或指紋，以後這樣就能打開。", comincia: "開始", giaS: "這支手機已經登記過了。如果這個邀請是給你的，請重新登記。", rifai: "重新登記",
      attesaT: "等待回應", attesaS: "邀請你的人要先打開 App，或電腦上的登記頁面。", attesaL: "還沒有回應。請對方打開 App，這一頁先不要關，會自動再試。", attesaR: "正在連線…", attesaO: "訊息送不出去，請檢查這支手機的日期和時間是否正確。", lascia: "取消",
      numeroT: "數字一樣嗎？", numeroS: "和邀請你的人核對，用說的或直接看兩邊的螢幕都可以。如果一樣，就由對方按下確認。", numeroA: "等待對方確認…",
      creaT: "確認好了", creaS: "現在把打開的方式存到這支手機。", creaB: "使用臉部或指紋", crea1: "沒有存成功，請再試一次。", provaT: "存好了", provaS: "再按一次試試看，以後就是這樣打開。", prova1: "沒有成功，請再試一次。", altra: "你選到另一把鑰匙了，請選剛剛儲存的那一把。",
      chiusoT: "這個邀請已經失效", chiuso: { no: "對方拒絕了這次登記。如果是按錯，請對方再傳一個邀請。", usato: "邀請已經用過了，只能給一支手機使用。", scaduto: "邀請已經過期，請對方再傳一個。", due: "有兩支手機或兩個瀏覽器打開了同一個邀請，所以已經取消。請對方再傳一個。", annullato: "邀請已經取消，請對方再傳一個。", strano: "資料對不起來，可能有人從中攔截。請改用新的邀請。" },
      codiceT: "設定 8 位數密碼", codiceS: "這支手機不能使用臉部或指紋。密碼只在這裡有效，請記好。", codiceV: "密碼只在這支手機上有效，請記好。", codice: "密碼", ripeti: "再輸入一次", salva: "儲存", otto: "需要 8 位數字。", facile: "太容易被猜到了，請換一組。", diversi: "兩次輸入的密碼不一樣。",
      scriviT: "輸入密碼", scriviB: "打開", sbagliato: (n) => `密碼錯誤，還可以試 ${n} 次。`, finiti: "錯誤次數太多，密碼已經刪除，需要新的邀請。", persa: "這支手機上已經沒有密碼了，需要新的邀請。",
      altroveT: (b) => `請用 ${b} 打開`, altroveS: (a) => (a ? `${a} 內建的瀏覽器不能使用臉部或指紋。` : "這個瀏覽器不能使用臉部或指紋。"), altroveI: "點一下「⋯」，選擇在瀏覽器中打開。也可以複製連結，貼到 Safari。", altroveB: (b) => `用 ${b} 打開`, copia: "複製連結", copiato: "已複製", vecchioB: "請更新瀏覽器，或在 iPhone 用 Safari、在 Android 用 Chrome。無痕模式無法打開這個 App。",
    },
  };

  /* --- attrezzi --- */
  const BASE = new URL("./", location.href.replace(/[?#].*$/, "")), NOME = "ingresso " + BASE.pathname, CX = NOME + " x", INDICE = BASE.href + "x/indice.bin", ua = navigator.userAgent;
  const android = /Android/i.test(ua), ios = /iP(hone|ad|od)/.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1), SW = navigator.serviceWorker, attesa = (ms) => new Promise((r) => setTimeout(r, ms)), entro = (p, ms) => Promise.race([p, attesa(ms).then(() => null)]), uguali = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const h = (tag, a, ...figli) => { const e = document.createElement(tag); for (const k in a || {}) { const v = a[k]; if (v == null || v === false) continue; if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v === true ? "" : v); } e.append(...figli.flat(5).filter((x) => x != null && x !== false && x !== "")); return e; };
  /* senza Blob: nel motore di Safari la sua lettura ogni tanto fallisce */
  const apriZip = async (u) => { const s = new DecompressionStream("gzip"), w = s.writable.getWriter(), r = s.readable.getReader(), no = () => {}, l = []; w.write(u).catch(no); w.close().catch(no); for (let x; !(x = await r.read()).done; ) l.push(x.value); return unisci(...l); };

  /* --- memoria del telefono: "g" cose del guscio, "c" memoria dell'app, sempre cifrata --- */
  let db = null; const ram = {};
  const banca = () => db || (db = new Promise((ok, no) => {
    const q = indexedDB.open(NOME, 1), t = setTimeout(() => no(new Error("memoria ferma")), 4000);
    q.onupgradeneeded = () => { q.result.createObjectStore("g"); q.result.createObjectStore("c"); };
    q.onsuccess = () => { clearTimeout(t); const d = q.result; d.onversionchange = () => { d.close(); db = null; }; d.onclose = () => { db = null; }; ok(d); }; q.onerror = () => { clearTimeout(t); no(q.error); };
  }).catch((e) => { db = null; throw e; }));
  async function io(dove, modo, f) {
    for (let giro = 0; ; giro++) try { const d = await banca(); return await new Promise((ok, no) => { const t = d.transaction(dove, modo), s = t.objectStore(dove); let r; f(s, (v) => { r = v; }); t.oncomplete = () => ok(r); t.onabort = t.onerror = () => no(t.error || new Error("memoria")); }); }
      catch (e) { if (giro || !e || e.name !== "InvalidStateError") throw e; db = null; }
  }
  const G = {
    get: (k) => io("g", "readonly", (s, r) => { s.get(k).onsuccess = (e) => r(e.target.result); }).then((v) => (v === undefined ? ram[k] : v), () => ram[k]),
    set: (k, v) => { if (v == null) delete ram[k]; return io("g", "readwrite", (s) => { if (v == null) s.delete(k); else s.put(v, k); }).catch(() => { if (v != null) ram[k] = v; }); },
    /* legge e cambia in un colpo solo: due schede aperte non si pestano i piedi */
    cambia: (k, f) => io("g", "readwrite", (s, r) => { s.get(k).onsuccess = (e) => { const v = f(e.target.result); if (v == null) s.delete(k); else s.put(v, k); r(v); }; }).catch(() => { const v = f(ram[k]); if (v == null) delete ram[k]; else ram[k] = v; return v; }),
  };

  /* --- chiavi che nascono da K --- */
  const deriva = async (base, info, bit) => new Uint8Array(await SU.deriveBits({ name: "HKDF", hash: "SHA-256", salt: te.encode("ingresso/1"), info: te.encode(info) }, base, bit || 256));
  const MAGIA = [0x89, 0x49, 0x4e, 0x31];
  /* null: non è un indice (per esempio la pagina di accesso di un wifi); false: è un indice, ma questa chiave non lo apre */
  async function leggiIndice(base, buf) {
    const u = new Uint8Array(buf); if (u.length < 40 || MAGIA.some((b, i) => u[i] !== b)) return null;
    const k = await aes(await deriva(base, "indice")); let z; try { z = await dissigilla(k, u.slice(4), "indice"); } catch (e) { return false; }
    return JSON.parse(td.decode(await apriZip(z)));
  }

  /* --- CASSA: la memoria dell'app, cifrata. Si legge tutta prima di partire, così get risponde subito; set scrive appena può --- */
  async function Cassa(base, prima) {
    const chiavi = async (seme) => ({ a: await aes(await nasce(seme, "ingresso/1", "memoria-dati", 256)), n: await SU.importKey("raw", await nasce(seme, "ingresso/1", "memoria-nomi", 256), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]) });
    const K = await chiavi(await deriva(base, "memoria")), M = new Map(), sporchi = new Set(), nome = async (k) => hex(new Uint8Array(await SU.sign("HMAC", K.n, te.encode(k)))).slice(0, 32); let gira = null;
    const righe = await io("c", "readonly", (s, r) => { const l = []; r(l); s.openCursor().onsuccess = (e) => { const c = e.target.result; if (c) { l.push([c.key, c.value]); c.continue(); } }; }).catch(() => []);
    /* dopo un cambio di chiave la memoria di prima si rilegge con la vecchia e si riscrive con la nuova */
    const vecchie = [], lasciate = []; for (const p of prima || []) vecchie.push(await chiavi(un64(p)));
    for (const [id, v] of righe) {
      for (const k of [K, ...vecchie]) { try { const [c, x] = JSON.parse(td.decode(await dissigilla(k.a, v, id))); if (k === K || !M.has(c)) M.set(c, x); if (k !== K) { sporchi.add(c); lasciate.push(id); } break; } catch (e) { /* non è di questa chiave */ } }
    }
    async function scrivi() { while (sporchi.size) { const k = sporchi.values().next().value; sporchi.delete(k); const id = await nome(k), v = M.has(k) ? await sigilla(K.a, te.encode(JSON.stringify([k, M.get(k)])), id) : null; await io("c", "readwrite", (s) => { if (v) s.put(v, id); else s.delete(id); }).catch(() => { /* piena o vietata: si va avanti senza salvare */ }); } }
    const parte = (k) => { if (k != null) sporchi.add(k); if (!gira) gira = scrivi().finally(() => { gira = null; if (sporchi.size) parte(); }); };
    const C = { get: (k) => (M.has(String(k)) ? M.get(String(k)) : null), set: (k, v) => { k = String(k); v = String(v); if (M.get(k) === v) return; M.set(k, v); parte(k); }, del: (k) => { k = String(k); if (M.delete(k)) parte(k); }, chiavi: () => [...M.keys()], pronta: async () => { while (gira) await gira; } };
    if (sporchi.size) { parte(); C.pronta().then(() => io("c", "readwrite", (s) => lasciate.forEach((id) => s.delete(id)))).catch(() => {}); } return C;
  }
  /* chi scrive ancora in localStorage finisce nella CASSA lo stesso: sul telefono non resta niente di leggibile */
  function finta(C) {
    const f = { getItem: (k) => C.get(k), setItem: (k, v) => C.set(k, v), removeItem: (k) => C.del(k), clear: () => C.chiavi().forEach(C.del), key: (i) => C.chiavi()[i] || null };
    return new Proxy(f, { get: (t, k) => (k === "length" ? C.chiavi().length : typeof k !== "string" || k in t ? t[k] : C.get(k) == null ? undefined : C.get(k)), set: (t, k, v) => { C.set(k, v); return true; }, has: (t, k) => k in t || C.get(k) != null, deleteProperty: (t, k) => { C.del(k); return true; }, ownKeys: () => C.chiavi(), getOwnPropertyDescriptor: (t, k) => (C.get(k) == null ? undefined : { value: C.get(k), writable: true, enumerable: true, configurable: true }) });
  }

  /* --- sessione: sopravvive a un ricaricamento, chiusa a chiave anche lei. Finisce quando l'app resta nascosta troppo a lungo --- */
  let minuti = 15, aperto = null, nascosta = 0, chiudo = false, chiedendo = false;
  /* "via": da quando è nascosta. "vivo": ultimo battito mentre era davanti; serve se il browser muore di colpo e riapre la scheda giorni dopo */
  const batti = () => { try { sessionStorage.setItem("ingresso.vivo", String(Date.now())); } catch (e) { /* vietata */ } }; setInterval(() => { if (aperto && !document.hidden) batti(); }, 30000);
  const troppo = (k) => { const q = +sessionStorage.getItem(k || "ingresso.via") || 0, p = Date.now() - q; return !!q && (p < 0 || p > minuti * 6e4); };
  async function ricorda() {
    if (!minuti || !aperto) return; try {
      let k = await G.get("sessione"); if (!k) { k = await SU.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]); k = await G.cambia("sessione", (x) => x || k); }
      sessionStorage.setItem("ingresso", b64(await sigilla(k, unisci(te.encode(aperto.come), aperto.dati), "sessione"))); batti();
    } catch (e) { /* senza memoria di sessione si richiede il viso al prossimo ricaricamento */ }
  }
  async function ricordata() { try { const s = sessionStorage.getItem("ingresso"), k = s && !troppo() && !troppo("ingresso.vivo") && (await G.get("sessione")); if (!k) return null; const u = await dissigilla(k, un64(s), "sessione"); return { come: td.decode(u.slice(0, 1)), dati: u.slice(1) }; } catch (e) { return null; } }
  const dimentica = () => { try { for (const k of ["ingresso", "ingresso.via", "ingresso.vivo"]) sessionStorage.removeItem(k); } catch (e) { /* vietata */ } return G.set("sessione", null); };
  const schede = "BroadcastChannel" in window ? new BroadcastChannel(NOME) : null; if (schede) schede.onmessage = (e) => { if (e.data === "chiudi" && aperto) blocca(true); };
  async function blocca(eco) {
    if (chiudo) return; chiudo = true; const C = window.CASSA; if (SW && SW.controller) SW.controller.postMessage({ t: "chiudi" }); if (schede && eco !== true) schede.postMessage("chiudi");
    await Promise.race([Promise.all([dimentica(), C && C.pronta ? C.pronta() : 0]), attesa(1200)]); aperto = null; location.reload();
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { if (chiedendo) return; try { sessionStorage.setItem("ingresso.via", String(Date.now())); } catch (e) { /* vietata */ } if (aperto) { batti(); clearTimeout(nascosta); nascosta = setTimeout(() => { if (document.hidden && aperto) blocca(); }, Math.max(1500, minuti * 6e4)); } return; }
    clearTimeout(nascosta); if (aperto && troppo()) { document.documentElement.style.display = "none"; blocca(); return; } try { sessionStorage.removeItem("ingresso.via"); } catch (e) { /* vietata */ }
    if (nuovo) nuovo.sveglia(); if (aperto && Date.now() - visto > 6e5) novita().catch(() => {});
  });
  addEventListener("pageshow", (e) => { if (e.persisted && aperto && troppo()) blocca(); }); addEventListener("online", () => { if (nuovo) nuovo.sveglia(); });

  /* --- file cifrati --- */
  /* i file con una lingua (le voci) servono solo a chi usa quella: gli altri telefoni non li scaricano e, se la lingua cambia, li buttano */
  let parlata = ""; const via = (v) => BASE.href + "x/" + v.x + ".bin", unici = (ix, tutto) => [...new Map(Object.values(ix.file).filter((v) => v.subito || (tutto && (!v.lingua || v.lingua === parlata))).map((v) => [v.x, v])).values()];
  const mancano = async (c, ix, tutto) => { const ho = new Set((await c.keys()).map((r) => r.url)); return unici(ix, tutto).filter((v) => !ho.has(via(v))); };
  /* se per 25 secondi non arriva niente si lascia perdere: una rete che si ferma a metà non deve tenere la pagina appesa */
  async function tira(u, cache, passo) {
    const stop = new AbortController(); let t = 0; const vivo = () => { clearTimeout(t); t = setTimeout(() => stop.abort(), 25000); }; vivo();
    try { const r = await fetch(u, { cache, signal: stop.signal }); if (!r.ok) return null; const l = r.body.getReader(), pezzi = []; for (;;) { const { done, value } = await l.read(); if (done) return unisci(...pezzi); vivo(); pezzi.push(value); passo(value.length); } } finally { clearTimeout(t); }
  }
  async function scarica(c, ix, tutto, avanza) {
    const l = await mancano(c, ix, tutto), peso = l.reduce((n, v) => n + v.peso, 0); let i = 0, fatto = 0, male = 0; if (avanza && l.length) avanza(0);
    /* dopo tre file falliti la rete non c'è: inutile provare tutti gli altri */ const uno = async () => { while (i < l.length && male < 3) { const v = l[i++]; let ok = false; for (const cache of ["no-store", "reload"]) { let mio = 0; try { const b = await tira(via(v), cache, (n) => { mio += n; fatto += n; if (avanza) avanza(Math.min(1, fatto / (peso || 1))); }); if (b && b.length === v.peso) { ok = true; await c.put(via(v), new Response(b, { headers: { "content-type": "application/octet-stream" } })).catch(() => { /* spazio finito: lo riprenderà dalla rete chi lo usa */ }); break; } } catch (e) { /* rete caduta o ferma */ } fatto -= mio; } if (!ok) male++; } };
    await Promise.all(Array.from({ length: tutto ? 2 : 6 }, uno)); return !male;
  }
  let visto = 0, rete = null; const prendiIndice = () => { visto = Date.now(); return (rete = fetch(INDICE, { cache: "no-cache" }).then((r) => (r.ok ? r.arrayBuffer() : null)).catch(() => null)); };
  /* l'indice nuovo vale solo quando i file che servono per partire ci sono tutti: se la rete è lenta o cade si apre la versione di prima, intera */
  async function scegli(base, avanza) {
    const c = await caches.open(CX), vecchio = await c.match(INDICE).then((r) => r && r.arrayBuffer()), quanto = vecchio ? 2500 : 20000; let nuovo = await entro(!rete || Date.now() - visto > 60000 ? prendiIndice() : rete, quanto);
    /* la prima volta non c'è una versione a cui tornare: si aspetta di più, e se la richiesta fatta all'arrivo era andata male se ne fa un'altra */ if (!nuovo && !vecchio) nuovo = await entro(prendiIndice(), quanto);
    const a = nuovo && (await leggiIndice(base, nuovo)), b = vecchio && (await leggiIndice(base, vecchio)); if (a === false || (b === false && !a)) throw new Error("chiave");
    const posa = async (raw) => { await c.put(INDICE, new Response(raw)).catch(() => {}); };
    if (a) { const pronta = b && b.versione !== a.versione && !(await mancano(c, b)).length; if (await (pronta ? entro(scarica(c, a, false, avanza), 8000) : scarica(c, a, false, avanza))) { await posa(nuovo); return { ix: a }; } }
    if (b && (await scarica(c, b, false, avanza))) return { ix: b, tardi: true }; throw new Error("rete");
  }
  /* con l'app aperta: se è uscita una versione nuova la si scarica e si avvisa l'app, che propone di ricaricare */
  async function novita() {
    const { base, ix } = aperto, buf = await prendiIndice(), n = buf && (await leggiIndice(base, buf)); if (!n || n.versione === ix.versione || aperto.detta === n.versione) return;
    const c = await caches.open(CX); if (!(await scarica(c, n))) return; await c.put(INDICE, new Response(buf)); aperto.detta = n.versione; dispatchEvent(new CustomEvent("ingresso:nuova"));
  }
  /* il resto dell'app si scarica con calma, poi si buttano i file che non servono più */
  let inFila = Promise.resolve(); const completa = (comunque) => (inFila = inFila.then(() => completaOra(comunque), () => completaOra(comunque)));
  async function completaOra(comunque) {
    const { ix } = aperto, c = await caches.open(CX), avaro = !comunque && navigator.connection && navigator.connection.saveData; if (!avaro && (await scarica(c, ix, true)) && !aperto.detta) { const buoni = new Set(unici(ix, true).map(via)); buoni.add(INDICE); for (const r of await c.keys()) if (!buoni.has(r.url)) await c.delete(r); }
  }

  /* --- guardia: il service worker deve essere il nostro, acceso e padrone di questa pagina --- */
  const registro = SW ? SW.register("sw.js").catch(() => null) : null;
  if (SW) { /* solo messaggi veri del service worker: uno inventato da uno script della pagina ha isTrusted falso */ SW.addEventListener("message", (e) => { if (e.isTrusted && e.data && e.data.t === "chiave?" && e.ports[0]) e.ports[0].postMessage(aperto && !chiudo ? { K: aperto.dati.slice(2, 34), indice: { file: aperto.ix.file, mappa: aperto.ix.mappa } } : null); }); if (SW.startMessages) SW.startMessages(); }
  const saluta = (w) => new Promise((ok) => { const m = new MessageChannel(); m.port1.onmessage = (e) => ok(!!(e.data && e.data.v)); setTimeout(() => ok(false), 2500); w.postMessage({ t: "ciao" }, [m.port2]); });
  async function guardia() {
    const reg = await registro; if (!reg) throw new Error("guardia");
    for (let giro = 0; giro < 6; giro++) {
      if (SW.controller && (await saluta(SW.controller))) return; const cambio = new Promise((ok) => SW.addEventListener("controllerchange", ok, { once: true }));
      if (!SW.controller && reg.active) reg.active.postMessage({ t: "prendi" }); else reg.update().catch(() => {}); await Promise.race([cambio, attesa(4000)]);
    }
    throw new Error("guardia");
  }

  /* --- viso o impronta --- */
  const conPasskey = !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.get); let sensore = conPasskey, cadute = 0, annulla = null;
  if (conPasskey && PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then((v) => { sensore = !!v; }, () => {});
  /* niente attese prima della chiamata: Safari la accetta solo dentro il tocco */
  function chiediViso() {
    if (annulla) annulla.abort(); const mio = (annulla = new AbortController()); chiedendo = true;
    return navigator.credentials.get({ signal: mio.signal, publicKey: { challenge: caso(32), rpId: location.hostname, allowCredentials: [], userVerification: "required", timeout: 120000, hints: ["client-device"] } })
      .then((c) => { const u = c && c.response && c.response.userHandle; if (!u || !u.byteLength) throw new Error("senza chiave"); return new Uint8Array(u); }).finally(() => { if (annulla === mio) { annulla = null; chiedendo = false; } });
  }
  function creaViso(dati) {
    const n = T().chiave + " · " + new Date().toLocaleDateString(LINGUE[lingua][1], { day: "numeric", month: "short", year: "numeric" }); chiedendo = true;
    return navigator.credentials.create({ publicKey: { rp: { id: location.hostname, name: T().chiaveRp }, user: { id: dati, name: n, displayName: n }, challenge: caso(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], attestation: "none", timeout: 120000, hints: ["client-device"], authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "required", requireResidentKey: true, userVerification: "required" } } }).finally(() => { chiedendo = false; });
  }

  /* --- ripiego: codice di 8 cifre. Serve anche una chiave che il browser non lascia uscire, quindi vale solo su questo telefono --- */
  const GIRI = 1000000, facile = (c) => new Set(c).size < 4 || "01234567890123456789".includes(c) || "98765432109876543210".includes(c) || c.slice(0, 4) === c.slice(4);
  const daCodice = async (c, sale, giri) => aes(new Uint8Array(await SU.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: sale, iterations: giri }, await SU.importKey("raw", te.encode(c), "PBKDF2", false, ["deriveBits"]), 256)));
  async function creaCodice(dati, c) { const sale = caso(16), chiave = await SU.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]); await G.set("codice", { sale, giri: GIRI, chiave, errori: 0, x: await sigilla(chiave, await sigilla(await daCodice(c, sale, GIRI), dati, "codice"), "codice") }); }
  /* l'errore si conta prima di provare: chiudere la pagina a metà non regala tentativi */
  async function provaCodice(c) {
    const r = await G.cambia("codice", (v) => { if (v) v.errori++; return v; }); if (!r) return { persa: true };
    try { const dati = await dissigilla(await daCodice(c, r.sale, r.giri), await dissigilla(r.chiave, r.x, "codice"), "codice"); await G.cambia("codice", (v) => { if (v) v.errori = 0; return v; }); return { dati }; }
    catch (e) { if (r.errori >= 8) await G.set("codice", null); return { restano: Math.max(0, 8 - r.errori) }; }
  }

  /* --- apertura --- */
  /* il pulsante per riprovare compare solo quando da un po' non si muove niente */
  let fermo = 0, ferma = false, parte = null; const segna = (si) => { ferma = si; const e = document.querySelector(".fermo"); if (e) e.hidden = !si; }, lento = () => { segna(false); clearTimeout(fermo); fermo = setTimeout(segna, 20000, true); };
  const avanti = (p) => { lento(); parte = p; const b = document.querySelector("progress"); if (b) { b.hidden = false; b.value = p; const s = document.querySelector(".scarico"); if (s) s.hidden = false; } };
  async function entra(dati, come) {
    if (!(dati.length === 34 || dati.length === 50) || dati[0] !== 1 || dati[1] > 1) return mostra("porta", { avviso: "vecchia" });
    parte = null; mostra("apro", {}); lento(); try {
      const base = await SU.importKey("raw", dati.slice(2, 34), "HKDF", false, ["deriveBits"]), { ix, tardi } = await scegli(base, avanti); aperto = { dati, come, base, ix, impronta: hex(await deriva(base, "impronta", 64)) };
      await guardia(); const C = await Cassa(base, ix.prima), tel = await G.get("telefono"), nota = tel && JSON.stringify(tel); /* nome e data di questo telefono: si tolgono da fuori solo quando nella memoria cifrata ci sono davvero */ if (nota) { if (C.get("ingresso.telefono") === nota) await G.set("telefono", null); else C.set("ingresso.telefono", nota); } trasloca(C, ix.pulisci || {}); await ricorda();
      window.CASSA = Object.freeze(C); try { Object.defineProperty(window, "localStorage", { configurable: true, value: finta(C) }); } catch (e) { /* resta quella vera */ }
      window.CHIAVI = Object.freeze(dati[1] ? { ruolo: "b", r: ix.stanza } : { ruolo: "a", k: b64(dati.slice(34, 50)), r: ix.stanza }); window.INGRESSO = servizi(C); insisti();
      await pagina(); setTimeout(() => dopo(tardi).catch(() => {}), 5000);
    } catch (e) {
      const m = String(e && e.message); aperto = null; if (m === "chiave") { registrato = false; codiceQui = false; await Promise.all([dimentica(), G.set("registrato", null), G.set("codice", null)]); const i = invito(); return i ? mostra("invito", { ...i, avviso: "vecchiaI" }) : mostra("porta", { avviso: "vecchia" }); } mostra(m === "rete" ? "senza" : "guasto", {});
    }
  }
  /* se il browser spegne la guardia mentre risponde, la richiesta cade: per i file di questo sito si ripete da sola */
  function insisti() {
    const f = window.fetch.bind(window); window.fetch = async (q, o) => {
      const r = q instanceof Request, u = r ? q.url : new URL(q, document.baseURI).href, mia = u.startsWith(BASE.href) && /^get$/i.test((o && o.method) || (r ? q.method : "get")), sig = (o && o.signal) || (r && q.signal);
      for (let n = 1; ; n++) try { return await f(q, o); } catch (e) { if (!mia || n > 3 || (sig && sig.aborted)) throw e; await attesa(150 * n); }
    };
  }
  /* quello che l'app aveva lasciato in chiaro prima di avere un ingresso */
  function trasloca(C, p) {
    try { for (const k of Object.keys(localStorage)) if ((p.memoria || []).some((x) => k.startsWith(x))) { if (C.get(k) == null) C.set(k, localStorage.getItem(k)); localStorage.removeItem(k); } } catch (e) { /* vietata */ }
    caches.keys().then((l) => l.forEach((k) => { if ((p.cache || []).some((x) => k.startsWith(x))) caches.delete(k); })).catch(() => {});
  }
  /* la pagina vera prende il posto del guscio nello stesso documento; gli script partono nell'ordine in cui sono scritti */
  async function pagina() {
    const r = await fetch(BASE.href + "index.html", { cache: "no-store" }); if (!r.ok || r.headers.get("x-cassa") !== "1") throw new Error("pagina"); const d = new DOMParser().parseFromString(await r.text(), "text/html"), script = [...d.querySelectorAll("script[src]")]; d.querySelectorAll("script").forEach((s) => s.remove());
    const buio = matchMedia("(prefers-color-scheme: dark)").matches, velo = h("div", { style: `position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;background:${buio ? "#101916" : "#f3f5f1"}` }, h("div", { style: `width:14px;height:14px;border-radius:50%;background:${buio ? "#9ad4bf" : "#1d4a3d"}` }));
    document.documentElement.append(velo); const copia = (n) => document.importNode(n, true), veste = (da, a) => { for (const x of [...a.attributes]) a.removeAttribute(x.name); for (const x of da.attributes) a.setAttribute(x.name, x.value); }, capo = [...d.head.childNodes].map(copia); let rotto = false;
    const fogli = Promise.all(capo.filter((n) => n.nodeName === "LINK" && /\bstylesheet\b/i.test(n.rel)).map((n) => new Promise((ok) => { n.onload = ok; n.onerror = () => { rotto = true; ok(); }; })));
    veste(d.documentElement, document.documentElement); document.head.replaceChildren(...capo); veste(d.body, document.body); document.body.replaceChildren(...[...d.body.childNodes].map(copia)); history.replaceState(null, "", pulito()); await Promise.race([fogli, attesa(8000)]);
    try { if (rotto) throw new Error("stile"); await Promise.all(script.map((s) => new Promise((ok, no) => { const e = document.createElement("script"); for (const x of s.attributes) if (!/^(async|defer)$/i.test(x.name)) e.setAttribute(x.name, x.value); e.async = false; e.onload = ok; e.onerror = () => no(new Error("script")); document.body.append(e); }))); }
    catch (e) { /* un pezzo non è arrivato: l'app sarebbe zoppa. Si riparte da capo una volta, poi si dice */
      if (!sessionStorage.getItem("ingresso.giro")) { sessionStorage.setItem("ingresso.giro", "1"); await window.CASSA.pronta(); location.reload(); return new Promise(() => {}); }
      document.head.replaceChildren(h("meta", { name: "viewport", content: "width=device-width, initial-scale=1, viewport-fit=cover" }), h("link", { rel: "stylesheet", href: "ingresso.css" })); document.body.replaceChildren(h("main", { id: "ingresso" })); velo.remove(); throw e;
    }
    sessionStorage.removeItem("ingresso.giro"); requestAnimationFrame(() => requestAnimationFrame(() => velo.remove())); setTimeout(() => velo.remove(), 1000);
  }
  /* nell'indirizzo non restano né l'invito né il parametro che serve a LINE */
  const pulito = () => { const q = new URLSearchParams(location.search); q.delete("openExternalBrowser"); const s = q.toString(); return BASE.pathname + (s ? "?" + s : ""); };
  async function dopo(tardi) {
    if (navigator.storage && navigator.storage.persist && (navigator.userAgentData || ios)) navigator.storage.persist().catch(() => {});
    const c = await G.get("conferma"); if (c) { if (c.scade > Date.now()) { await firma(); const k = await Canale(un64(c.t), { scade: c.scade }, () => {}); await k.manda(c.q, 5, c.x); const si = await k.arrivato(15000); k.fine(); if (si) await G.set("conferma", null); } else await G.set("conferma", null); }
    await completa(); if (tardi) await novita();
  }
  /* quello che serve al modulo accesso.js dentro l'app. La chiave non esce da qui: esce solo già chiusa per il telefono approvato */
  function servizi(C) {
    let sicuro = 0; return Object.freeze({
      telefono: () => { try { return JSON.parse(C.get("ingresso.telefono")); } catch (e) { return null; } }, blocca: () => blocca(), minuti: () => minuti,
      /* impronta della chiave: dalla chiave si ricava, al contrario no. Serve a sapere quali telefoni valgono ancora dopo un cambio */
      impronta: () => aperto.impronta,
      /* quanti byte dell'app mancano ancora su questo telefono, e scaricarli adesso anche con il risparmio dati */
      scorta: async () => (await mancano(await caches.open(CX), aperto.ix, true)).reduce((n, v) => n + v.peso, 0), prendi: () => completa(true),
      /* la lingua dell'app: decide quali voci tenere pronte senza rete */ lingua: (l) => { if (l === parlata) return; parlata = l; completa().catch(() => {}); },
      cambia: async (n) => { if (![0, 15, 60].includes(n)) return; minuti = n; await G.set("minuti", n); if (n) await ricorda(); else await dimentica(); },
      /* prima di far entrare un telefono si chiede di nuovo il viso: l'app potrebbe essere aperta in mano a un altro */
      conferma: async () => { if (aperto.come !== "p") { sicuro = Date.now(); return true; } try { if (!uguali((await chiediViso()).slice(2, 34), aperto.dati.slice(2, 34))) return false; sicuro = Date.now(); return true; } catch (e) { return false; } },
      consegna: async (chiave, chi) => { if (Date.now() - sicuro > 6e4) throw new Error("manca la conferma"); sicuro = 0; const u = unisci(new Uint8Array([1, 1]), aperto.dati.slice(2, 34)); return sigilla(chiave, u, chi); },
    });
  }

  /* --- registrazione --- */
  let nuovo = null, tardi = 0, turno = 0; const firma = () => (window.Schnorr ? null : new Promise((ok, no) => { document.head.append(h("script", { src: "vendor/firma.js", onload: ok, onerror: () => no(new Error("firma")) })); }));
  const nomeTelefono = async () => { let m = ""; try { m = (await navigator.userAgentData.getHighEntropyValues(["model"])).model || ""; } catch (e) { /* solo Chrome lo dice */ } return ios ? (/iPhone|iPod/.test(ua) ? "iPhone" : "iPhone/iPad") : android ? ("Android " + m).trim() : "Computer"; };
  async function registra(t) {
    let muta = "truefalse"; const mio = ++turno; cadute = 0; mostra("attesa", {}); clearTimeout(tardi); tardi = setTimeout(() => { if (ora[0] === "attesa") mostra("attesa", { lungo: true }); }, 15000);
    const memoria = { get: () => G.get("registra"), set: (v) => G.set("registra", v), fissa: (v) => G.cambia("registra", (x) => (x && x.t === v.t && Date.now() - x.quando < GIORNI2 ? x : v)) };
    try { await firma(); const n = await Nuovo({ t, nome: await nomeTelefono(), memoria, rete: (k) => { const s = `${!k}${!!(nuovo && nuovo.respinto())}`; if (mio === turno && s !== muta) { muta = s; if (ora[0] === "attesa") disegna(); } }, su: (fase, x) => { if (fase === "attesa" || mio !== turno) return; clearTimeout(tardi); cadute = 0; if (fase === "chiuso") { nuovo = null; history.replaceState(null, "", pulito()); } mostra(fase === "dati" ? (x.fatta ? "prova" : "crea") : fase, x); } }); if (mio !== turno) return n.lascia(); /* annullato mentre si collegava */ nuovo = n.finito() ? null : n; if (nuovo && ora[0] === "attesa") disegna(); }
    catch (e) { if (mio === turno) mostra("guasto", {}); }
  }
  async function concludi(dati, come) {
    const n = nuovo, inviata = n.fine(come); nuovo = null; await Promise.all([G.set("registrato", 1), G.set("telefono", { id: n.q, nome: n.nome, data: Date.now(), come })]); if (come === "passkey") await G.set("codice", null); inviata.then((c) => G.set("conferma", c), () => {});
    await dimentica(); history.replaceState(null, "", pulito()); await entra(dati, come[0]);
  }

  /* --- schermate --- */
  let lingua = "en", ora = ["porta", {}], codiceQui = false, registrato = false; const T = () => TESTI[lingua], radice = () => document.getElementById("ingresso");
  const VISO = "M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M9 9.500v1M15 9.500v1M12 9.500v3.500h-1M9 15.500c1.800 1.300 4.200 1.300 6 0";
  const segno = () => { const n = "http://www.w3.org/2000/svg", s = document.createElementNS(n, "svg"), p = document.createElementNS(n, "path"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true"); p.setAttribute("d", VISO); s.append(p); return s; };
  const btn = (t, f, due, viso) => h("button", { type: "button", class: "btn" + (due ? " due" : ""), onclick: f }, viso ? segno() : "", t), logo = () => h("img", { src: "icon.svg", alt: "", width: 84, height: 84 }), testa = (t) => h("h1", { tabindex: -1 }, t), detto = (t) => h("p", { class: "avviso", role: "alert" }, t || "");
  const tappe = (n) => h("ol", { class: "tappe" }, T().tappe.map((t, i) => h("li", { class: i < n ? "fatta" : i === n ? "ora" : "", "aria-current": i === n ? "step" : null }, t))), cifre = (n) => h("p", { class: "numero", role: "img", "aria-label": [...n].join(" ") }, h("span", { "aria-hidden": "true" }, n.slice(0, 3)), h("span", { "aria-hidden": "true" }, n.slice(3)));
  const campo = (t, o) => h("label", { class: "campo" }, t, h("input", { type: "password", inputmode: "numeric", pattern: "[0-9]*", maxlength: 8, autocomplete: "off", ...o })), scheda = (corpo, azioni) => [h("section", { class: corpo[0].className === "tappe" ? "corpo passi" : "corpo" }, corpo), h("div", { class: "azioni" }, azioni)];
  /* un pulsante alla volta: mentre si lavora non si tocca due volte. Dopo il primo tocco sul viso si può sempre ripetere */
  const lavora = async (e, f) => { const b = e.currentTarget; b.disabled = true; try { await f(); } finally { b.disabled = false; } };

  async function sblocca(e) {
    const b = e.currentTarget, p = chiediViso(), t = b.lastChild; if (t) t.textContent = T().aspetta; let dati; try { dati = await p; } catch (x) { if (x && x.name === "AbortError") return; cadute++; codiceQui = !!(await G.get("codice")); return mostra("porta", { viso: true, avviso: cadute > 1 ? "no2" : "no1" }); } await entra(dati, "p");
  }
  const smetti = async () => { const n = nuovo; nuovo = null; turno++; clearTimeout(tardi); if (n) await n.lascia(); else await G.set("registra", null); history.replaceState(null, "", pulito()); mostra("chiuso", { perche: "annullato" }); };
  const VISTE = {
    porta: (x) => { const t = T(), cod = codiceQui; return scheda([logo(), testa(t.portaT), h("p", {}, conPasskey || cod ? t.portaS : t.senzaViso), detto(x.avviso && t[x.avviso]), h("p", { class: "piccolo" }, t.portaN)], [conPasskey ? btn(t.entra, sblocca, false, true) : "", cod ? btn(t.usaCodice, () => mostra("scrivi", {}), conPasskey) : ""]); },
    apro: () => { const t = T(); return scheda([logo(), testa(t.apro), h("progress", { max: 1, value: parte || 0, hidden: parte == null, "aria-label": t.apro }), h("p", { class: "piccolo scarico", hidden: parte == null }, t.scarico)], h("div", { class: "fermo", hidden: !ferma }, h("p", { class: "piccolo" }, t.fermo), btn(t.riprova, () => location.reload(), true))); },
    senza: () => { const t = T(); return scheda([logo(), testa(t.reteT), h("p", {}, t.reteS)], btn(t.riprova, () => location.reload())); },
    guasto: () => { const t = T(); return scheda([logo(), testa(t.guastoT), h("p", {}, t.guastoS)], btn(t.riprova, () => location.reload())); },
    invito: (x) => { const t = T(), vai = () => registra(x.t); return registrato ? scheda([logo(), testa(t.portaT), h("p", {}, t.giaS)], [btn(t.entra, () => mostra("porta", {})), btn(t.rifai, vai, true)]) : scheda([tappe(0), testa(t.invitoT), h("p", {}, t.invitoS), x.avviso ? detto(t[x.avviso]) : ""], btn(t.comincia, vai)); },
    attesa: (x) => { const t = T(), r = nuovo && nuovo.vivi(); return scheda([tappe(0), testa(t.attesaT), h("p", { role: "status" }, nuovo && !r ? t.attesaR : nuovo && nuovo.respinto() ? t.attesaO : x.lungo ? t.attesaL : t.attesaS), h("div", { class: "pulsa", "aria-hidden": "true" })], btn(t.lascia, smetti, true)); },
    numero: (x) => { const t = T(); return scheda([tappe(1), testa(t.numeroT), cifre(x.numero), h("p", {}, t.numeroS), h("p", { class: "piccolo", role: "status" }, t.numeroA)], btn(t.lascia, smetti, true)); },
    crea: (x) => { const t = T(); return scheda([tappe(2), testa(t.creaT), h("p", {}, t.creaS), detto(cadute ? t.crea1 : "")], [btn(t.creaB, (e) => lavora(e, async () => { try { await creaViso(x.dati); } catch (z) { cadute++; return mostra("crea", x); } x.fatta = true; cadute = 0; await nuovo.fatta(); mostra("prova", x); }), false, true), cadute > 1 ? btn(t.usaCodice, () => mostra("crea", { ...x, codice: true }), true) : ""]); },
    prova: (x) => { const t = T(); return scheda([tappe(2), testa(t.provaT), h("p", {}, t.provaS), detto(x.avviso && t[x.avviso])], [btn(t.entra, (e) => lavora(e, async () => { let u; try { u = await chiediViso(); } catch (z) { cadute++; return mostra("prova", { ...x, avviso: "prova1" }); } if (!uguali(u, x.dati)) return mostra("prova", { ...x, avviso: "altra" }); await concludi(x.dati, "passkey"); }), false, true), cadute > 1 ? btn(t.usaCodice, () => mostra("prova", { ...x, codice: true }), true) : ""]); },
    scegli: (x) => {
      const t = T(), a = campo(t.codice), b = campo(t.ripeti), er = detto(), val = (l) => l.querySelector("input").value.trim(), manda = (e) => lavora(e, async () => { const c = val(a), no = !/^\d{8}$/.test(c) ? t.otto : facile(c) ? t.facile : c !== val(b) ? t.diversi : ""; er.textContent = no; if (no) return; await creaCodice(x.dati, c); await concludi(x.dati, "codice"); });
      return scheda([tappe(2), testa(t.codiceT), h("p", {}, x.codice ? t.codiceV : t.codiceS), a, b, er], [btn(t.salva, manda), x.codice ? btn(t.usaViso, () => { cadute = 0; mostra(x.fatta ? "prova" : "crea", { ...x, codice: false, avviso: null }); }, true) : ""]);
    },
    scrivi: (x) => {
      const t = T(), a = campo(t.codice), er = detto(x.avviso && t[x.avviso]), manda = (e) => lavora(e, async () => { const c = a.querySelector("input").value.trim(); if (!/^\d{8}$/.test(c)) { er.textContent = t.otto; return; } er.textContent = ""; const r = await provaCodice(c); if (r.dati) return entra(r.dati, "c"); if (r.persa) { codiceQui = false; return mostra("porta", { avviso: "persa" }); } if (!r.restano) { codiceQui = false; registrato = false; await G.set("registrato", null); return mostra("porta", { avviso: "finiti" }); } er.textContent = t.sbagliato(r.restano); a.querySelector("input").value = ""; a.querySelector("input").focus(); }), b = btn(t.scriviB, manda);
      a.querySelector("input").addEventListener("keydown", (e) => { if (e.key === "Enter") b.click(); }); return scheda([logo(), testa(t.scriviT), a, er], [b, conPasskey ? btn(t.usaViso, () => { cadute = 0; mostra("porta", { viso: true }); }, true) : ""]);
    },
    chiuso: (x) => { const t = T(); return scheda([logo(), testa(t.chiusoT), h("p", {}, t.chiuso[x.perche])], registrato ? btn(t.entra, () => mostra("porta", {})) : ""); },
    altrove: (x) => {
      const t = T(), dove = android ? "Chrome" : ios ? "Safari" : "Chrome", copia = async (e) => { const b = e.currentTarget; try { await navigator.clipboard.writeText(location.href); b.textContent = t.copiato; } catch (z) { const i = h("input", { readonly: true, "aria-label": t.copia }); i.value = location.href; b.replaceWith(h("div", { class: "campo" }, i)); i.select(); } };
      let u = null; if (x.app === "LINE") { const q = new URL(location.href); q.searchParams.set("openExternalBrowser", "1"); u = q.href; } else if (x.app != null && android) u = `intent://${location.host}${location.pathname}${location.search}${location.hash}#Intent;scheme=${location.protocol.slice(0, -1)};package=com.android.chrome;S.browser_fallback_url=${encodeURIComponent(location.href)};end`;
      return x.app == null ? scheda([logo(), testa(t.altroveT(dove)), h("p", {}, t.vecchioB)], btn(t.copia, copia, true)) : scheda([logo(), testa(t.altroveT(dove)), h("p", {}, t.altroveS(x.app)), u && x.app !== "WeChat" ? "" : h("p", {}, t.altroveI)], [u ? h("a", { class: "btn", href: u }, t.altroveB(dove)) : "", btn(t.copia, copia, !!u)]);
    },
  };
  /* il codice prende il posto del viso quando il viso non c'è, o quando la persona lo ha chiesto */
  const quale = (n, x) => (n === "porta" && codiceQui && !x.viso && !x.avviso ? "scrivi" : (n === "crea" && !sensore) || ((n === "crea" || n === "prova") && x.codice) ? "scegli" : n);
  function disegna(fuoco) {
    const r = radice(); if (!r) return; const x = ora[1], n = quale(ora[0], x), t = T(); document.documentElement.lang = LINGUE[lingua][1]; document.title = t.titolo;
    r.replaceChildren(h("nav", { class: "lingue", "aria-label": t.lingua }, Object.entries(LINGUE).map(([k, v]) => h("button", { type: "button", lang: v[1], "aria-pressed": String(k === lingua), onclick: () => { lingua = k; G.set("lingua", k); disegna(); } }, v[0]))), ...VISTE[n](x)); r.dataset.vista = n; if (fuoco) { const h1 = r.querySelector("h1"); if (h1) h1.focus({ preventScroll: true }); scrollTo(0, 0); }
  }
  function mostra(n, x) { const primo = !radice() || !radice().firstChild; ora = [n, x]; disegna(!primo); }

  /* --- avvio --- */
  { const v = document.getElementById("vuoto"); if (v) v.remove(); } /* la scritta per quando questo file non arriva */
  const invito = () => { const q = new URLSearchParams(location.hash.slice(1)), t = q.get("i"), l = q.get("l"); return t && /^[\w-]{22}$/.test(t) ? { t, l: LINGUE[l] ? l : null } : null; };
  const indovina = () => { for (const l of navigator.languages || [navigator.language || ""]) { const k = /^(it|en|zh)\b/i.exec(l); if (k) return k[1].toLowerCase(); } return "en"; };
  /* i browser dentro le altre app non hanno le passkey, o le tengono separate da quelle del telefono */
  const dentro = /\bLine\//i.test(ua) ? "LINE" : /Instagram/i.test(ua) ? "Instagram" : /FBAN|FBAV|FB_IAB|FBIOS/.test(ua) ? "Facebook" : /MicroMessenger/i.test(ua) ? "WeChat" : /BytedanceWebview|musical_ly|TikTok/i.test(ua) ? "TikTok" : /; wv\)/.test(ua) ? "" : null;
  async function avvio() {
    const inv = invito(); lingua = (inv && inv.l) || indovina(); const manca = !window.isSecureContext || !SW || !SU || !window.indexedDB || !window.caches || typeof DecompressionStream === "undefined"; if (dentro != null || manca) return mostra("altrove", { app: dentro });
    prendiIndice(); const [l, m, cod, reg, R] = await Promise.all(["lingua", "minuti", "codice", "registrato", "registra"].map((k) => G.get(k))); if (LINGUE[l]) lingua = l; if ([0, 15, 60].includes(m)) minuti = m; codiceQui = !!cod; registrato = cod ? "codice" : reg ? "passkey" : false;
    const s = await ricordata(); if (s) { if (!document.hidden) sessionStorage.removeItem("ingresso.via"); return entra(s.dati, s.come); } if (sessionStorage.getItem("ingresso")) await dimentica();
    /* registrazione rimasta a metà: si riprende da dov'era */
    if (R && Date.now() - R.quando < GIORNI2 && (!inv || inv.t === R.t)) return registra(R.t); if (R && !(Date.now() - R.quando < GIORNI2)) G.set("registra", null); mostra(inv ? "invito" : "porta", inv || {});
  }
  addEventListener("hashchange", () => { const i = invito(); if (!i) return; if (aperto) history.replaceState(null, "", pulito()); else if (!nuovo) mostra("invito", i); });
  avvio().catch(() => mostra("guasto", {}));
})();
