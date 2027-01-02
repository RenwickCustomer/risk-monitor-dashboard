// Password screen for the encrypted dashboard (built by encrypt_site.py).
// Every page of the site is this same shell. After a correct password it decrypts
// the requested page from enc/ and shows it, and decrypts the page's data requests.
// The derived key is kept in this browser only, non-extractable, in IndexedDB.
// The attempt limit only slows people using this page; the slow key derivation
// (PBKDF2, 600,000 iterations) is what slows offline guessing.
(() => {
  const FREE_ATTEMPTS = 5, BASE_WAIT = 30, MAX_WAIT = 3600, STORE = 'rm-gate';
  const $ = id => document.getElementById(id);
  const hex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));
  const loadState = () => { try { return JSON.parse(localStorage.getItem(STORE)) || {fails: 0, until: 0}; } catch { return {fails: 0, until: 0}; } };
  const saveState = s => localStorage.setItem(STORE, JSON.stringify(s));
  const wait = () => Math.max(0, Math.ceil((loadState().until - Date.now()) / 1000));
  const nativeFetch = window.fetch.bind(window);
  const site = new URL('./', location.href);
  const page = location.pathname.split('/').pop() || 'index.html';

  function db() {
    return new Promise((resolve, reject) => {
      const r = indexedDB.open('risk-monitor', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('keys');
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }
  async function keyStore(mode, value) {
    const d = await db();
    return new Promise((resolve, reject) => {
      const store = d.transaction('keys', mode === 'get' ? 'readonly' : 'readwrite').objectStore('keys');
      const r = mode === 'get' ? store.get('k') : mode === 'put' ? store.put(value, 'k') : store.delete('k');
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }

  async function derive(password) {
    const meta = await (await nativeFetch('meta.json', {cache: 'no-store'})).json();
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name: 'PBKDF2', salt: hex(meta.salt), iterations: meta.iterations, hash: 'SHA-256'},
      base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  }
  async function open(key, rel) {
    const r = await nativeFetch(new URL('enc/' + rel + '.bin', site), {cache: 'no-store'});
    if (!r.ok) return null;
    const buf = await r.arrayBuffer();
    return crypto.subtle.decrypt({name: 'AES-GCM', iv: buf.slice(0, 12)}, key, buf.slice(12));
  }

  async function show(key) {
    const html = await open(key, page);
    if (!html) throw new Error('page not found');
    // Data requests from the dashboard (api/..., relative to this site) are decrypted too.
    window.fetch = async (input, init) => {
      const url = new URL(typeof input === 'string' ? input : input.url, location.href);
      if (url.origin !== site.origin || !url.pathname.startsWith(site.pathname)) return nativeFetch(input, init);
      const rel = decodeURIComponent(url.pathname.slice(site.pathname.length));
      try {
        const body = await open(key, rel);
        return body ? new Response(body, {status: 200, headers: {'Content-Type': 'application/json'}})
                    : new Response('Not found', {status: 404});
      } catch { return new Response('Cannot decrypt', {status: 500}); }
    };
    document.open();
    document.write(new TextDecoder().decode(html));
    document.close();
  }

  function countdown() {
    const s = wait();
    if (s > 0) {
      $('b').disabled = true;
      $('m').textContent = `Too many wrong attempts. Try again in ${s} s.`;
      setTimeout(countdown, 1000);
    } else if ($('b').disabled && !$('b').dataset.busy) {
      $('b').disabled = false;
      $('m').textContent = '';
    }
  }

  $('f').onsubmit = async e => {
    e.preventDefault();
    if (wait() > 0) return countdown();
    $('b').disabled = true; $('b').dataset.busy = '1'; $('m').textContent = 'Checking…';
    try {
      const key = await derive($('p').value);
      let ok = false;
      try { ok = !!(await open(key, 'check')); } catch { ok = false; }
      if (ok) {
        saveState({fails: 0, until: 0});
        await keyStore('put', key).catch(() => {});
        $('m').textContent = 'Unlocking…';
        return await show(key);
      }
      const s = loadState();
      s.fails += 1;
      if (s.fails >= FREE_ATTEMPTS) s.until = Date.now() + Math.min(MAX_WAIT, BASE_WAIT * 2 ** (s.fails - FREE_ATTEMPTS)) * 1000;
      saveState(s);
      $('p').value = '';
      $('m').textContent = 'Wrong password.';
    } catch (err) {
      $('m').textContent = 'Could not unlock: ' + err.message;
    } finally {
      if ($('b')) { delete $('b').dataset.busy; $('b').disabled = false; countdown(); }
    }
  };

  (async () => {
    if (!window.crypto?.subtle) {
      $('m').textContent = 'This browser cannot open the dashboard (it needs HTTPS and Web Crypto).';
      $('b').disabled = true; return;
    }
    if (new URLSearchParams(location.search).has('lock')) {
      await keyStore('delete').catch(() => {});
      history.replaceState(null, '', location.pathname);
      $('m').textContent = 'Locked in this browser.';
      return countdown();
    }
    const key = await keyStore('get').catch(() => null);
    if (key) {
      try { if (await open(key, 'check')) return await show(key); } catch {}
      await keyStore('delete').catch(() => {});
      $('m').textContent = 'Please enter the password again.';
    }
    countdown();
  })();
})();
