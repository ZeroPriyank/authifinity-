/*!
 * Authifinity SDK v1.1.0
 * Zero-Server Passkey Hub & PR-Gated Authentication
 * https://authifinity.web.app | https://github.com/ZeroPriyank/Authifinity
 * License: MIT
 */
(function (global) {
  'use strict';

  const HUB_ORIGIN = 'https://authifinity.web.app';
  const HUB_URL = HUB_ORIGIN + '/hub/';
  const SESSION_KEY = 'authifinity_sdk_session_v1';
  const VAULT_PREFIX = 'authifinity_vault_';
  const BC_NAME = 'authifinity_sdk_sync_v1';

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  let currentSession = null;
  let vaultCryptoKey = null;
  let signPrivateKey = null;
  let signPublicKey = null;
  let authListeners = new Set();
  let bc = null;

  function b64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function unb64(str) {
    return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
  }

  function loadStoredSession() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const s = JSON.parse(raw);
      if (s.payload && typeof s.payload.exp === 'number' && s.payload.exp < Math.floor(Date.now() / 1000)) {
        sessionStorage.removeItem(SESSION_KEY);
        return null;
      }
      return s;
    } catch (_) {
      return null;
    }
  }

  function persistSession(s) {
    try {
      if (s) sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
      else sessionStorage.removeItem(SESSION_KEY);
    } catch (_) {}
  }

  try {
    bc = new BroadcastChannel(BC_NAME);
    bc.onmessage = (ev) => {
      if (ev.data && ev.data.type === 'AUTHIFINITY_LOGOUT') {
        clearLocalState(false);
        authListeners.forEach((fn) => fn(null));
      }
    };
  } catch (_) {}

  function clearLocalState(broadcast) {
    currentSession = null;
    vaultCryptoKey = null;
    signPrivateKey = null;
    signPublicKey = null;
    persistSession(null);
    if (broadcast && bc) bc.postMessage({ type: 'AUTHIFINITY_LOGOUT' });
  }

  async function importSessionKeys(msg) {
    if (msg.vaultKeyRawB64) {
      vaultCryptoKey = await crypto.subtle.importKey(
        'raw',
        unb64(msg.vaultKeyRawB64),
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }
    if (msg.publicJwk) {
      signPublicKey = await crypto.subtle.importKey(
        'jwk',
        msg.publicJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['verify']
      );
    }
    if (msg.privateJwk) {
      signPrivateKey = await crypto.subtle.importKey(
        'jwk',
        msg.privateJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign']
      );
    }
  }

  function openAuthPopup(options) {
    const scopes = Array.isArray(options.scopes) ? options.scopes.join(',') : 'identity,vault,sign';
    const nonce = b64(crypto.getRandomValues(new Uint8Array(16)));
    const target = `${HUB_URL}?origin=${encodeURIComponent(location.origin)}&scopes=${encodeURIComponent(scopes)}&nonce=${encodeURIComponent(nonce)}`;
    const width = 460;
    const height = 660;
    const left = Math.max(0, Math.round(window.screenX + (window.outerWidth - width) / 2));
    const top = Math.max(0, Math.round(window.screenY + (window.outerHeight - height) / 2));

    const popup = window.open(
      target,
      'authifinity_hub',
      `width=${width},height=${height},left=${left},top=${top},noopener=no`
    );

    return new Promise((resolve, reject) => {
      if (!popup) {
        reject(new Error('Popup blocked by browser. Allow popups for Authifinity login.'));
        return;
      }

      const closedCheck = setInterval(() => {
        if (popup.closed) {
          cleanup();
          reject(new Error('Authifinity login window closed before completion.'));
        }
      }, 400);

      function onMessage(event) {
        if (event.origin !== HUB_ORIGIN) return;
        const data = event.data;
        if (!data || typeof data !== 'object') return;
        if (data.type !== 'AUTHIFINITY_AUTH_RESULT' && data.type !== 'AUTHIFINITY_AUTH_ERROR') return;
        if (data.nonce && data.nonce !== nonce) return;

        cleanup();
        try { popup.close(); } catch (_) {}

        if (data.type === 'AUTHIFINITY_AUTH_ERROR') {
          reject(new Error(data.error || 'Origin rejected by Authifinity Hub.'));
          return;
        }

        importSessionKeys(data)
          .then(() => {
            currentSession = {
              userId: data.payload.sub,
              alias: data.payload.alias,
              origin: data.payload.aud,
              method: data.payload.method,
              jti: data.payload.jti,
              payload: data.payload,
              payloadJson: data.payloadJson,
              signature: data.signature,
              publicJwk: data.publicJwk
            };
            persistSession(currentSession);
            authListeners.forEach((fn) => fn(currentSession));
            resolve(currentSession);
          })
          .catch(reject);
      }

      function cleanup() {
        clearInterval(closedCheck);
        window.removeEventListener('message', onMessage);
      }

      window.addEventListener('message', onMessage);
    });
  }

  function injectStylesOnce() {
    if (document.getElementById('authifinity-sdk-style')) return;
    const style = document.createElement('style');
    style.id = 'authifinity-sdk-style';
    style.textContent = `
      .af-btn {
        appearance: none;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 10px;
        padding: 12px 20px;
        border-radius: 999px;
        font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        transition: transform 0.12s ease, border-color 0.15s ease, box-shadow 0.15s ease, background 0.15s ease;
        text-decoration: none;
        line-height: 1;
      }
      .af-btn:active { transform: scale(0.98); }
      .af-btn-dark {
        background: linear-gradient(180deg, rgba(34,41,61,0.92) 0%, rgba(13,17,29,0.98) 100%);
        color: #f8fafc;
        border: 1px solid rgba(226, 232, 240, 0.24);
        box-shadow: inset 0 1px 0 rgba(255,255,255,0.18), inset 0 -1px 0 rgba(0,0,0,0.55), 0 10px 26px rgba(0,0,0,0.5);
      }
      .af-btn-dark:hover { transform: translateY(-1px); border-color: rgba(248, 250, 252, 0.45); box-shadow: inset 0 1px 0 rgba(255,255,255,0.24), 0 12px 30px rgba(0,0,0,0.58); }
      .af-btn-light {
        background: linear-gradient(180deg, #ffffff 0%, #e5ecf5 100%);
        color: #05070e;
        border: 1px solid rgba(255,255,255,0.96);
        box-shadow: inset 0 1.5px 0 #ffffff, inset 0 -2px 0 rgba(148,163,184,0.45), 0 0 24px rgba(248,250,252,0.22), 0 10px 24px rgba(0,0,0,0.45);
      }
      .af-btn-light:hover { transform: translateY(-1px); background: linear-gradient(180deg, #ffffff 0%, #f1f5fb 100%); box-shadow: inset 0 1.5px 0 #ffffff, 0 0 34px rgba(248,250,252,0.34), 0 14px 30px rgba(0,0,0,0.55); }
    `;
    document.head.appendChild(style);
  }

  function shieldIconSvg(stroke) {
    return `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="${stroke}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2L4 6v6c0 5.2 3.4 9.6 8 10.9 4.6-1.3 8-5.7 8-10.9V6l-8-4z"/><path d="M9 12l2 2 4-4"/></svg>`;
  }

  const vault = {
    async set(key, value) {
      if (!vaultCryptoKey) throw new Error('Authifinity vault is locked. Call Authifinity.login() first.');
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const plain = JSON.stringify(value);
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, vaultCryptoKey, enc.encode(plain));
      localStorage.setItem(
        VAULT_PREFIX + currentSession.userId + ':' + key,
        JSON.stringify({ iv: b64(iv), ct: b64(ct), updatedAt: Date.now() })
      );
      return true;
    },
    async get(key) {
      if (!vaultCryptoKey) throw new Error('Authifinity vault is locked. Call Authifinity.login() first.');
      const raw = localStorage.getItem(VAULT_PREFIX + currentSession.userId + ':' + key);
      if (!raw) return null;
      const rec = JSON.parse(raw);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(rec.iv) }, vaultCryptoKey, unb64(rec.ct));
      return JSON.parse(dec.decode(pt));
    },
    remove(key) {
      if (!currentSession) return false;
      localStorage.removeItem(VAULT_PREFIX + currentSession.userId + ':' + key);
      return true;
    },
    keys() {
      if (!currentSession) return [];
      const prefix = VAULT_PREFIX + currentSession.userId + ':';
      const out = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k.startsWith(prefix)) out.push(k.slice(prefix.length));
      }
      return out.sort();
    }
  };

  const Authifinity = {
    version: '1.1.0',
    hubOrigin: HUB_ORIGIN,
    login(options = {}) {
      return openAuthPopup(options);
    },
    logout() {
      clearLocalState(true);
      authListeners.forEach((fn) => fn(null));
    },
    getSession() {
      return currentSession || loadStoredSession();
    },
    getProofHeader() {
      const s = currentSession || loadStoredSession();
      if (!s) return null;
      return b64(enc.encode(JSON.stringify({
        payloadJson: s.payloadJson,
        signatureB64: s.signature,
        publicJwk: s.publicJwk
      })));
    },
    onChange(callback) {
      if (typeof callback === 'function') authListeners.add(callback);
      return () => authListeners.delete(callback);
    },
    async sign(payload) {
      if (!signPrivateKey) throw new Error('Sign key unavailable. Call Authifinity.login() with "sign" scope.');
      const str = typeof payload === 'string' ? payload : JSON.stringify(payload);
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signPrivateKey, enc.encode(str));
      return { payload: str, signature: b64(sig), publicJwk: currentSession ? currentSession.publicJwk : null };
    },
    async verify(payload, signatureB64, publicJwk) {
      const key = publicJwk
        ? await crypto.subtle.importKey('jwk', publicJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
        : signPublicKey;
      if (!key) throw new Error('No public key available for verification.');
      const str = typeof payload === 'string' ? payload : JSON.stringify(payload);
      return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, unb64(signatureB64), enc.encode(str));
    },
    vault,
    mountButton(selectorOrEl, options = {}) {
      injectStylesOnce();
      const el = typeof selectorOrEl === 'string' ? document.querySelector(selectorOrEl) : selectorOrEl;
      if (!el) throw new Error('Authifinity.mountButton: container element not found.');
      const theme = options.theme === 'light' ? 'light' : 'dark';
      const label = options.label || 'Continue with Authifinity';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `af-btn af-btn-${theme}`;
      btn.innerHTML = `${shieldIconSvg(theme === 'light' ? '#06080f' : '#e2e8f0')}<span>${label}</span>`;
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        try {
          const session = await Authifinity.login(options);
          if (typeof options.onLogin === 'function') options.onLogin(session);
        } catch (err) {
          if (typeof options.onError === 'function') options.onError(err);
        } finally {
          btn.disabled = false;
        }
      });
      el.innerHTML = '';
      el.appendChild(btn);
      return btn;
    }
  };

  currentSession = loadStoredSession();
  global.Authifinity = Authifinity;
})(window);
