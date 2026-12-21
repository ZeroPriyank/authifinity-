---
name: authifinity-integration
description: Integrate zero-server, PR-gated WebAuthn Passkey authentication ("Continue with Authifinity"), AES-256-GCM encrypted local vault, and ECDSA P-256 action signing into any static website, PWA, React, or Vite app.
---

# Authifinity Integration Skill

When adding passwordless authentication, encrypted user storage, or cryptographic signing to a web app without a backend database:

1. **Include the Authifinity SDK** from the canonical Hub:
   ```html
   <script src="https://authifinity.web.app/sdk/authifinity.js"></script>
   ```
2. **Mount the button** (dark or light theme):
   ```html
   <div id="authifinity-login"></div>
   <script>
     Authifinity.mountButton('#authifinity-login', {
       theme: 'dark',
       scopes: ['identity', 'vault', 'sign'],
       onLogin(session) {
         console.log('Signed in:', session.userId, session.alias);
       },
       onError(err) {
         console.error('Authifinity error:', err.message);
       }
     });
   </script>
   ```
3. **Never write plaintext secrets to `localStorage`.** Use the built-in AES-256-GCM vault:
   ```js
   await Authifinity.vault.set('settings', { theme: 'obsidian' });
   const prefs = await Authifinity.vault.get('settings');
   ```
4. **Register the site's origin** by opening a PR adding `apps/<slug>.json` on `ZeroPriyank/Authifinity` so `https://authifinity.web.app/hub/` authorizes it.
5. **Optional backend verification:** Use `server/verify.mjs` (`verifyAuthifinityToken`) to verify the signed ECDSA P-256 token with zero database queries.
