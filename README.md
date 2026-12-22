# Authifinity

**Zero-Server Passkey Hub & PR-Gated Authentication SDK**  
Live Hub: **https://authifinity.web.app** &middot; Registry: **https://authifinity.web.app/registry/allowed-origins.json**

Drop **"Continue with Authifinity"** into any static website, PWA, or indie app in **3 lines of code** — no Firebase Auth, no Supabase, no OAuth keys, no database, and ₹0 cost.

---

## Why Copycats Can't Hijack It

1. **Domain-Bound WebAuthn Passkeys (`authifinity.web.app`):** Browsers bind every hardware Passkey (Android Fingerprint, Face ID, Windows Hello, cross-device QR) strictly to the Hub's RP-ID. Cloned domains cannot unlock your users' identities.
2. **`is-a-dev`-Style PR Allowlist (`apps/*.json`):** Only origins registered via Pull Request in `ZeroPriyank/Authifinity` are compiled into `registry/allowed-origins.json`. Unregistered or cloned origins are rejected by the Hub immediately.

---

## 3-Line Quickstart

1. Register your site by submitting a PR adding `apps/<your-slug>.json` (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).
2. Add these lines to your website:

```html
<script src="https://authifinity.web.app/sdk/authifinity.js"></script>
<div id="authifinity-btn"></div>
<script>
  Authifinity.mountButton('#authifinity-btn', {
    scopes: ['identity', 'vault', 'sign'],
    onLogin: async (session) => {
      console.log('Verified ID:', session.userId);
      await Authifinity.vault.set('prefs', { theme: 'obsidian' });
    }
  });
</script>
```

---

## What's Inside (Full Prime Edition)

- **Passkey Hub (`/hub/`):** Real WebAuthn Passkeys + PRF key derivation, strict origin gatekeeper, exact-origin `postMessage` bridge, idle auto-lock, and `BroadcastChannel` multi-tab lock/logout sync.
- **Zero-Plaintext Encrypted Vault (`AES-256-GCM`):** Encrypt and decrypt per-user data client-side via `Authifinity.vault.set/get/remove/keys`.
- **ECDSA P-256 Action Signing:** Cryptographically sign any vote, form, or payload (`Authifinity.sign()` / `verify()`).
- **Portable `.akey` Backup:** Export/restore your encrypted identity + vault using PBKDF2-SHA256 (300k iterations) + AES-256-GCM.
- **Optional Zero-DB Backend Verifier (`/server/verify.mjs`):** Verify signed Authifinity tokens in Node.js 18+, Cloudflare Workers, Deno, or Bun.
- **Automated PR Validator (`/scripts/validate-pr.mjs`):** Validates JSON schema, origin hygiene, duplicates, and blocks phishing/illegal patterns automatically.
- **AI Agent Skill (`SKILL.md`):** Drop into Cursor, Claude Code, or Gemini CLI so coding agents integrate Authifinity correctly on the first try.

---

## Repository Structure

```text
├── hub/index.html                # Domain-bound Passkey Hub (RP-ID: authifinity.web.app)
├── index.html                    # Landing page, live origin status & developer docs
├── sdk/authifinity.js            # Zero-dependency drop-in client SDK
├── server/verify.mjs              # Optional zero-DB ECDSA P-256 token verifier
├── apps/*.json                   # Developer PR manifests
├── registry/allowed-origins.json # Auto-compiled allowlist served live
├── scripts/
│   ├── validate-pr.mjs           # Automated PR validation & safety gate
│   └── build-registry.mjs        # Compiles apps/*.json → allowed-origins.json
└── .github/workflows/            # PR bot check + Firebase Hosting auto-deploy
```

## License

MIT &copy; 2026 [ZeroPriyank](https://github.com/ZeroPriyank)
