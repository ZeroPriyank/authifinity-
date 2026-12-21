# Contributing to Authifinity

Anyone can register unlimited websites on **Authifinity** (`https://authifinity.web.app`) for free via a single Pull Request.

## 1. Create Your App Manifest
Add a new file at `apps/<your-app-slug>.json` (lowercase letters, digits, and hyphens only, 3–50 characters):

```json
{
  "name": "My Awesome App",
  "origin": "https://my-app.web.app",
  "owner": "your-github-username",
  "description": "Short description of what your app does.",
  "scopes": ["identity", "vault", "sign"]
}
```

## 2. Rules
- **Unlimited sites** per GitHub account.
- **Origin format:** Exact `https://` origin (no trailing slash, path, or query). `http://localhost` / `http://127.0.0.1` is allowed for local development.
- **Zero phishing & zero illegal goods:** Phishing sites, wallet drainers, scams, malware, and sites selling illegal goods or services are strictly prohibited and will be rejected or revoked immediately to protect users and hosting integrity.

## 3. Automated Validation
Open a Pull Request. The **Authifinity Bot** will automatically validate your JSON schema, origin formatting, duplicates, and safety filters, then comment on your PR. Once merged, `registry/allowed-origins.json` updates automatically and deploys live to `https://authifinity.web.app`.
