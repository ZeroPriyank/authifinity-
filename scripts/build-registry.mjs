import fs from 'node:fs';
import path from 'node:path';

const APPS_DIR = path.resolve(process.cwd(), 'apps');
const OUT_DIR = path.resolve(process.cwd(), 'registry');
const OUT_FILE = path.join(OUT_DIR, 'allowed-origins.json');

fs.mkdirSync(OUT_DIR, { recursive: true });

const files = fs.readdirSync(APPS_DIR).filter((f) => f.endsWith('.json')).sort();
const apps = [];

for (const file of files) {
  const slug = file.slice(0, -5);
  const raw = JSON.parse(fs.readFileSync(path.join(APPS_DIR, file), 'utf8'));
  const origin = new URL(raw.origin).origin.toLowerCase();
  apps.push({
    slug,
    name: raw.name.trim(),
    origin,
    owner: raw.owner.trim(),
    description: (raw.description || '').trim(),
    scopes: Array.from(new Set(raw.scopes || ['identity']))
  });
}

const payload = {
  version: 1,
  hub: 'https://authifinity.web.app',
  updatedAt: new Date().toISOString(),
  count: apps.length,
  origins: apps.map((a) => a.origin),
  apps
};

fs.writeFileSync(OUT_FILE, JSON.stringify(payload, null, 2) + '\n', 'utf8');
console.log(`Built ${OUT_FILE} with ${apps.length} verified origin(s).`);
