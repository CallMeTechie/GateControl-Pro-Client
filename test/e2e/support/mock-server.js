'use strict';

/**
 * Minimal GateControl server for the e2e suite (HTTPS on 127.0.0.1 with a
 * self-signed certificate that only the app under test trusts).
 *
 * Answers what the client needs: ping, register, enroll, config, heartbeat/
 * status, permissions/services/peer info, the client policy, support-bundle
 * upload, and /api/v1/client/update/check
 * with an Ed25519-signed update manifest plus the installer download.
 *
 * Push (notification center): without `server.setPush(...)` the push routes
 * answer 404 like a server from before the feature. With it, GET
 * /api/v1/client/push is an SSE stream (hello + queued notifications; with
 * `quiet` / `state` in setPush() also hello.quiet and hello.state like a
 * server with control events, pushControl() sends `event: control`), plus
 * inbox, ack, prefs and test (contract: gatecontrol
 * docs/feature-notification-center.md).
 *
 * Chats: without `server.setMessenger()` GET /api/v1/client/plugins lists no
 * plugin (no "Chats" in the app). With it, the Messenger plugin answers
 * (support/messenger-mock.js) and its realtime events go to the open push
 * streams as `event: plugin`; `pushChat(payload)` sends a chat notification
 * (`kind: "message"`, never part of the inbox). `pushPlugin(plugin, type, data)`
 * sends any plugin's realtime event (e.g. Mail's `calendar` / `contacts`).
 *
 * Schule: without `server.setSchool()` the plugin list has no
 * `gatecontrol-schule`. With it (support/school-mock.js) the list names it
 * and app/timetable, app/changes (and with plugin 1.4.0 app/messages,
 * app/absences) answer from the test's data.
 *
 * Familie: without `server.setFamilie()` the plugin list has no
 * `gatecontrol-familie`. With it (support/familie-mock.js) the list names it
 * and me, internet, rules and presence answer from the test's data; pauses
 * and switches change it.
 *
 * DNS-Schutz: without `server.setDns()` the permissions answer has no
 * `vpnDns` (a server before 1.264.0). With it (support/dns-mock.js) the
 * answer names the plugin and the filter's state (or `null`), and status,
 * pause and resume of that plugin answer from the test's data.
 *
 * Drucken: without `server.setPrint()` the plugin list has no
 * `gatecontrol-print`. With it (support/print-mock.js) the list names it and
 * overview, the media upload, print and jobs answer from the test's data.
 *
 * Drive: without `await server.setDrive()` the plugin list has no
 * `gatecontrol-drive`. With it (support/drive-mock.js) the list names it and
 * its routes go to the core's fake Drive server.
 *
 * Mail: without `await server.setMail()` the plugin list has no
 * `gatecontrol-mail`. With it (support/mail-mock.js) the list names it and
 * its routes go to the core's fake Mail server.
 *
 * Notizen & Aufgaben: without `await server.setNotes()` the plugin list has no
 * `gatecontrol-notizen`. With it (support/notes-mock.js) the list names it
 * (while it is licensed) and its routes and media URLs go to the core's fake
 * Notizen server.
 *
 * Meine Orte (GateControl 1.299): without `await server.setPlaces()` GET …/me/profile/places answers 404 like a
 * server before „Meine Orte“. With it (support/places-mock.js) the core's fake answers the profile's places and the
 * address search (…/me/places/search).
 *
 * GateDrop: without `await server.setGateDrop()` the plugin list has no
 * `gatecontrol-gatedrop`. With it (support/gatedrop-mock.js) the list names
 * it and its routes go to the core's fake GateDrop server.
 *
 * Tür & Kamera (home cameras): without `server.setDoor()` the plugin list has
 * no `gatecontrol-door`. With it (support/door-mock.js) the list names it,
 * cameras/home(/<id>/live|still|clips) answer from the test's data and
 * /camera-media/<token>/<file> and /notify-media/<file> serve the fixtures.
 *
 * Map ("Standort senden"): /osm/<z>/<x>/<y>.png answers a PNG tile and
 * /nominatim/search, /nominatim/reverse canned addresses (`setGeocode()`)
 * — the app's MapService points there in e2e mode (GC_E2E_MAP_URL).
 *
 * Schnellaktionen (the plugins' quick actions): without `server.setActions()`
 * GET /api/v1/client/actions and the runs answer 404 like a server before
 * quick actions. With it (support/actions-mock.js) the list and the runs answer
 * from the test's data.
 *
 * Company sign-in: without `server.setSignin()` /api/v1/client/signin*
 * answers 404 like a server before GateControl 1.201.0. With it,
 * support/signin-mock.js answers (methods, password with optional 2FA,
 * handoff with PKCE check).
 *
 * The update offer is configurable per test (`server.setUpdate(...)`), all
 * requests are recorded (`server.requests`).
 */

const https = require('https');
const crypto = require('crypto');
const selfsigned = require('selfsigned');
const { createMessenger } = require('./messenger-mock');
const { createSchool } = require('./school-mock');
const { createFamilie } = require('./familie-mock');
const { createMedien } = require('./medien-mock');
const { createDns } = require('./dns-mock');
const { createPrint } = require('./print-mock');
const { createVault } = require('./vault-mock');
const { createDrive } = require('./drive-mock');
const { createMail } = require('./mail-mock');
const { createGateDrop } = require('./gatedrop-mock');
const { createTerm } = require('./term-mock');
const { createSignin } = require('./signin-mock');
const { createDoor } = require('./door-mock');
const { createNotes } = require('./notes-mock');
const { createPlaces } = require('./places-mock');
const { createActions } = require('./actions-mock');

const API_TOKEN = 'gc_e2e_test_token';
// 1 × 1 PNG, served for every map tile
const TILE_PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
const PEER_ID = 4242;

async function createCertificate() {
  const notAfter = new Date(Date.now() + 2 * 24 * 3600 * 1000);
  const pems = await selfsigned.generate([{ name: 'commonName', value: '127.0.0.1' }], {
    keyType: 'ec',
    curve: 'P-256',
    algorithm: 'sha256',
    notAfterDate: notAfter,
    extensions: [
      { name: 'basicConstraints', cA: true },
      { name: 'keyUsage', digitalSignature: true, keyCertSign: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames: [{ type: 7, ip: '127.0.0.1' }, { type: 2, value: 'localhost' }] },
    ],
  });
  return { cert: pems.cert, key: pems.private };
}

/**
 * Builds an update offer the way the release pipeline does
 * (scripts/sign-update.js): canonical JSON manifest, Ed25519 signature over
 * its exact bytes, base64.
 *
 * @param {object} o
 * @param {string} o.product - 'pro' | 'community'
 * @param {string} o.version
 * @param {Buffer} o.installer - bytes served as the installer
 * @param {crypto.KeyObject} o.privateKey
 * @param {'valid'|'tampered-manifest'|'wrong-key'|'bad-download'} [o.mode]
 */
/** What the server gives the device: nothing of it is used, the tunnel is a fake. */
const WG_CONFIG = [
  '[Interface]', `PrivateKey = ${Buffer.alloc(32, 1).toString('base64')}`, 'Address = 10.8.0.2/32', 'DNS = 10.8.0.1', '',
  '[Peer]', `PublicKey = ${Buffer.alloc(32, 2).toString('base64')}`, 'AllowedIPs = 0.0.0.0/0', 'Endpoint = 192.0.2.1:51820', 'PersistentKeepalive = 25', '',
].join('\n');

function buildUpdateOffer({ product, version, installer, privateKey, mode = 'valid' }) {
  const fileName = `GateControl.E2E.Setup.${version}.exe`;
  const sha256 = crypto.createHash('sha256').update(installer).digest('hex');
  let manifest = JSON.stringify({ schema: 1, product, version, fileName, sha256, size: installer.length });
  let signer = privateKey;
  if (mode === 'wrong-key') signer = crypto.generateKeyPairSync('ed25519').privateKey;
  const signature = crypto.sign(null, Buffer.from(manifest, 'utf8'), signer).toString('base64');
  if (mode === 'tampered-manifest') {
    // Signed manifest, then the hash is swapped (e.g. a compromised mirror).
    const evil = crypto.createHash('sha256').update('evil').digest('hex');
    manifest = manifest.replace(sha256, evil);
  }
  let served = installer;
  // the last byte flipped: always another file (setting it to 0x00 left a random installer ending in 0x00 intact,
  // 1 in 256 runs — the download then passed and the test saw one download instead of two)
  if (mode === 'bad-download') served = Buffer.concat([installer.subarray(0, installer.length - 1), Buffer.from([installer[installer.length - 1] ^ 0xff])]);
  return { version, fileName, sha256, manifest, signature, served };
}

async function startMockServer() {
  const { cert, key } = await createCertificate();
  const requests = [];
  let peerEnabled = true;
  let update = null; // { version, fileName, manifest, signature, served }
  let config = null; // another WireGuard configuration than WG_CONFIG
  let policy = null; // client policy (GET /api/v1/client/policy), null = old server (404)
  let policyVersion = 'e2e0000000000001'; // opaque 16-hex version (ETag)
  let push = null; // { topics, items: [notification + state], quiet?, state? }, null = old server (404)
  const streams = new Set();
  let messenger = null; // support/messenger-mock.js, null = no Messenger plugin
  let school = null; // support/school-mock.js, null = no Schule plugin
  let familie = null; // support/familie-mock.js, null = no Familie plugin
  let medien = null; // support/medien-mock.js, null = no plugin Medien
  let dns = null; // support/dns-mock.js, null = a server before the DNS protection (permissions without `vpnDns`)
  let print = null; // support/print-mock.js, null = no plugin Drucken & Scannen
  let vault = null; // support/vault-mock.js, null = no Vault plugin
  let drive = null; // support/drive-mock.js, null = no Drive plugin
  let mail = null; // support/mail-mock.js, null = no Mail plugin
  let gatedrop = null; // support/gatedrop-mock.js, null = no GateDrop plugin
  let term = null; // support/term-mock.js, null = no SSH terminal of „Fernzugriff“
  let signin = null; // support/signin-mock.js, null = server before company sign-in (404)
  let door = null; // support/door-mock.js, null = no Tür & Kamera plugin
  let notes = null; // support/notes-mock.js, null = no Notizen & Aufgaben plugin
  let places = null; // support/places-mock.js, null = a server before „Meine Orte“ (404)
  let actions = null; // support/actions-mock.js, null = a server before quick actions (404)
  let rdp = null; // setRdp(): Remote Desktops of Fernzugriff (/client/rdp*), null = an empty list
  let services = []; // setServices(): the Dienste page (/client/services)
  let perms = {}; // setPermissions(): the permissions of /client/permissions (e.g. { services: true })
  let heldConfig = null; // holdConfig(): GET config waits for release(), then 503
  const acks = [];
  const prefs = [];
  let geocode = {
    search: [{ lat: '48.137154', lon: '11.576124', display_name: 'Marienplatz, Altstadt, München, Bayern, 80331, Deutschland', address: { road: 'Marienplatz', postcode: '80331', city: 'München' } }],
    reverse: { display_name: 'Am Bahnhof 1, 85435 Erding, Deutschland', address: { road: 'Am Bahnhof', house_number: '1', postcode: '85435', town: 'Erding' } },
  };

  const sse = (res, event, data, id) => {
    res.write(`${id ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  };
  const unread = () => (push ? push.items.filter((n) => n.state === 'delivered').length : 0);
  function addNotification(n) {
    const seq = push.items.reduce((m, x) => Math.max(m, x.seq), 100) + 1;
    const entry = {
      seq, id: n.id || seq, event_id: 'e2e', topic: 'system', priority: 'normal', title: 'E2E', body: '',
      created_at: new Date().toISOString(), expires_at: null, collapse_key: null, silent: false, data: null,
      ...n, state: 'delivered',
    };
    push.items.unshift(entry);
    const { state, ...payload } = entry;
    for (const res of streams) sse(res, 'notification', payload, entry.seq);
    return entry;
  }

  const tokens = new Set([API_TOKEN]); // the devices set up at this server
  let person = null; // who is signed in, for GET me/profile
  let redirect = null; // the address it sends every request of the app to
  const server = https.createServer({ cert, key }, (req, res) => {
    const url = new URL(req.url, 'https://127.0.0.1');
    const chunks = [];
    req.on('data', (c) => { chunks.push(c); });
    req.on('end', () => {
      const raw = Buffer.concat(chunks);
      requests.push({
        method: req.method,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams),
        token: req.headers['x-api-token'] || null,
        contentType: req.headers['content-type'] || null,
        raw,
      });
      const json = (status, obj, headers = null) => {
        res.writeHead(status, { 'Content-Type': 'application/json', ...(headers || {}) });
        res.end(JSON.stringify(obj));
      };

      if (url.pathname.startsWith('/download/')) {
        if (!update || url.pathname !== `/download/${update.fileName}`) return json(404, { ok: false });
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': update.served.length });
        return res.end(update.served);
      }

      if (url.pathname.startsWith('/osm/')) {
        if (!/^\/osm\/\d+\/\d+\/\d+\.png$/.test(url.pathname)) return json(404, { ok: false });
        res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': TILE_PNG.length });
        return res.end(TILE_PNG);
      }
      if (url.pathname === '/nominatim/search') return json(200, geocode.search);
      if (url.pathname === '/nominatim/reverse') return json(200, geocode.reverse);

      // Camera media and push pictures (no login: the token is the permission)
      if (url.pathname.startsWith('/camera-media/') || url.pathname.startsWith('/notify-media/')) {
        if (door && door.serveMedia(req, url, res)) return undefined;
        return json(404, { ok: false });
      }

      // Notizen & Aufgaben: its signed media URLs (no login: the token is the permission)
      if (url.pathname.startsWith('/plugin-media/')) {
        if (notes && notes.handle({ method: req.method, url, raw, headers: req.headers }, res)) return undefined;
        return json(404, { ok: false });
      }

      if (!url.pathname.startsWith('/api/v1/client/')) return json(404, { ok: false });
      if (redirect) return json(302, { ok: false }, { Location: `${redirect}${url.pathname}` });
      const route = url.pathname.slice('/api/v1/client/'.length);

      if (route === 'actions' || route.startsWith('actions/')) {
        if (!tokens.has(req.headers['x-api-token'])) return json(401, { ok: false, error: 'unauthorized' });
        if (!actions) return json(404, { ok: false, error: 'not_found' });
        if (route === 'actions' && req.method === 'GET') {
          // `listDelay` (ms): the list comes late (while the dialog is used)
          const delay = actions.state.listDelay || 0;
          if (delay) { setTimeout(() => { const r = actions.list(); json(r.status, r.body); }, delay); return undefined; }
          const r = actions.list();
          return json(r.status, r.body);
        }
        const m = /^actions\/([^/]+)\/([^/]+)$/.exec(route);
        if (!m || req.method !== 'POST') return json(404, { ok: false, error: 'not_found' });
        let body = {};
        try { body = raw.length ? JSON.parse(raw.toString('utf8')) : {}; } catch { body = {}; }
        const r = actions.run(decodeURIComponent(m[1]), decodeURIComponent(m[2]), body);
        return json(r.status, r.body);
      }

      if (route === 'config' && heldConfig) {
        heldConfig.asked();
        heldConfig.gate.then(() => json(503, { ok: false }));
        return undefined;
      }
      if (route === 'config') return json(200, { ok: true, config: config || WG_CONFIG, hash: config ? 'e2e-new' : 'e2e' });
      if (route === 'config/check' && config) return json(200, url.searchParams.get('hash') === 'e2e-new' ? { ok: true, updated: false } : { ok: true, updated: true, config, hash: 'e2e-new' });

      if (route === 'push' || route.startsWith('push/')) {
        if (!tokens.has(req.headers['x-api-token'])) return json(401, { ok: false, error: 'unauthorized' });
        if (!push) return json(404, { ok: false, error: 'not_found' });
        if (route === 'push' && req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
          streams.add(res);
          res.on('close', () => streams.delete(res));
          sse(res, 'hello', {
            server_time: new Date().toISOString(), keepalive_s: 25, retention_h: 72, via: 'direct',
            unread: unread(), topics: push.topics,
            // newer servers: quiet hours (1.156) and control-event state
            ...(push.quiet !== undefined ? { quiet: push.quiet } : {}),
            ...(push.state ? { state: push.state } : {}),
          });
          const since = Number(req.headers['last-event-id'] || url.searchParams.get('since') || 0);
          for (const n of [...push.items].reverse()) {
            if (n.seq > since && n.state === 'delivered') {
              const { state, ...payload } = n;
              sse(res, 'notification', payload, n.seq);
            }
          }
          return undefined;
        }
        if (route === 'push/inbox') {
          return json(200, { ok: true, items: push.items.slice(0, Number(url.searchParams.get('limit')) || 100), unread: unread() });
        }
        if (route === 'push/ack') {
          const body = JSON.parse(raw.toString('utf8') || '{}');
          acks.push(body);
          if (body.state === 'read' || body.state === 'dismissed') {
            const ids = [];
            for (const n of push.items) if (body.seqs.includes(n.seq)) { n.state = body.state; ids.push(n.id); }
            for (const r of streams) sse(r, 'read', { ids });
          }
          return json(200, { ok: true });
        }
        if (route === 'push/prefs' && req.method === 'GET') {
          return json(200, {
            ok: true, enabled: true, mode: null, muted_topics: [], restricted: false,
            ...(push.quiet !== undefined ? { quiet: push.quiet } : {}),
            // GateControl 1.225.0: the person's e-mail channel of plugin topics
            ...(push.email ? { email_topics: push.email.topics, email_to: push.email.to, email_ready: push.email.ready } : {}),
          });
        }
        if (route === 'push/prefs') {
          const body = JSON.parse(raw.toString('utf8') || '{}');
          prefs.push(body);
          if (Array.isArray(body.email_topics)) {
            if (!push.email || !body.email_topics.every((x) => push.email.topics.some((tp) => tp.id === x.id))) return json(400, { ok: false, error: 'invalid_email_topics' });
            for (const x of body.email_topics) for (const tp of push.email.topics) if (tp.id === x.id) tp.enabled = x.enabled;
          }
          return json(200, { ok: true });
        }
        if (route === 'push/test') {
          const n = addNotification({ topic: 'system', priority: 'info', title: 'Testnachricht', body: 'Benachrichtigungen kommen auf diesem Gerät an.' });
          return json(200, { ok: true, seq: n.seq });
        }
        return json(404, { ok: false, error: 'not_found' });
      }

      // Company sign-in: public like enroll, 404 on servers without it.
      if (route === 'signin' || route.startsWith('signin/')) {
        if (signin && signin.handle({ method: req.method, route, raw }, json)) return undefined;
        return json(404, { ok: false, error: 'not_found' });
      }

      if (route === 'enroll') {
        return json(200, { ok: true, token: API_TOKEN, peerId: PEER_ID, config: null });
      }
      if (!tokens.has(req.headers['x-api-token'])) return json(401, { ok: false, error: 'unauthorized' });

      // Medien (plugin gatecontrol-medien, app API v1): the sources from the server; the plugin list names it beside
      // every other plugin that is set.
      if (medien) {
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...[school, vault, drive, mail, gatedrop, door, notes, familie, print].filter(Boolean).map((x) => x.entry()).filter(Boolean), medien.entry()] });
        }
        if (medien.handle({ method: req.method, route, raw, query: Object.fromEntries(url.searchParams) }, json)) return undefined;
      }

      // Meine Orte (GateControl 1.299): the profile's places and the address search; an older server: 404.
      // who is signed in (setPerson), for what goes on only with the same person
      if (req.method === 'GET' && route === 'me/profile' && person) return json(200, { ok: true, user: person });
      if (route.startsWith('me/profile/places') || route.startsWith('me/places/')) {
        if (places && places.handle(req, res, raw)) return undefined;
        return json(404, { ok: false, error: 'Not found' });
      }

      // „Fernzugriff“ stage 3: the plugin's SSH devices and the core's term-token (support/term-mock.js).
      if (term && term.handle({ method: req.method, url, raw, headers: req.headers }, res)) return undefined;

      // DNS protection of the VPN devices: the plugin's app API (status, pause, resume).
      if (dns && dns.handle({ method: req.method, route, raw, query: Object.fromEntries(url.searchParams) }, json)) return undefined;

      if (print) {
        // The plugin list names every plugin that is set, Drucken & Scannen among them (while it is listed).
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...[school, vault, drive, mail, gatedrop, door, notes, familie, print].filter(Boolean).map((x) => x.entry()).filter(Boolean)] });
        }
        if (print.handle({ method: req.method, route, raw, headers: req.headers }, json)) return undefined;
      }

      if (familie) {
        // The plugin list names every plugin that is set, Familie among them.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...[school, vault, drive, mail, gatedrop, door, notes, familie].filter(Boolean).map((x) => x.entry()).filter(Boolean)] });
        }
        if (familie.handle({ method: req.method, route, raw }, json)) return undefined;
      }

      if (notes) {
        // The plugin list names every plugin that is set (Notizen & Aufgaben only while it is licensed).
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...[school, vault, drive, mail, gatedrop, door, notes].filter(Boolean).map((x) => x.entry()).filter(Boolean)] });
        }
        if (notes.handle({ method: req.method, url, raw, headers: req.headers }, res)) return undefined;
      }

      if (door) {
        // The plugin list names every plugin that is set.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...[school, vault, drive, mail, gatedrop].filter(Boolean).map((x) => x.entry()), door.entry()] });
        }
        if (door.handle({ method: req.method, route, query: Object.fromEntries(url.searchParams) }, json)) return undefined;
      }

      if (gatedrop) {
        // The plugin list names every plugin that is set.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...(school ? [school.entry()] : []), ...(vault ? [vault.entry()] : []), ...(drive ? [drive.entry()] : []), ...(mail ? [mail.entry()] : []), gatedrop.entry()] });
        }
        if (gatedrop.handle({ method: req.method, url, raw, headers: req.headers }, res)) return undefined;
      }

      if (mail) {
        // The plugin list names every plugin that is set.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...(school ? [school.entry()] : []), ...(vault ? [vault.entry()] : []), ...(drive ? [drive.entry()] : []), mail.entry()] });
        }
        if (mail.handle({ method: req.method, url, raw, headers: req.headers }, res)) return undefined;
      }

      if (drive) {
        // The plugin list names every plugin that is set.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...(school ? [school.entry()] : []), ...(vault ? [vault.entry()] : []), drive.entry()] });
        }
        if (drive.handle({ method: req.method, url, raw, headers: req.headers }, res)) return undefined;
      }

      if (vault) {
        // The plugin list names the other plugins too when they are set.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, ...(school ? [school.entry()] : []), vault.entry()] });
        }
        if (vault.handle({ method: req.method, route, query: Object.fromEntries(url.searchParams), raw }, json)) return undefined;
      }

      if (school) {
        const ctx = { method: req.method, route, query: Object.fromEntries(url.searchParams), raw };
        // The plugin list names both plugins when both are set.
        if (route === 'plugins') {
          const list = messenger ? [{ id: 'gatecontrol-messenger', name: 'Messenger', version: '1.0.0', tab: { label: 'Chats', icon: 'M0 0' } }] : [];
          return json(200, { ok: true, plugins: [...list, school.entry()] });
        }
        if (school.handle(ctx, json)) return undefined;
      }

      if (messenger) {
        const sendRaw = (status, type, data) => {
          res.writeHead(status, { 'Content-Type': type, 'Content-Length': data.length });
          res.end(data);
        };
        // drop: no answer at all (the connection is cut — a gap in the network)
        const ctx = { method: req.method, route, query: Object.fromEntries(url.searchParams), raw, headers: req.headers, drop: () => req.socket.destroy() };
        if (messenger.handle(ctx, json, sendRaw)) return undefined;
      }

      // Fernzugriff: Remote Desktops (the plugin's /client/rdp*), the connect data with plain-text credentials
      // (no ECDH in the mock) and the audit of the sessions
      if (rdp && (route === 'rdp' || route.startsWith('rdp/'))) {
        const m = /^rdp\/([^/]+)\/(connect|session)$/.exec(route);
        if (route === 'rdp' && req.method === 'GET') return json(200, { ok: true, routes: rdp.routes.map((r) => ({ ...r, status: { online: true } })) });
        const r = m ? rdp.routes.find((x) => String(x.id) === m[1]) : null;
        if (!r) return json(404, { ok: false });
        if (m[2] === 'connect') {
          const port = server.address().port;
          // a gateway route to this mock: no tunnel needed, the TCP check reaches it
          return json(200, { ok: true, connection: { ...r, connect_address: '127.0.0.1', connect_port: port, username: rdp.username, password: rdp.password, domain: rdp.domain } });
        }
        let body = {};
        try { body = raw.length ? JSON.parse(raw.toString('utf8')) : {}; } catch { body = {}; }
        if (req.method === 'POST') {
          const id = rdp.sessions.length + 1;
          rdp.sessions.push({ op: 'start', route: r.id, id });
          return json(200, { ok: true, session: { id } });
        }
        if (req.method === 'DELETE') { rdp.sessions.push({ op: 'end', route: r.id, ...body }); return json(200, { ok: true }); }
        return json(200, { ok: true });
      }

      switch (route) {
        case 'ping': return json(200, { ok: true });
        case 'register': return json(200, { ok: true, peerId: PEER_ID, hash: null, config: null });
        case 'config': return json(200, { ok: true, config: null, hash: null });
        case 'config/check': return json(200, { ok: true, changed: false });
        case 'heartbeat': return json(200, { ok: true });
        case 'status': return json(200, { ok: true });
        case 'permissions': return json(200, { ok: true, permissions: perms, portalUrl: null, autoOpenPortal: false, ...(dns ? { vpnDns: dns.vpnDns() } : {}) });
        case 'services': return json(200, { ok: true, services });
        case 'policy':
          if (!policy) return json(404, { ok: false });
          return json(200, { ok: true, version: policyVersion, managed: true, policy, sources: {} });
        case 'peer-info': return json(200, { ok: true, peer: { id: PEER_ID, name: 'e2e', enabled: peerEnabled } });
        case 'traffic': return json(200, { ok: true, traffic: {} });
        case 'dns-check': return json(200, { ok: true });
        case 'support-bundle': return json(201, { ok: true, bundle: { id: 1, created_at: '2026-10-02 10:00:00', size_bytes: raw.length } });
        case 'update/check': {
          if (!update) return json(200, { ok: true, available: false });
          const port = server.address().port;
          return json(200, {
            ok: true,
            available: true,
            version: update.version,
            downloadUrl: `https://127.0.0.1:${port}/download/${update.fileName}`,
            releaseNotes: 'E2E test release',
            manifest: update.manifest,
            signature: update.signature,
          });
        }
        default:
          if (route.startsWith('rdp')) return json(200, { ok: true, services: [], routes: [] });
          return json(200, { ok: true });
      }
    });
  });

  // the WebSocket of the SSH terminal (only with setTerm())
  server.on('upgrade', (req, socket, head) => {
    if (!term || !term.upgrade(req, socket, head)) socket.destroy();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  return {
    url: `https://127.0.0.1:${port}`,
    caPem: cert,
    token: API_TOKEN,
    peerId: PEER_ID,
    requests,
    /** One more device token, as after setting this PC up anew. */
    addToken(token) { tokens.add(token); },
    /** GET me/profile names this person: { id, name } (null: an older server, 404). */
    setPerson(p) { person = p; },
    /** The server sends the app to another address from now on (null: answers itself again). */
    setRedirect(origin) { redirect = origin; },
    setUpdate(offer) { update = offer; },
    /** The admin has changed the configuration: another address of this device. */
    setPeerEnabled(on) { peerEnabled = on; },
    newConfig() { config = WG_CONFIG.replace('10.8.0.2/32', '10.8.0.7/32'); return config; },
    setPolicy(p, version = 'e2e0000000000001') { policy = p; policyVersion = version; },
    /** Enables push: { topics: [{ id, label }], items: [notification payloads] (newest first), email?: { topics: [{ id, label, enabled }], to, ready } }. */
    setPush(p) {
      push = { topics: p.topics || [], items: [], quiet: p.quiet, state: p.state || null, email: p.email ? { topics: (p.email.topics || []).map((x) => ({ ...x })), to: p.email.to ?? null, ready: p.email.ready !== false } : null };
      for (const n of [...(p.items || [])].reverse()) addNotification(n);
    },
    /** Sends a notification to the open streams (and the inbox). */
    pushNotification: (n) => addNotification(n),
    pushStreams: () => streams.size,
    /** Enables the Messenger plugin ({ features } as `GET me` lists them); returns its in-memory state (support/messenger-mock.js). */
    setMessenger(opts = {}) {
      messenger = createMessenger({ ...opts, emit: (type, data) => { for (const r of streams) sse(r, 'plugin', { plugin: 'gatecontrol-messenger', type, data }); } });
      return messenger;
    },
    /** Enables the Schule plugin (support/school-mock.js); returns its state. */
    setSchool(opts = {}) {
      school = createSchool(opts);
      return school;
    },
    /** Enables the plugin Medien (support/medien-mock.js: the sources from the server); returns its state. */
    setMedien(opts = {}) {
      medien = createMedien(opts);
      return medien;
    },
    /** Enables the Familie plugin ("Internet zu Hause", support/familie-mock.js); returns its state. */
    setFamilie(opts = {}) {
      familie = createFamilie(opts);
      return familie;
    },
    /** A server with the DNS protection of the VPN devices (support/dns-mock.js); returns its state. */
    setDns(opts = {}) {
      dns = createDns(opts);
      return dns;
    },
    /** Enables the plugin Drucken & Scannen (support/print-mock.js); returns its state. */
    setPrint(opts = {}) {
      print = createPrint(opts);
      return print;
    },
    /** Enables the Drive plugin (support/drive-mock.js, the core's fake server on its own port); returns it. */
    async setDrive(opts = {}) {
      drive = await createDrive(opts);
      return drive;
    },
    /** Enables the Mail plugin (support/mail-mock.js, the core's fake server on its own port); returns it. */
    async setMail(opts = {}) {
      mail = await createMail(opts);
      return mail;
    },
    /** Enables Notizen & Aufgaben (support/notes-mock.js, the core's fake server on its own port); returns it. */
    async setNotes(opts = {}) {
      notes = await createNotes(opts);
      return notes;
    },
    /** „Meine Orte“ of the profile (support/places-mock.js, the core's fake mounted here); returns it ({ srv }). */
    async setPlaces(opts = {}) {
      places = await createPlaces(opts);
      return places;
    },
    /** Enables the GateDrop plugin (support/gatedrop-mock.js, the core's fake server on its own port); returns it. */
    async setGateDrop(opts = {}) {
      gatedrop = await createGateDrop(opts);
      return gatedrop;
    },
    /** Enables the SSH terminal of „Fernzugriff“ (support/term-mock.js, the core's test server on its own port); returns it. */
    async setTerm() {
      term = await createTerm();
      return term;
    },
    /** Enables the Vault plugin (support/vault-mock.js, the core's fake server); returns its state. */
    setVault(opts = {}) {
      vault = createVault(opts);
      return vault;
    },
    /** A chat notification (kind "message") to the open streams — not stored in the inbox. */
    pushChat(n) {
      const seq = push.items.reduce((m, x) => Math.max(m, x.seq), 100) + 1 + (push.chatSeq = (push.chatSeq || 0) + 1) * 1000;
      const payload = {
        seq, id: seq, event_id: 'plugin:gatecontrol-messenger:message', topic: 'plugin:gatecontrol-messenger:message', priority: 'normal',
        kind: 'message', created_at: new Date().toISOString(), expires_at: null, silent: false, ...n,
      };
      for (const r of streams) sse(r, 'notification', payload, seq);
      return payload;
    },
    /** Sends `event: control` (no id) to the open streams, e.g. { type: 'policy_changed', policy_version: 2 }. */
    pushControl(c) { for (const res of streams) sse(res, 'control', c); },
    /** A realtime event of a plugin to the open streams (`event: plugin`), e.g. ('gatecontrol-mail', 'calendar', { kind: 'changed' }). */
    pushPlugin(plugin, type, data) { for (const res of streams) sse(res, 'plugin', { plugin, type, data }); },
    /** GET config waits until release() (then 503: the app takes what it has); `arrived` resolves when it is asked. */
    holdConfig() {
      const h = {};
      h.arrived = new Promise((r) => { h.asked = r; });
      h.gate = new Promise((r) => { h.release = () => { heldConfig = null; r(); }; });
      heldConfig = h;
      return h;
    },
    acks: () => acks.slice(),
    /** Canned Nominatim answers: { search: [results], reverse: result }. */
    setGeocode(g) { geocode = { ...geocode, ...g }; },
    /** Enables Tür & Kamera with home cameras (support/door-mock.js); returns its state. */
    setDoor(opts = {}) {
      door = createDoor(opts);
      return door;
    },
    pushPrefs: () => prefs.slice(),
    /** A server with the plugins' quick actions (support/actions-mock.js); returns its state ({ actions, log, onRun }). */
    setActions(opts = {}) {
      actions = createActions(opts);
      return actions.state;
    },
    /** Enables company sign-in (support/signin-mock.js); returns its state (issued codes, issueHandoff). */
    setSignin(opts = {}) {
      signin = createSignin(opts);
      return signin;
    },
    /** Remote Desktops of Fernzugriff: { routes, username, password, domain }; returns its state ({ sessions }). */
    setRdp(opts = {}) {
      rdp = { routes: opts.routes || [], username: opts.username || 'anna', password: opts.password || 'e2e-pass-1', domain: opts.domain || 'BUERO', sessions: [] };
      return rdp;
    },
    /** The services of the Dienste page: [{ id, name, domain, url, protocol, hasAuth }]. */
    setServices(list = []) { services = list.map((x) => ({ ...x })); },
    setPermissions(p = {}) { perms = { ...p }; },
    count(pathname) { return requests.filter((r) => r.path === pathname).length; },
    close: () => new Promise((resolve) => {
      if (drive) drive.close().catch(() => {});
      if (mail) mail.close().catch(() => {});
      if (notes) notes.close().catch(() => {});
      if (places) places.close().catch(() => {});
      if (gatedrop) gatedrop.close().catch(() => {});
      if (term) term.close().catch(() => {});
      for (const res of streams) res.end();
      streams.clear();
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}

module.exports = { startMockServer, buildUpdateOffer, API_TOKEN };
