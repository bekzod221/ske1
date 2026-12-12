// notify.js — structured Telegram notifier for the EdgyHacks auth backend.
//
// Replaces the old one-liner `bot.sendMessage('@edgynotifier', "New launch from hwid: ...")`
// calls. Every event goes through notify() which renders an HTML card with the game, key,
// hwid, version, expiry, and the caller's IP / country (+ flag) / city / ISP / VPN flag.
//
// Nothing here ever throws into a route: all sends are fire-and-forget and geo lookups have a
// short timeout with a cache, so a slow lookup can't delay an auth response.
//
// Env:
//   TG_BOT_TOKEN   bot token (falls back to the hardcoded one for local runs)
//   TG_CHANNEL     target chat, default '@edgynotifier'
//   TG_NOTIFY      set to "0" to silence all notifications

const TelegramBot = require('node-telegram-bot-api');

const BOT_TOKEN = process.env.TG_BOT_TOKEN || "8751382190:AAHR1JzTVp7S0KGTCPosik8eumSij8TRO3U";
const CHANNEL   = process.env.TG_CHANNEL || '@edgynotifier';
const ENABLED   = process.env.TG_NOTIFY !== '0';

const bot = new TelegramBot(BOT_TOKEN);

// ---------------------------------------------------------------- games

// Slug -> pretty label + emoji. `game` on an event may be any of these slugs, or a raw
// string (then it's shown as-is with a generic pad icon). Add new titles here only.
const GAMES = {
    mlbb:      { label: 'Mobile Legends: Bang Bang', emoji: '⚔️' },
    pubgm:     { label: 'PUBG Mobile',               emoji: '🔫' },
    codm:      { label: 'Call of Duty: Mobile',       emoji: '🎖' },
    cops:      { label: 'Critical Ops',               emoji: '🪖' },
    so2:       { label: 'Standoff 2',                 emoji: '🎯' },
    ff:        { label: 'Free Fire',                  emoji: '🔥' },
    delta:     { label: 'Delta Force',                emoji: '🚁' },
    opbr:      { label: 'One Piece Bounty Rush',      emoji: '🏴‍☠️' },
    combat:    { label: 'Combat Master',              emoji: '💥' },
    flame:     { label: 'CounterFlame',               emoji: '🧨' },
    '8bp':     { label: '8 Ball Pool',                emoji: '🎱' },
};

function gameOf(game) {
    if (!game) return { label: 'Unknown', emoji: '🎮' };
    const g = GAMES[String(game).toLowerCase()];
    return g || { label: String(game), emoji: '🎮' };
}

// The client's User-Agent names the real app, e.g.
//   "CriticalOps/3392 CFNetwork/3826.600.41 Darwin/24.6.0"
// which is far more reliable than the route it authed through — a key can hit /mlbbnew
// from any game. Map the UA product token onto a GAMES slug.
const UA_ALIASES = {
    criticalops: 'cops', 'critical-ops': 'cops', critops: 'cops',
    mobilelegends: 'mlbb', mlbb: 'mlbb', mobilelegend: 'mlbb',
    pubgmobile: 'pubgm', pubgm: 'pubgm', pubg: 'pubgm', shadowtrackerextra: 'pubgm',
    callofduty: 'codm', codm: 'codm', activision: 'codm', codmobile: 'codm',
    standoff2: 'so2', standoff: 'so2', so2: 'so2',
    freefire: 'ff', ff: 'ff', dragon: 'ff',
    deltaforce: 'delta', delta: 'delta',
    bountyrush: 'opbr', opbr: 'opbr', onepiece: 'opbr',
    combatmaster: 'combat', combat: 'combat',
    counterflame: 'flame', flame: 'flame',
    '8ballpool': '8bp', eightballpool: '8bp', '8bp': '8bp',
};

// UA products that say nothing about the game — never treat these as the app name.
const UA_GENERIC = new Set([
    'cfnetwork', 'darwin', 'mozilla', 'okhttp', 'dalvik', 'curl', 'wget',
    'postmanruntime', 'python-requests', 'java', 'go-http-client', 'axios',
    'node-fetch', 'unity', 'unityplayer', 'applecoremedia', 'alamofire',
]);

// Returns a GAMES slug, or the raw product name so an unmapped app still shows its real
// title instead of "Unknown"; '' when the UA tells us nothing.
function gameFromUA(req) {
    const ua = req?.headers?.['user-agent'];
    if (!ua) return '';
    for (const token of String(ua).trim().split(/\s+/)) {
        const product = token.split('/')[0].replace(/[^A-Za-z0-9._-]/g, '');
        if (!product) continue;
        const norm = product.toLowerCase().replace(/[._-]/g, '');
        if (UA_GENERIC.has(norm)) continue;
        if (UA_ALIASES[norm]) return UA_ALIASES[norm];
        // Unknown but app-looking token (not a bare version/number): show it as-is.
        if (/[A-Za-z]{3}/.test(product)) return product;
    }
    return '';
}

// ---------------------------------------------------------------- client ip

// Render / any reverse proxy puts the real client first in x-forwarded-for.
function clientIp(req) {
    if (!req) return '';
    const xff = req.headers?.['x-forwarded-for'];
    if (xff) {
        const first = String(xff).split(',')[0].trim();
        if (first) return first.replace(/^::ffff:/, '');
    }
    const ip = req.headers?.['cf-connecting-ip'] || req.headers?.['x-real-ip'] || req.ip || '';
    return String(ip).replace(/^::ffff:/, '');
}

function isPrivateIp(ip) {
    return !ip
        || ip === '::1'
        || /^(10\.|127\.|192\.168\.|169\.254\.|f[cd])/i.test(ip)
        || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
}

// ---------------------------------------------------------------- geo

// ISO-3166 alpha-2 -> regional indicator pair (🇺🇦 etc).
function flagOf(cc) {
    if (!cc || cc.length !== 2) return '🏳';
    return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1f1e6 + c.charCodeAt(0) - 65));
}

const geoCache = new Map();           // ip -> { at, data }
const GEO_TTL  = 6 * 60 * 60 * 1000;  // 6h — a phone's IP rarely moves countries

async function fetchJson(url, ms = 2500) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), ms);
    try {
        const r = await fetch(url, { signal: ctl.signal });
        if (!r.ok) return null;
        return await r.json();
    } catch {
        return null;
    } finally {
        clearTimeout(t);
    }
}

// Two free keyless providers; ipwho.is first (https), ip-api.com as fallback.
async function geo(ip) {
    if (isPrivateIp(ip)) return { local: true };

    const hit = geoCache.get(ip);
    if (hit && Date.now() - hit.at < GEO_TTL) return hit.data;

    let out = null;

    const a = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}?fields=success,country,country_code,region,city,connection,timezone`);
    if (a && a.success !== false) {
        out = {
            country: a.country,
            cc: a.country_code,
            region: a.region,
            city: a.city,
            isp: a.connection?.isp || a.connection?.org,
            asn: a.connection?.asn ? `AS${a.connection.asn}` : '',
            tz: a.timezone?.id || a.timezone,
        };
    } else {
        const b = await fetchJson(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,isp,as,timezone,proxy,hosting,mobile`);
        if (b && b.status === 'success') {
            out = {
                country: b.country,
                cc: b.countryCode,
                region: b.regionName,
                city: b.city,
                isp: b.isp,
                asn: b.as,
                tz: b.timezone,
                proxy: b.proxy,
                hosting: b.hosting,
                mobile: b.mobile,
            };
        }
    }

    if (out) geoCache.set(ip, { at: Date.now(), data: out });
    return out;
}

// ---------------------------------------------------------------- formatting

function esc(s) {
    return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Shorten a long HWID/visitorid so the card stays readable; full value still copyable.
function shortId(id) {
    const s = String(id ?? '');
    return s.length > 28 ? `${s.slice(0, 12)}…${s.slice(-8)}` : s;
}

function timeLeft(expiresAt) {
    if (!expiresAt) return '';
    // Accepts "DD.MM.YYYY HH:MM:SS" (db format) or anything Date can parse.
    let d;
    const m = /^(\d{2})\.(\d{2})\.(\d{4}) (\d{2}):(\d{2}):(\d{2})$/.exec(String(expiresAt).trim());
    if (m) d = new Date(+m[3], +m[2] - 1, +m[1], +m[4], +m[5], +m[6]);
    else d = new Date(expiresAt);
    if (isNaN(d)) return '';

    let ms = d - Date.now();
    if (ms <= 0) return 'expired';
    const days = Math.floor(ms / 86400000);
    const hrs  = Math.floor((ms % 86400000) / 3600000);
    const mins = Math.floor((ms % 3600000) / 60000);
    if (days) return `${days}d ${hrs}h left`;
    if (hrs)  return `${hrs}h ${mins}m left`;
    return `${mins}m left`;
}

// Pull a readable device string out of the User-Agent when the client doesn't send one.
function deviceOf(req, explicit) {
    if (explicit) return explicit;
    const ua = req?.headers?.['user-agent'];
    if (!ua) return '';
    const m = /\(([^)]+)\)/.exec(ua);
    return (m ? m[1] : ua).slice(0, 60);
}

const KINDS = {
    launch:   { icon: '🚀', title: 'NEW LAUNCH' },
    admin:    { icon: '👑', title: 'ADMIN LAUNCH' },
    denied:   { icon: '⛔️', title: 'ACCESS DENIED' },
    free:     { icon: '🪤', title: 'FREE-LOGIN ATTEMPT' },
    trial:    { icon: '🎁', title: 'TRIAL LAUNCH' },
    vip:      { icon: '💎', title: 'VIP CHECK OK' },
    visit:    { icon: '👀', title: 'SITE VISIT' },
    hwidreset:{ icon: '♻️', title: 'HWID RESET' },
    version:  { icon: '🧩', title: 'VERSION CHANGED' },
    error:    { icon: '🛑', title: 'SERVER ERROR' },
};

function row(icon, label, value) {
    return value === '' || value === undefined || value === null
        ? null
        : `${icon} <b>${label}</b>  ${value}`;
}

/**
 * Send one structured notification. Never throws, never blocks the caller.
 *
 * notify('launch', {
 *   req,                 // express request — IP, UA and endpoint are read from it
 *   game: 'mlbb',        // slug from GAMES, or any label string
 *   key, hwid, version,
 *   expiresAt,           // db value ("DD.MM.YYYY HH:MM:SS") or ISO
 *   device,              // optional, else parsed from User-Agent
 *   note,                // optional free-text line
 *   extra: { Uid: '123' } // optional extra rows
 * })
 */
function notify(kind, opts = {}) {
    if (!ENABLED) return Promise.resolve();
    const k = KINDS[kind] || { icon: 'ℹ️', title: String(kind).toUpperCase() };
    const { req, game, key, hwid, version, expiresAt, device, note, extra } = opts;
    const ip = opts.ip || clientIp(req);

    return geo(ip)
        .then((g) => {
            // UA wins: the route a key authed through is not the game it's running in.
            const gi = gameOf(gameFromUA(req) || game);
            const left = timeLeft(expiresAt);
            const flags = [];
            if (g?.proxy)   flags.push('proxy/VPN');
            if (g?.hosting) flags.push('datacenter');
            if (g?.mobile)  flags.push('mobile data');

            const lines = [
                `${k.icon} <b>${k.title}</b>`,
                `${gi.emoji} <b>${esc(gi.label)}</b>`,
                '',
                row('🔑', 'Key     ', key ? `<code>${esc(key)}</code>` : ''),
                row('🖥', 'HWID    ', hwid ? `<code>${esc(shortId(hwid))}</code>` : ''),
                row('🧩', 'Version ', version ? esc(version) : ''),
                row('⏳', 'Expires ', expiresAt ? `${esc(expiresAt)}${left ? ` <i>(${left})</i>` : ''}` : ''),
            ];

            const dev = deviceOf(req, device);
            const extraRows = Object.entries(extra || {}).map(([k2, v]) => row('•', esc(k2), esc(v)));
            if (extraRows.some(Boolean)) lines.push(...extraRows);

            lines.push('');
            if (g?.local) {
                lines.push(row('🌐', 'IP      ', `<code>${esc(ip || 'n/a')}</code> <i>(local)</i>`));
            } else {
                lines.push(
                    row(g?.cc ? flagOf(g.cc) : '🏳', 'Country ', g?.country ? `${esc(g.country)} (${esc(g.cc || '?')})` : '<i>unknown</i>'),
                    row('🏙', 'City    ', [g?.city, g?.region].filter(Boolean).map(esc).join(', ')),
                    row('🌐', 'IP      ', ip ? `<code>${esc(ip)}</code>` : ''),
                    row('📡', 'ISP     ', [g?.isp, g?.asn].filter(Boolean).map(esc).join(' · ')),
                    row('🕰', 'Local tz', g?.tz ? esc(g.tz) : ''),
                    row('⚠️', 'Flags   ', flags.join(', ')),
                );
            }

            lines.push(
                row('📱', 'Device  ', dev ? esc(dev) : ''),
                row('🧭', 'Route   ', req ? `<code>${esc(req.method)} ${esc((req.originalUrl || req.url || '').split('?')[0])}</code>` : ''),
                row('🕒', 'Time    ', `${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC`),
                note ? `\n💬 <i>${esc(note)}</i>` : null,
            );

            const text = lines.filter(l => l !== null).join('\n');
            return bot.sendMessage(CHANNEL, text, {
                parse_mode: 'HTML',
                disable_web_page_preview: true,
            });
        })
        .catch((err) => {
            console.error('[notify] failed:', err?.message || err);
        });
}

module.exports = { notify, clientIp, geo, flagOf, gameOf, gameFromUA, GAMES, bot, CHANNEL };
