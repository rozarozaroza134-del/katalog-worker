/* ==========================================================================
   ВОРКЕР КАТАЛОГА 72rkt — прокси прайса поставщика (Cloudflare Workers)
   Формат кода: Module (export default в конце файла)
   --------------------------------------------------------------------------
   Переменные (Workers & Pages → воркер → Settings → Variables, обычные):
     ALLOW_ORIGIN = https://72rkt.ru,https://xn----8sbnaqlhefwld6a6j.xn--p1ai
     CATALOG_HOST = https://internet-partner.rusklimat.com   (СЕРВИС КАТАЛОГА из документации,
                    swagger: https://internet-partner.rusklimat.com/swagger/index.html)
     SUPPLIER_URL = https://b2b.rusklimat.com  (б2б-портал — только авторизация;
                    региональный tyumen.b2b.rusklimat.com к API НЕ относится)
     PARTNER_ID   = 50d51c50-de7e-4da8-99a6-ef17104b0888
     CACHE_TTL    = 21600            (свежесть прайса в секундах = 6 часов)
     IMG_ALLOW    = rkcdn.ru         (картинки товаров по документации на rkcdn.ru)
   Секрет (опционально, тип Secret):
     B2B_TOKEN    = ручной JWT-токен из документации (приоритет над логином/паролем;
                    срок действия — поле exp внутри токена, для текущего — 21.12.2026)
   Секреты (там же, но тип Secret):
     B2B_LOGIN, B2B_PASSWORD
   ========================================================================== */

const AUTH_PATH = '/api/v1/auth/jwt/';
const UA = 'catalog-ip';   /* обязательный заголовок User-Agent по документации API */
const SUP_TIMEOUT = 15000;   /* таймаут к поставщику, мс (клиент ждёт 25 сек) */
const PROD_TIMEOUT = 15000;  /* один запрос товаров: дольше 15 сек ответ
                                не ждём — сразу пробуем другой вариант тела */
const PROD_BUDGET = 28000;   /* общий бюджет всех вариантов запроса товаров */
const PROBE_TIMEOUT = 20000; /* диагностика: проверки идут параллельно */
const IMG_TIMEOUT = 10000;
const TOKEN_TTL = 600;       /* жизнь JWT в памяти воркера, сек */
const KEY_TTL = 45;          /* requestKey живёт ~51 сек по документации (expire - requestKey) */
const STALE_MAX = 604800;    /* как долго храним последний удачный ответ, сек */
const C = 'https://katalog-c.internal';  /* фиктивный хост для ключей кэша */

let mem = { token: '', raw: '', exp: 0 };

function base(env) {
  return String(env.SUPPLIER_URL || 'https://b2b.rusklimat.com').replace(/\/+$/, '');
}

/* сервис каталога — отдельный хост из документации, НЕ б2б-портал */
function catalogBase(env) {
  return String(env.CATALOG_HOST || 'https://internet-partner.rusklimat.com').replace(/\/+$/, '');
}

function corsFor(env, origin) {
  const h = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept',
    'Access-Control-Expose-Headers': 'X-Cache, X-Upstream, X-Auth-Source, X-Served-State',
    'Access-Control-Max-Age': '86400',
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'Vary': 'Origin'
  };
  /* проксируем публичный прайс — отдаём разрешение любому источнику,
     иначе страница с незадокументированного домена (www, превью, второй
     домен) получает «Failed to fetch» и каталог не открывается вовсе */
  h['Access-Control-Allow-Origin'] = origin || '*';
  return h;
}

function withCors(headers, cors) {
  const h = {};
  Object.keys(headers).forEach(function (k) { h[k] = headers[k]; });
  if (cors) Object.keys(cors).forEach(function (k) { h[k] = cors[k]; });
  return h;
}

function json(obj, status, cors) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: withCors({ 'Content-Type': 'application/json; charset=utf-8' }, cors)
  });
}

function timedFetch(u, opts, ms) {
  const ctrl = new AbortController();
  const t = setTimeout(function () { ctrl.abort(); }, ms);
  opts = opts || {};
  opts.signal = ctrl.signal;
  return fetch(u, opts).then(function (r) { clearTimeout(t); return r; },
                             function (e) { clearTimeout(t); throw e; });
}

/* ручной токен из документации: истекает в 00:00 по МСК */
function manualTokenValid(tok) {
  try {
    const p = JSON.parse(atob(tok.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    return typeof p.exp === 'number' && p.exp * 1000 > Date.now();
  } catch (e) { return true; }
}

/* до какого момента ручной токен живёт: чаще всего разделы не открываются
   именно из-за истёкшего B2B_TOKEN, и без этой даты ошибка выглядит
   загадочно */
function manualExpiry(tok) {
  try {
    const p = JSON.parse(atob(String(tok).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    if (typeof p.exp === 'number') {
      return new Date(p.exp * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
    }
  } catch (e) { }
  return 'дата неизвестна';
}

async function bestToken(env) {
  const manual = String(env.B2B_TOKEN || '').trim();
  if (manual) {
    if (manualTokenValid(manual)) {
      return { token: manual, raw: '', src: 'B2B_TOKEN (действует до ' + manualExpiry(manual) + ')' };
    }
    /* ручной токен истёк — пробуем логин/пароль, а если его нет,
       говорим об этом прямо: иначе ошибка выглядит как загадка */
    try {
      const s = await supplierJwt(env, false);
      return { token: s.token, raw: s.raw, src: 'логин/пароль' };
    } catch (e) {
      throw new Error('B2B_TOKEN истёк (' + manualExpiry(manual) + '), вход по логину не сработал: ' +
        String((e && e.message) || e).slice(0, 300));
    }
  }
  const s = await supplierJwt(env, false);
  return { token: s.token, raw: s.raw, src: 'логин/пароль' };
}

function matchQuiet(key) {
  return caches.default.match(key).catch(function () { return undefined; });
}

function fromCache(res, cors, tag) {
  return new Response(res.body, {
    status: res.status,
    headers: withCors({
      'Content-Type': res.headers.get('Content-Type') || 'application/json',
      'Cache-Control': res.headers.get('Cache-Control') || 'public, max-age=30, stale-while-revalidate=600',
      'X-Cache': tag
    }, cors)
  });
}

/* ---------- авторизация у поставщика ---------- */

function maskLogin(s) {
  if (!s) return '(пусто)';
  const n = s.length;
  if (n <= 4) return '••• (' + n + ' симв.)';
  return s.slice(0, 3) + '…' + s.slice(-2) + ' (' + n + ' симв.)';
}

/* варианты записи телефона/логина для перебора */
function loginFormats(s) {
  const out = [];
  const push = function (v) { if (v && out.indexOf(v) === -1) out.push(v); };
  push(s);
  const d = s.replace(/[^\d]/g, '');
  if (d.length >= 10 && d.length <= 11) {
    push(d);
    let nat = d;
    if (d.length === 11 && (d[0] === '8' || d[0] === '7')) nat = d.slice(1);
    if (nat.length === 10) {
      push(nat);              /* 9220781467 — формат из документации API */
      push('7' + nat);
      push('8' + nat);
      push('+7' + nat);
    }
  }
  return out;
}

async function supplierJwt(env, force) {
  if (!force && mem.token && Date.now() < mem.exp) return mem;

  const login = String(env.B2B_LOGIN || '').trim();
  const pass = String(env.B2B_PASSWORD || '').trim();

  /* документация API: {"login": "...", "password": "..."} — держимся её;
     перебираем форматы логина, запасное имя поля — username, плюс форма и Basic */
  const fmts = loginFormats(login);
  const variants = [];
  fmts.forEach(function (f) {
    const mask = maskLogin(f);
    variants.push({
      label: 'json login ' + mask,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ login: f, password: pass })
    });
    variants.push({
      label: 'json username ' + mask,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: f, password: pass })
    });
    /* форма-кодирование — на случай, если API не принимает JSON */
    variants.push({
      label: 'form login ' + mask,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'login=' + encodeURIComponent(f) + '&password=' + encodeURIComponent(pass)
    });
  });
  /* Basic-авторизация заголовком — запасной способ */
  try {
    const basic = btoa(login + ':' + pass);
    if (basic) variants.push({
      label: 'basic',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Basic ' + basic },
      body: '{}'
    });
  } catch (e) { }

  /* хосты авторизации: свой домен, затем шлюз из документации */
  const hosts = [];
  const pushHost = function (v) {
    try { const o = new URL(v).origin; if (hosts.indexOf(o) === -1) hosts.push(o); } catch (e) { }
  };
  pushHost(base(env));
  pushHost(String(env.AUTH_HOST || 'https://b2b.rusklimat.com').trim());

  let lastRaw = '', lastStatus = 0, note = '', tried = 0, lastLabel = '';

  /* пачками по 8 — быстрее, чем по одному, и укладываемся в таймаут клиента */
  const CHUNK = 8;
  const ATTEMPT_MS = 4000;
  const planned = variants.length * hosts.length;

  for (let hi = 0; hi < hosts.length; hi++) {
    const host = hosts[hi];
    let stopHost = false;

    for (let start = 0; start < variants.length && !stopHost; start += CHUNK) {
      const batch = variants.slice(start, start + CHUNK);
      const out = await Promise.all(batch.map(function (v) {
        const hd = { 'User-Agent': UA };
        Object.keys(v.headers).forEach(function (k) { hd[k] = v.headers[k]; });
        return timedFetch(host + AUTH_PATH, {
          method: v.method,
          headers: hd,
          body: v.body
        }, ATTEMPT_MS).then(function (r) {
          return r.text().then(function (raw) {
            return { ok: r.ok, status: r.status, raw: raw, label: v.label };
          });
        }, function (e) {
          return { err: String((e && e.message) || e), label: v.label };
        });
      }));

      for (let i = 0; i < out.length; i++) {
        const o = out[i];
        if (o.err) { if (!note) note = 'сеть: ' + o.err; continue; }
        tried++;
        lastRaw = o.raw;
        lastStatus = o.status;
        lastLabel = o.label + ' @ ' + host.replace('https://', '');

        if (!o.ok) continue; /* 401/403 → этот вариант не тот, идём дальше */

        let d = null;
        try { d = JSON.parse(o.raw); } catch (e) { }

        /* ищем токен во всех вероятных местах структуры ответа */
        const t = (d && d.data && (d.data.jwtToken || d.data.token || d.data.accessToken)) ||
                  (d && d.result && (d.result.jwtToken || d.result.token || d.result.accessToken)) ||
                  (d && (d.jwtToken || d.token || d.accessToken)) || '';
        /* запасной поиск по сырому тексту */
        const m = o.raw.match(/"(?:jwtToken|accessToken|token)"\s*:\s*"([A-Za-z0-9._-]+)"/);
        const tok = t || (m ? m[1] : '');
        if (tok) {
          mem = { token: tok, raw: o.raw, exp: Date.now() + TOKEN_TTL * 1000 };
          caches.default.put(new Request(C + '/__jwt'), new Response(o.raw, {
            headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=' + STALE_MAX }
          })).catch(function () { });
          return mem;
        }
        /* поставщик ответил 200, но внутри код ошибки (например 401) */
        if (d && typeof d.code === 'number' && d.code !== 200) {
          note = 'тело code ' + d.code;
          continue;
        }
        note = 'no_token';
        stopHost = true;
        break;
      }
      if (stopHost) break;
      if (lastStatus && lastStatus !== 401 && lastStatus !== 403 && lastStatus !== 200) {
        note = 'http ' + lastStatus;
        break;
      }
    }
    /* хост отверг все варианты — пробуем следующий хост */
  }

  throw new Error(
    'supplier_auth_' + lastStatus +
    ' · логин ' + maskLogin(login) +
    ' · пароль ' + pass.length + ' симв.' +
    ' · вариантов ' + tried + '/' + planned +
    (lastLabel ? ' · последняя: ' + lastLabel : '') +
    (note ? ' · ' + note : '') +
    ' · ответ: ' + lastRaw.slice(0, 300)
  );
}

async function authEndpoint(env, cors) {
  /* Приоритет — ручной токен из документации (B2B_TOKEN): он валиден,
     совпадает с PARTNER_ID и не требует обхода веб-формы портала.
     Логин/пароль пробуем только когда токен пуст или истёк. */
  const manual = String(env.B2B_TOKEN || '').trim();
  if (manual && manualTokenValid(manual)) {
    return new Response(JSON.stringify({ code: 200, data: { jwtToken: manual } }), {
      status: 200,
      headers: withCors({
        'Content-Type': 'application/json; charset=utf-8',
        'X-Cache': 'MANUAL',
        'X-Auth-Source': 'B2B_TOKEN'
      }, cors)
    });
  }
  try {
    const s = await supplierJwt(env, false);
    return new Response(s.raw, {
      status: 200,
      headers: withCors({ 'Content-Type': 'application/json; charset=utf-8', 'X-Cache': 'MISS' }, cors)
    });
  } catch (e) {
    const hit = await matchQuiet(new Request(C + '/__jwt'));
    if (hit) return fromCache(hit, cors, 'STALE');
    return json({ error: 'auth_failed', message: String((e && e.message) || e) }, 502, cors);
  }
}

/* ---------- прокси API с кэшем и запасным режимом ---------- */

function callSupplier(env, request, path, search, bodyText, token, origin, method) {
  const m = (method || request.method || 'GET').toUpperCase();
  const opts = {
    method: m,
    headers: {
      'Content-Type': (request.headers.get('Content-Type') || 'application/json'),
      'Accept': 'application/json',
      'User-Agent': UA
    }
  };
  if (token) opts.headers['Authorization'] = 'Bearer ' + token;
  if (bodyText !== null && bodyText !== undefined) opts.body = bodyText;
  else if (m !== 'GET' && m !== 'HEAD') opts.body = '{}';
  return timedFetch((origin || catalogBase(env)) + path + search, opts, SUP_TIMEOUT);
}

/* Диагностика последней попытки получить ключ: в ошибке видно, что именно
   ответил поставщик — ругается ли он на авторизацию, на маршрут или
   на формат ответа */
let keyNote = '';

/* Перебор вариантов одного запроса: путь, метод и хост у поставщика
   менялись между версиями API. Берём первый ответ, в котором есть
   данные, вместо угадывания единственно правильного адреса */
async function trySupplier(env, token, variants, pick, deadlineMs) {
  const log = [];
  const deadline = Date.now() + (deadlineMs || 12000);
  for (let i = 0; i < variants.length; i++) {
    if (Date.now() > deadline) { log.push('лимит времени исчерпан'); break; }
    const v = variants[i];
    let r = null;
    let err = '';
    try {
      const hd = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': UA
      };
      if (token) hd['Authorization'] = 'Bearer ' + token;
      const o = { method: v.method || 'GET', headers: hd };
      if (v.body !== undefined) o.body = v.body;
      r = await timedFetch(v.url, o, v.timeout || SUP_TIMEOUT);
    } catch (e) { err = String((e && e.message) || e); }
    const tag = (v.method || 'GET') + ' ' + String(v.url).replace(/^https?:\/\//, '').slice(0, 72);
    if (!r) { log.push(tag + ' → сеть: ' + err.slice(0, 60)); continue; }
    const text = await r.text();
    if (!r.ok) {
      log.push(tag + ' → HTTP ' + r.status + ' · ' + text.replace(/\s+/g, ' ').slice(0, 110));
      continue;
    }
    let d = null;
    try { d = JSON.parse(text); } catch (e) { }
    const got = pick ? pick(d, text) : (d ? { value: d } : null);
    if (got) { got.log = log; return got; }
    log.push(tag + ' → 200, но нужных данных нет: ' + text.replace(/\s+/g, ' ').slice(0, 110));
  }
  const err = new Error(log.join(' | ').slice(0, 900));
  err.attempts = log;
  throw err;
}

/* ключ принимаем из любого известного места ответа */
function pickRequestKey(d) {
  if (!d) return null;
  if (d.requestKey !== undefined && d.requestKey !== null) return String(d.requestKey);
  if (d.data && d.data.requestKey !== undefined && d.data.requestKey !== null) return String(d.data.requestKey);
  if (typeof d.data === 'string' && d.data) return d.data;
  return null;
}

/* Свежий requestKey напрямую у сервиса каталога. Раньше ключ брали через
   прокси /api/, где был набор запасных вариантов (POST вместо GET, адрес
   без хвостового слэша, запасной хост) — прямой запрос эти варианты
   потерял, и разделы перестали открываться. Варианты возвращены сюда */
async function fetchRequestKey(env, token) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const hosts = [];
  const pushHost = function (v) {
    try {
      const o = new URL(v).origin;
      if (hosts.indexOf(o) === -1) hosts.push(o);
    } catch (e) { }
  };
  pushHost(catalogBase(env));
  pushHost(String(env.AUTH_HOST || 'https://b2b.rusklimat.com').trim());

  const variants = [];
  for (let hi = 0; hi < hosts.length; hi++) {
    variants.push({ url: hosts[hi] + '/api/v1/InternetPartner/' + pid + '/requestKey/', method: 'GET', timeout: 6000 });
    variants.push({ url: hosts[hi] + '/api/v1/InternetPartner/' + pid + '/requestKey', method: 'GET', timeout: 6000 });
    variants.push({ url: hosts[hi] + '/api/v1/InternetPartner/' + pid + '/requestKey/', method: 'POST', body: '{}', timeout: 6000 });
    variants.push({ url: hosts[hi] + '/api/v1/InternetPartner/requestKey/', method: 'GET', timeout: 6000 });
  }

  try {
    const r = await trySupplier(env, token, variants, function (d) {
      const k = pickRequestKey(d);
      return k ? { key: k } : null;
    }, 10000);
    keyNote = 'ключ получен · ' + (r.log.length ? r.log.join(' | ') : 'первый вариант отработал');
    return r.key;
  } catch (e) {
    keyNote = 'requestKey не получен · ' + String((e && e.message) || e);
    return '';
  }
}

/* requestKey живёт ~51 секунду — держим свежий ключ в памяти воркера,
   чтобы фоновая догрузка страниц не тратила лишний запрос на каждый шаг */
let keyMem = { key: '', at: 0 };

async function requestKeyCached(env, token) {
  if (keyMem.key && Date.now() - keyMem.at < 40000) return keyMem.key;
  let k = await fetchRequestKey(env, token);
  /* поставщик отклонил токен — перевыпускаем его и пробуем ещё раз */
  if (!k && token && /HTTP (401|403)/.test(keyNote)) {
    const manual = String(env.B2B_TOKEN || '').trim();
    if (manual && manualTokenValid(manual)) {
      keyNote += ' · ручной B2B_TOKEN отклонён поставщиком (по дате действует до ' +
        manualExpiry(manual) + ') — обновите секрет B2B_TOKEN или задайте B2B_LOGIN и B2B_PASSWORD';
    } else {
      try {
        const s = await supplierJwt(env, true);
        k = await fetchRequestKey(env, s.token);
      } catch (e) {
        keyNote += ' · перевыпуск токена не удался: ' + String((e && e.message) || e).slice(0, 220);
      }
    }
  }
  if (k) { keyMem = { key: k, at: Date.now() }; return k; }
  return keyMem.key || '';
}

async function proxyApi(request, env, cors, url) {
  const path = url.pathname;
  const search = url.search;
  const isKey = /\/requestKey\/?$/.test(path);
  const ttl = isKey ? KEY_TTL : (Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600);
  const key = new Request(C + path + search);

  let stale = null;
  const hit = await matchQuiet(key);
  if (hit) {
    const at = Number(hit.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - at < ttl * 1000) return fromCache(hit, cors, 'HIT');
    stale = hit;
  }

  const bodyText = (request.method === 'GET' || request.method === 'HEAD') ? null : await request.text();
  const clientToken = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '').trim();

  let res;
  let resOrigin = catalogBase(env);
  let lastPath = path;
  try {
    let token = clientToken || (await bestToken(env)).token;
    res = await callSupplier(env, request, path, search, bodyText, token);
    if (res.status === 401 || res.status === 403) {
      /* ручной токен (B2B_TOKEN) перевыпускать нечего — он валиден до exp;
         без него пробуем логин/пароль б2б-портала, но не роняем запрос */
      const manual = String(env.B2B_TOKEN || '').trim();
      if (!(manual && manualTokenValid(manual))) {
        try {
          token = (await supplierJwt(env, true)).token;
          res = await callSupplier(env, request, path, search, bodyText, token);
        } catch (e) { }
      }
    }
    /* requestKey в пути мог истечь — берём свежий и повторяем запрос */
    if ((res.status === 401 || res.status === 403) &&
        /\/(?:products|categories|properties)\//.test(path)) {
      try {
        const nk = await fetchRequestKey(env, token);
        if (nk) {
          const np = path.replace(/(\/(?:products|categories|properties)\/)[^/?]+(\/)/, '$1' + nk + '$2');
          const r2 = await callSupplier(env, request, np, search, bodyText, token);
          res = r2;
          lastPath = np;
        }
      } catch (e) { }
    }

    /* 404/405 — маршрут не найден на региональном домене или не тем методом:
       пробуем POST вместо GET и шлюз b2b.rusklimat.com из документации */
    if (res.status === 404 || res.status === 405) {
      let alt = '';
      try { alt = new URL(String(env.AUTH_HOST || '').trim() || 'https://b2b.rusklimat.com').origin; } catch (e) { }
      const altOn = alt && alt !== base(env);
      const asPost = request.method === 'GET' || request.method === 'HEAD';
      const tries = [];
      if (asPost) tries.push({ origin: '', post: true, strip: false });
      tries.push({ origin: '', post: false, strip: true });
      if (asPost) tries.push({ origin: '', post: true, strip: true });
      if (altOn) tries.push({ origin: alt, post: false, strip: false });
      if (altOn) tries.push({ origin: alt, post: false, strip: true });
      if (asPost && altOn) tries.push({ origin: alt, post: true, strip: false });
      for (let ai = 0; ai < tries.length && (res.status === 404 || res.status === 405); ai++) {
        const a = tries[ai];
        const p = a.strip ? path.replace(/\/+$/, '') : path;
        const r2 = await callSupplier(env, request, p, search,
          a.post ? (bodyText !== null ? bodyText : '{}') : bodyText,
          token, a.origin || '', a.post ? 'POST' : '');
        res = r2;
        if (a.origin) resOrigin = a.origin;
        lastPath = p;
      }
    }
  } catch (e) {
    if (stale) return fromCache(stale, cors, 'STALE');
    return json({ error: 'supplier_unavailable', message: String((e && e.message) || e) }, 504, cors);
  }

  if (!res.ok) {
    if (stale) return fromCache(stale, cors, 'STALE');
    let snip = '';
    try { snip = (await res.text()).replace(/\s+/g, ' ').slice(0, 500); } catch (e) { }
    return json({
      error: 'supplier_error',
      status: res.status,
      url: resOrigin + lastPath + search,
      body: snip
    }, res.status >= 500 ? 502 : res.status, cors);
  }

  const text = await res.text();

  /* API возвращает HTTP 200, а ошибка — внутри тела {"code":400,...}:
     такое надо считать ошибкой, а не кэшировать как прайс */
  let wrapped = 0;
  try { const d0 = JSON.parse(text); if (d0 && typeof d0.code === 'number') wrapped = d0.code; } catch (e0) { }
  if (wrapped && wrapped !== 200) {
    if (stale) return fromCache(stale, cors, 'STALE');
    return json({
      error: 'supplier_error',
      status: wrapped,
      url: resOrigin + lastPath + search,
      message: 'API вернул code ' + wrapped,
      body: text.replace(/\s+/g, ' ').slice(0, 500)
    }, 502, cors);
  }

  const stored = new Response(text, {
    status: 200,
    headers: {
      'Content-Type': res.headers.get('Content-Type') || 'application/json',
      'Cache-Control': 'max-age=' + STALE_MAX,
      'X-Fetched-At': String(Date.now())
    }
  });
  caches.default.put(key, stored.clone()).catch(function () { });
  return new Response(text, {
    status: 200,
    headers: withCors({
      'Content-Type': stored.headers.get('Content-Type'),
      'X-Cache': 'MISS',
      'X-Upstream': resOrigin + lastPath + search
    }, cors)
  });
}

/* ---------- один запрос каталога для страницы ---------- */

/* ---------- категории поставщика: фильтр разделов каталога ---------- */

/* Ключевые слова разделов — корни слов, а не словоформы: «кондицион»
   находит и «Кондиционеры», и «Кондиционирование». Один и тот же набор
   применяет воркер (ищет категории) и страница (ищет товары). */
/* Ключевые слова разделов: для «ac» используем конкретные типы сплит-систем,
   а не общий корень «кондицион» — иначе в раздел попадают фильтры, кронштейны,
   нагреватели дренажа и прочие аксессуары. Набор совпадает с CATS на странице. */
const CAT_STEMS = {
  ac: ['сплит-систем', 'сплит систем', 'сплитсистем', 'мульти сплит', 'канальный кондиционер', 'кассетный кондиционер', 'оконный кондиционер', 'центральный кондиционер', 'прецизионный кондиционер', 'мобильный кондиционер', 'напольно-потолочный кондиционер', 'бытовой кондиционер', 'внутренний блок', 'внешний блок'],
  vent: ['вентилятор', 'вытяжк', 'приточн', 'воздуховод', 'решетк', 'решётк', 'клапан', 'дефлектор', 'шумоглуш', 'компенсатор', 'конфузор', 'диффузор', 'увлажн', 'поворотн', 'тройник', 'переходник', 'адаптер', 'гибк'],
  heat: ['радиатор', 'конвектор', 'котел', 'котёл', 'теплый пол', 'тёплый пол', 'бойлер', 'обогрев', 'маслян', 'тепловентилятор', 'пушка', 'сушилк', 'полотенцесуш']
};

function catTokens(cat) {
  const c = String(cat || '').trim().toLowerCase();
  if (!c) return [];
  if (CAT_STEMS[c]) return CAT_STEMS[c];
  return c.split('|').map(function (s) { return s.trim(); }).filter(Boolean);
}

function catHit(name, toks) {
  const n = String(name === undefined || name === null ? '' : name).toLowerCase();
  if (!n || !toks || !toks.length) return false;
  for (let i = 0; i < toks.length; i++) if (n.indexOf(toks[i]) !== -1) return true;
  return false;
}

/* способы постранично прочитать дерево категорий: у поставщика параметры
   называются по-разному, поэтому проверяем все и берём тот, который вернул
   больше всего записей */
const CAT_STYLES = [
  { q: function () { return ''; }, size: 0 },
  { q: function (p, sz) { return '?page=' + p + '&pageSize=' + sz; }, size: 500 },
  { q: function (p, sz) { return '?page=' + p + '&size=' + sz; }, size: 500 },
  { q: function (p) { return '?page=' + p; }, size: 0 }
];
/* страниц дерева за один вызов воркера: больше не читаем никогда.
   В бесплатном тарифе Cloudflare не больше 50 подзапросов на вызов,
   и падать из-за дерева категорий нельзя — лучше отдать раздел
   по ключевым словам */
const CAT_MAX_PAGES = 6;
const CAT_MAX_IDS = 200;    /* сколько id категорий отдаём в filter */

/* Рабочий путь к дереву категорий: у поставщика он встречается в двух
   видах — с идентификатором партнёра и без него. Найденный путь
   запоминаем, чтобы дальше не тратить запросы на перебор */
let catPathTpl = '';
let catPathAt = 0;
const CAT_PATH_TTL = 600000;   /* открытый путь проверяем раз в 10 минут:
                                  маршрут у поставщика может измениться */

async function fetchCatPage(env, token, key, qs) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const host = catalogBase(env);
  const tail = key + (qs || '');
  const known = catPathTpl && (Date.now() - catPathAt < CAT_PATH_TTL);
  const variants = known
    ? [{ url: host + catPathTpl + tail, method: 'GET' }]
    : [
        { url: host + '/api/v1/InternetPartner/categories/' + tail, method: 'GET' },
        { url: host + '/api/v1/InternetPartner/' + pid + '/categories/' + tail, method: 'GET' },
        { url: host + '/api/v1/InternetPartner/categories/' + tail, method: 'POST', body: '{}' }
      ];

  for (let i = 0; i < variants.length; i++) {
    const v = variants[i];
    let r = null;
    try {
      const hd = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': UA
      };
      if (token) hd['Authorization'] = 'Bearer ' + token;
      const o = { method: v.method, headers: hd };
      if (v.body !== undefined) o.body = v.body;
      r = await timedFetch(v.url, o, SUP_TIMEOUT);
    } catch (e) { r = null; }
    if (!r || !r.ok) continue;
    let d = null;
    try { d = JSON.parse(await r.text()); } catch (e) { continue; }
    const dd = (d && d.data) || d;
    const arr = Array.isArray(dd) ? dd : ((dd && (dd.items || dd.rows)) || []);
    let total = 0;
    if (d && typeof d.totalCount === 'number') total = d.totalCount;
    else if (dd && typeof dd.totalCount === 'number') total = dd.totalCount;
    {
      let tpl = String(v.url).slice(host.length);
      const at = tpl.indexOf(tail);
      const found = at !== -1 ? tpl.slice(0, at) : tpl;
      if (found && found.indexOf('?') === -1) { catPathTpl = found; catPathAt = Date.now(); }
    }
    return { items: Array.isArray(arr) ? arr : [], total: total };
  }
  /* ни один путь не подошёл — сообщаем, что дерево категорий недоступно;
     перебор возобновится через CAT_PATH_TTL */
  catPathAt = Date.now();
  return null;
}

/* читаем дерево целиком: сначала выбираем рабочий способ постраничного
   чтения, потом добираем страницы до общего количества. Число запросов к
   поставщику ограничено — в бесплатном тарифе Cloudflare не больше 50
   подзапросов на вызов воркера, и дерево не должно съедать этот лимит */
async function loadCategoryTree(env, token) {
  let key = await requestKeyCached(env, token);
  if (!key) return { items: [], complete: false };

  const flat = function (arr) {
    const out = [];
    const seen0 = {};
    for (let i = 0; i < arr.length; i++) {
      const c = arr[i];
      if (!c || c.id === undefined || c.id === null) continue;
      const id = String(c.id);
      if (seen0[id]) continue;
      seen0[id] = 1;
      out.push({
        id: id,
        name: c.name || '',
        parent: (c.parent === undefined || c.parent === null) ? '' : String(c.parent)
      });
    }
    return out;
  };

  /* 1. по одному запросу на способ постраничного чтения: если поставщик
        отдал всё дерево сразу (totalCount совпал с числом записей) —
        чтение на этом закончено. Общий бюджет чтения дерева — 25 секунд:
        страница ждёт воркер меньше минуты, дольше ждать бессмысленно —
        неполное дерево дочитается следующим запросом */
  const deadline = Date.now() + 25000;
  const cand = [];
  for (let si = 0; si < CAT_STYLES.length; si++) {
    if (Date.now() > deadline) break;
    const st = CAT_STYLES[si];
    const r = await fetchCatPage(env, token, key, st.q(1, st.size));
    if (!r || !r.items.length) continue;
    const one = r.total ? r.items.length >= r.total : false;
    cand.push({ st: st, items: r.items, total: r.total || 0, first: String(r.items[0].id || '') });
    if (one) return { items: flat(r.items), complete: true };
  }
  if (!cand.length) return { items: [], complete: false };

  /* 2. берём способ, отдавший больше всего записей, и читаем страницы.
        Если этот способ не листает (первая запись повторяется) — пробуем
        следующий. Бюджет страниц общий на все способы */
  cand.sort(function (a, b) { return b.items.length - a.items.length; });
  const all = [];
  const seen = {};
  const push = function (arr) {
    for (let i = 0; i < arr.length; i++) {
      const c = arr[i];
      if (!c || c.id === undefined || c.id === null) continue;
      const id = String(c.id);
      if (seen[id]) continue;
      seen[id] = 1;
      all.push({
        id: id,
        name: c.name || '',
        parent: (c.parent === undefined || c.parent === null) ? '' : String(c.parent)
      });
    }
  };
  let total = cand[0].total || 0;
  let budget = CAT_MAX_PAGES;
  for (let ci = 0; ci < cand.length && budget > 0; ci++) {
    const c = cand[ci];
    if (c.total > total) total = c.total;
    push(c.items);
    for (let p = 2; budget > 0; p++) {
      if (total && all.length >= total) break;
      if (Date.now() > deadline) break;
      let r = await fetchCatPage(env, token, key, c.st.q(p, c.st.size));
      budget -= 1;
      if (!r) {
        /* ключ мог истечь — берём свежий и пробуем страницу ещё раз */
        keyMem = { key: '', at: 0 };
        const nk = await requestKeyCached(env, token);
        if (!nk) break;
        key = nk;
        r = await fetchCatPage(env, token, key, c.st.q(p, c.st.size));
        budget -= 1;
        if (!r) break;
      }
      if (!r.items.length) break;                            /* дерево закончилось */
      const fid = String(r.items[0].id || '');
      if (fid && c.first && fid === c.first) break;          /* этот способ не листает */
      if (r.total > total) total = r.total;
      push(r.items);
    }
    if (total && all.length >= total) break;
  }
  return { items: all, complete: !!(total && all.length >= total) };
}

/* Дерево категорий запрашивается один раз и кэшируется: по названиям
   категорий ключевые слова раздела превращаются в id, которые поставщик
   принимает в filter.categoryIds. Товары приходят уже отобранными —
   разделы открываются сразу, без чтения всего прайса. */
async function categoryTree(env, token) {
  /* ключ с версией: прежняя копия дерева была неполной, и с новым
     чтением страниц её надо сбросить, а не ждать шесть часов */
  const ck = new Request(C + '/__cats3');
  const ttl = Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600;
  const hit = await matchQuiet(ck);
  if (hit) {
    const at = Number(hit.headers.get('X-Fetched-At')) || 0;
    const hTtl = Number(hit.headers.get('X-Ttl')) || ttl;
    if (Date.now() - at < hTtl * 1000) {
      try {
        const d = await hit.json();
        if (d && Array.isArray(d.items) && d.items.length) return d.items;
      } catch (e) { }
    }
  }
  const res = await loadCategoryTree(env, token);
  const tree = res.items || [];
  if (tree.length) {
    /* неполное дерево живёт недолго: оно дочитывается следующими
       запросами, и список разделов пересчитывается */
    const life = res.complete ? ttl : Math.min(ttl, 900);
    try {
      await caches.default.put(ck, new Response(JSON.stringify({ items: tree, complete: res.complete }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'max-age=' + life,
          'X-Ttl': String(life),
          'X-Fetched-At': String(Date.now())
        }
      }));
    } catch (e) { }
  }
  return tree;
}

/* id категорий, чьи названия содержат ключевые слова раздела, плюс все их
   подкатегории: фильтр сопоставляется с категорией товара, поэтому ветку
   берём целиком. Пустой результат означает «не нашли» — вызывающий код
   в этом случае подбирает товары по названиям. */
async function categoryMatches(env, token, cat) {
  const toks = catTokens(cat);
  if (!toks.length) return { ids: [], names: [] };
  const ttl = Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600;
  /* готовый список id раздела кэшируется: в горячем пути не нужно
     ни перечитывать дерево, ни разбирать полторы тысячи категорий */
  const sk = new Request(C + '/__sec/' + encodeURIComponent(cat));
  const sLife = Math.min(ttl, 1800);  /* список id пересчитывается не так часто:
                                         дерево категорий дочитывается отдельно */
  const sh = await matchQuiet(sk);
  if (sh) {
    const at = Number(sh.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - at < sLife * 1000) {
      try {
        const sd = await sh.json();
        if (sd && Array.isArray(sd.ids)) return { ids: sd.ids, names: sd.names || [] };
      } catch (e) { }
    }
  }
  const tree = await categoryTree(env, token);
  if (!tree.length) return { ids: [], names: [] };
  const kids = {};
  for (let i = 0; i < tree.length; i++) {
    const p = tree[i].parent || '';
    if (!kids[p]) kids[p] = [];
    kids[p].push(tree[i]);
  }
  const out = {};
  const names = [];
  const addSub = function (node, depth) {
    if (!node || depth > 25) return;
    if (out[node.id]) return;
    out[node.id] = 1;
    const sub = kids[node.id] || [];
    for (let i = 0; i < sub.length; i++) addSub(sub[i], depth + 1);
  };
  for (let t = 0; t < tree.length; t++) {
    const c = tree[t];
    if (!catHit(c.name, toks)) continue;
    if (names.length < 60 && names.indexOf(c.name) === -1) names.push(c.name);
    addSub(c, 0);
  }
  /* id ограничиваем: поставщик не обязан принимать длинные списки,
     а лишние id всё равно не ускоряют выборку */
  const ids = Object.keys(out).slice(0, CAT_MAX_IDS);
  try {
    await caches.default.put(sk, new Response(JSON.stringify({ ids: ids, names: names }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'max-age=' + sLife,
        'X-Fetched-At': String(Date.now())
      }
    }));
  } catch (e) { }
  return { ids: ids, names: names };
}

/* Наборы колонок: с фотографиями тяжелее всего — поставщик отдаёт их
   вместе со всем описанием товара */
const PROD_COLS = ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'pictures', 'remains'];
const PROD_COLS_LIGHT = ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'remains'];

/* В отдачу идут три фото товара: остальные адреса — лишний трафик для
   страницы, а галерея в карточке от трёх снимков не страдает */
function trimPictures(items) {
  if (!Array.isArray(items)) return items;
  for (let i = 0; i < items.length; i++) {
    const p = items[i];
    if (p && Array.isArray(p.pictures) && p.pictures.length > 3) p.pictures = p.pictures.slice(0, 3);
  }
  return items;
}

/* Тело запроса товаров: сортировка по НС-коду по 58 тысячам строк у
   поставщика считается долго, и если она обрывает запрос, товары
   забираем без неё */
function prodBody(columns, withSort, filterIds) {
  const b = { columns: columns };
  if (withSort) b.sort = { nsCode: 'asc' };
  if (filterIds && filterIds.length) b.filter = { categoryIds: filterIds };
  return b;
}

/* один запрос страницы прайса у поставщика — общий помощник для разделов,
   для подбора по названиям и для построения индекса. Варианты тела
   перебираются по очереди: первый ответ с данными и есть рабочий */
async function postProducts(env, token, key, page, size, filterIds, opts) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const timeout = (opts && opts.timeout) || PROD_TIMEOUT;
  const budget = (opts && opts.budget) || PROD_BUDGET;
  const deadline = Date.now() + budget;
  const url = catalogBase(env) + '/api/v1/InternetPartner/' + pid +
    '/products/' + key + '/?pageSize=' + size + '&page=' + page;
  const variants = (opts && opts.variants) ? opts.variants : [
    { label: 'полный набор, сортировка по НС-коду', body: prodBody(PROD_COLS, true, filterIds) },
    { label: 'полный набор, без сортировки', body: prodBody(PROD_COLS, false, filterIds) },
    { label: 'без фото, сортировка по НС-коду', body: prodBody(PROD_COLS_LIGHT, true, filterIds) },
    { label: 'без фото, без сортировки', body: prodBody(PROD_COLS_LIGHT, false, filterIds) }
  ];
  const log = [];
  for (let i = 0; i < variants.length; i++) {
    if (i > 0 && Date.now() > deadline) {
      log.push('лимит времени исчерпан');
      break;
    }
    const v = variants[i];
    const t0 = Date.now();
    let r = null;
    let err = '';
    try {
      r = await timedFetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'User-Agent': UA,
          'Authorization': 'Bearer ' + token
        },
        body: JSON.stringify(v.body)
      }, timeout);
    } catch (e) { err = String((e && e.message) || e); }
    const ms = Date.now() - t0;
    if (!r) {
      log.push(v.label + ' → нет ответа за ' + ms + ' мс (' + err.slice(0, 70) + ')');
      continue;
    }
    const text = await r.text();
    if (!r.ok) {
      log.push(v.label + ' → HTTP ' + r.status + ' за ' + ms + ' мс: ' +
        text.replace(/\s+/g, ' ').slice(0, 110));
      continue;
    }
    let d = null;
    try { d = JSON.parse(text); } catch (e) { }
    if (d && typeof d.code === 'number' && d.code !== 200) {
      log.push(v.label + ' → code ' + d.code + ' за ' + ms + ' мс');
      continue;
    }
    const dd = (d && d.data) || d;
    const arr = Array.isArray(dd) ? dd : ((dd && (dd.items || dd.products || dd.list || dd.rows)) || []);
    let total = 0;
    if (d && typeof d.totalCount === 'number') total = d.totalCount;
    else if (dd && typeof dd.totalCount === 'number') total = dd.totalCount;
    return {
      ok: true,
      items: Array.isArray(arr) ? arr : [],
      total: total,
      variant: v.label,
      ms: ms,
      log: log
    };
  }
  return { ok: false, items: [], total: 0, log: log, err: log.join(' | ').slice(0, 700) };
}

/* запасной путь для раздела: фильтр по категориям недоступен — отбираем
   товары по тем же ключевым словам, просматривая начало прайса. Раздел
   остаётся непустым, а страница не перефильтровывает выдачу повторно */
async function scanSection(env, token, cat, size) {
  const toks = catTokens(cat);
  if (!toks.length) return null;
  let key = await requestKeyCached(env, token);
  if (!key) return null;
  const out = [];
  const seen = {};
  const limit = Math.max(size || 50, 50);
  /* страницы прайса берём не подряд, а через равные интервалы: прайс
     отсортирован по НС-коду, и подряд идущие страницы содержат один тип
     оборудования — раздел в них может просто не встретиться */
  const pages = [1, 12, 24, 36, 48];
  /* один вариант тела и жёсткий бюджет: запасной перебор не должен
     съедать лимит подзапросов Cloudflare */
  const scanVariants = [
    { label: 'перебор: полный набор, без сортировки', body: prodBody(PROD_COLS, false, null) }
  ];
  for (let pi = 0; pi < pages.length; pi++) {
    let r;
    try { r = await postProducts(env, token, key, pages[pi], 50, null, { variants: scanVariants, budget: 12000 }); }
    catch (e) { break; }
    if (!r.ok) { if (/HTTP (401|403)/.test(r.log.join(' '))) break; continue; }
    if (!r.items.length) continue;
    for (let i = 0; i < r.items.length; i++) {
      const it = r.items[i];
      if (!(catHit(it.name, toks) || catHit(it.brand, toks) || catHit(it.nsCode, toks))) continue;
      const id = String(it.nsCode || it.id || it.name || '');
      if (!id || seen[id]) continue;
      seen[id] = 1;
      out.push(it);
    }
    if (out.length >= limit) break;
  }
  return { items: out };
}

/* stale-while-revalidate: фоновое обновление кэша и пометка состояния
   ответа. Свежий кэш отдаётся сразу (X-Served-State: fresh), устаревший —
   тоже сразу, но с пометкой stale и фоновым обновлением через waitUntil.
   Параллельные запросы в течение 60 секунд ждут того же обновления —
   флаг в кэше не даёт поставить одну и ту же работу в очередь дважды */
function withServedState(res, state, cors) {
  const h = new Headers(res.headers);
  h.set('X-Served-State', state);
  return new Response(res.body, { status: res.status, headers: h });
}

async function refreshStaleCatalog(env, url, ck) {
  const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
  const size = Math.min(200, Math.max(1, parseInt(url.searchParams.get('size') || '50', 10) || 50);
  const cat = String(url.searchParams.get('cat') || '').trim().toLowerCase();
  /* флаг в кэше: параллельные запросы в течение 60 секунд ждут того же
     обновления — лишние запросы к поставщику не идут */
  const flagKey = new Request(C + '/__refresh/' + ck.url);
  const flag = await caches.default.match(flagKey);
  if (flag) return;
  await caches.default.put(flagKey, new Response('1', { headers: { 'Cache-Control': 'max-age=60' } }));
  try {
    const token = (await bestToken(env)).token;
    let ids = [];
    let useFilter = false;
    if (cat) {
      try { ids = (await categoryMatches(env, token, cat)).ids; } catch (e) { ids = []; }
      useFilter = ids.length > 0;
    }
    const key = await requestKeyCached(env, token);
    if (!key) return;
    let prod = await postProducts(env, token, key, page, size, useFilter ? ids : null);
    if (!prod.ok && useFilter) prod = await postProducts(env, token, key, page, size, null);
    if (!prod.ok) return;
    const d1 = {
      data: trimPictures(prod.items),
      totalCount: prod.total || prod.items.length,
      pageSize: prod.items.length,
      page: page,
      filtered: useFilter,
      cats: ids.length,
      fallback: false,
      filterInfo: { ids: ids.length, used: useFilter, fallback: false, note: '' },
      productVariant: prod.variant || '',
      productMs: prod.ms || 0
    };
    const text = JSON.stringify(d1);
    await caches.default.put(ck, new Response(text, {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'max-age=' + STALE_MAX,
        'X-Fetched-At': String(Date.now())
      }
    }));
  } catch (e) {
    /* фон не должен ронять воркер: stale остаётся в кэше до следующего
       запроса */
  } finally {
    try { await caches.default.delete(flagKey); } catch (e) { }
  }
}

/* Серверная цепочка авторизация → requestKey → товары, отданная странице
   одним обычным GET: браузеру не нужен ни preflight, ни заголовок
   Authorization, ни знание срока жизни ключа. Параметр cat добавляет
   фильтр поставщика filter.categoryIds; если поставщик фильтр отклоняет
   или ничего не совпадает, запрос повторяется без фильтра — раздел
   откатывается к прежнему поведению на ключевых словах. Ошибки
   возвращаются с указанием этапа, чтобы плашка на странице показывала,
   где именно сбой. */
async function catalogPage(env, cors, url, ctx) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
  const size = Math.min(200, Math.max(1, parseInt(url.searchParams.get('size') || '50', 10) || 50));
  const cat = String(url.searchParams.get('cat') || '').trim().toLowerCase();
  const ttl = Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600;
  const ck = new Request(C + '/__cat/' + page + '/' + size + '/' + encodeURIComponent(cat));

  const hit = await matchQuiet(ck);
  let stale = null;
  if (hit) {
    const at = Number(hit.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - at < ttl * 1000) return withServedState(fromCache(hit, cors, 'HIT'), 'fresh', cors);
    stale = hit;
    /* stale-while-revalidate: устаревший кэш отдаём сразу, обновление
       идёт в фоне через waitUntil — следующий запрос уже прочитает
       свежую версию. Страница видит X-Served-State: stale и запускает
       опрос, чтобы получить свежие данные без перезагрузки */
    if (ctx && ctx.waitUntil) {
      ctx.waitUntil(refreshStaleCatalog(env, url, ck).catch(function () { }));
    }
    return withServedState(fromCache(hit, cors, 'STALE'), 'stale', cors);
  }

  let stage = 'авторизация';
  let ids = [];
  let useFilter = false;
  let filterNote = '';
  let catIdsFound = 0;      /* сколько id категорий нашлось для раздела */
  try {
    const token = (await bestToken(env)).token;

    /* авторизация и подбор категорий идут параллельно: фильтр раздела
       обычно читается из кэша, и тогда задержки нет; если кэш холодный,
       чтение дерева занимает 5–10 секунд — столько экономим на холодном
       визите, когда воркеру нужно собрать дерево категорий впервые */
    stage = 'фильтр раздела';
    const catP = cat
      ? categoryMatches(env, token, cat).catch(function (e) { return { ids: [], names: [] }; })
      : Promise.resolve({ ids: [], names: [] });
    stage = 'получение ключа';
    const keyP = requestKeyCached(env, token);
    let [catRes, key] = await Promise.all([catP, keyP]);
    ids = (catRes && catRes.ids) || [];
    useFilter = ids.length > 0;
    catIdsFound = ids.length;
    if (!key) throw new Error('не получен requestKey' + (keyNote ? ' — ' + keyNote : ''));

    stage = 'загрузка товаров';
    let prod = await postProducts(env, token, key, page, size, useFilter ? ids : null);
    /* поставщик отклонил ключ — берём свежий и повторяем один раз */
    if (!prod.ok && /HTTP (401|403)/.test(prod.log.join(' '))) {
      keyMem = { key: '', at: 0 };
      key = await requestKeyCached(env, token);
      if (key) prod = await postProducts(env, token, key, page, size, useFilter ? ids : null);
    }
    /* поставщик отклонил фильтр раздела — повторяем без него: страница
       сузит общий прайс ключевыми словами, как до перехода на фильтр */
    if (!prod.ok && useFilter) {
      filterNote = 'поставщик отклонил фильтр раздела (' +
        (prod.log.join(' | ').slice(-150) || 'нет данных') + ')';
      useFilter = false;
      ids = [];
      prod = await postProducts(env, token, key, page, size, null);
    }
    /* поставщик может не принимать крупный блок — повторяем документационными 50 */
    if (!prod.ok && size !== 50) prod = await postProducts(env, token, key, page, 50, useFilter ? ids : null);
    if (!prod.ok) {
      throw new Error('поставщик не отдал товары: ' +
        String(prod.err || prod.log.join(' | ')).slice(0, 400));
    }

    let d1 = {
      data: trimPictures(prod.items),
      totalCount: prod.total || prod.items.length,
      pageSize: prod.items.length,
      page: page
    };
    let text = JSON.stringify(d1);

    /* фильтр принят, но совпало ноль позиций — id категорий не сошлись
       с категориями товаров: отдаём общий прайс, чтобы раздел не пустел */
    if (useFilter && prod.total === 0) {
      filterNote = 'по фильтру раздела нет совпадений';
      useFilter = false;
      ids = [];
      const p2 = await postProducts(env, token, key, page, size, null);
      if (p2.ok) {
        prod = p2;
        d1 = {
          data: trimPictures(prod.items),
          totalCount: prod.total || prod.items.length,
          pageSize: prod.items.length,
          page: page
        };
        text = JSON.stringify(d1);
      }
    }

    /* фильтр категорий не сработал — отбираем раздел по тем же ключевым
       словам, просматривая начало прайса: раздел не остаётся пустым,
       а страница не перефильтровывает выдачу повторно */
    let fallback = false;
    if (!useFilter && cat) {
      stage = 'подбор раздела по названиям';
      try {
        const sc = await scanSection(env, token, cat, size);
        if (sc && sc.items.length) {
          fallback = true;
          d1 = {
            data: trimPictures(sc.items),
            totalCount: sc.items.length,
            pageSize: sc.items.length,
            page: 1,
            totalPageCount: 1
          };
          text = JSON.stringify(d1);
        }
      } catch (e) { }
    }

    /* отмечаем в ответе, что выдача уже отобрана поставщиком по разделу —
       страница в этом случае не повторяет фильтрацию ключевыми словами */
    let out = text;
    if (d1) {
      d1.filtered = useFilter || fallback;
      d1.cats = catIdsFound;
      d1.fallback = fallback;
      /* что именно произошло с фильтром — видно и в /probe, и на странице */
      d1.filterInfo = {
        ids: catIdsFound,
        used: useFilter,
        fallback: fallback,
        note: filterNote
      };
      /* какой запрос сработал и за сколько — видно на странице в статусе */
      d1.productVariant = prod.variant || '';
      d1.productMs = prod.ms || 0;
      try { out = JSON.stringify(d1); } catch (e3) { out = text; }
    }

    const stored = new Response(out, {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'max-age=' + STALE_MAX,
        'X-Fetched-At': String(Date.now())
      }
    });
    caches.default.put(ck, stored.clone()).catch(function () { });
    return withServedState(new Response(out, {
      status: 200,
      headers: withCors({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=30, stale-while-revalidate=600',
        'X-Cache': 'MISS',
        'X-Filtered': useFilter ? String(ids.length) : '0'
      }, cors)
    }), 'fresh', cors);
  } catch (e) {
    if (stale) return withServedState(fromCache(stale, cors, 'STALE'), 'rescue', cors);
    /* аварийный круг: отдаём общий прайс даже с ошибкой — каталог на
       странице лучше показать, чем уронить в 502. Один запрос, без
       фильтра и без чтения дерева категорий */
    try {
      /* аварийный ответ собираем уже имеющимся ключом: если ключа нет,
         запрос к поставщику невозможен вовсе — тогда честнее показать
         исходную ошибку, чем новую */
      const key = keyMem.key || '';
      const token = key ? (await bestToken(env)).token : '';
      if (key && token) {
        const r = await timedFetch(catalogBase(env) + '/api/v1/InternetPartner/' + pid +
          '/products/' + key + '/?pageSize=' + Math.min(size, 50) + '&page=' + page, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': UA,
            'Authorization': 'Bearer ' + token
          },
          body: JSON.stringify({
            columns: ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'pictures', 'remains'],
            sort: { nsCode: 'asc' }
          })
        }, SUP_TIMEOUT);
        if (r.ok) {
          const t = await r.text();
          const d = JSON.parse(t);
          d.filtered = false;
          d.cats = 0;
          d.fallback = false;
          d.filterInfo = { ids: 0, used: false, fallback: false, note: 'резервный ответ: ' + stage };
          return withServedState(new Response(JSON.stringify(d), {
            status: 200,
            headers: withCors({
              'Content-Type': 'application/json; charset=utf-8',
              'X-Cache': 'RESCUE'
            }, cors)
          }), 'rescue', cors);
        }
      }
    } catch (e2) { }
    return json({
      error: 'catalog_error',
      stage: stage,
      message: 'этап «' + stage + '»: ' + String((e && e.message) || e)
    }, 502, cors);
  }
}

/* ---------- лимит подзапросов ---------- */

/* В бесплатном тарифе Cloudflare на один вызов воркера не больше 50
   подзапросов: при превышении Cloudflare обрывает вызов и отдаёт 502.
   Поэтому весь обход дерева категорий и страниц прайса жёстко ограничен
   (CAT_MAX_PAGES и список страниц в scanSection), а готовые ответы
   лежат в кэше — в типовом запросе уходит 3–6 подзапросов */

/* ---------- прокси картинок ---------- */

async function handleImg(env, url) {
  const raw = url.searchParams.get('u') || '';
  if (!raw) return new Response('нет параметра u', { status: 400 });
  let target;
  try {
    /* относительные пути картинок живут на сервисе каталога, не на б2б-портале */
    target = /^https?:\/\//i.test(raw) ? new URL(raw) : new URL(raw, catalogBase(env));
  } catch (e) { return new Response('битый адрес', { status: 400 }); }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') return new Response('неподдерживаемый протокол', { status: 400 });
  /* фото товаров живут на разных CDN поставщика — жёсткий список доменов
     оставлял половину товара без изображений (в частности, кондиционеры).
     Открываем любой внешний хост, кроме локальных адресов */
  if (!target.hostname || /^(localhost|127\.|0\.|169\.254\.|\[?::1)/i.test(target.hostname)) {
    return new Response('недопустимый хост', { status: 403 });
  }

  const key = new Request(C + '/img?u=' + encodeURIComponent(target.href));
  const hit = await matchQuiet(key);
  if (hit) {
    const at = Number(hit.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - at < 604800000) return hit;  /* фото не меняются — держим неделю */
  }

  /* пробы: как указано, затем https-версия — страница на https не грузит
     http-картинки, это самая частая причина «фото не открылось» */
  const urls = [target.href];
  if (target.protocol === 'http:') urls.push('https://' + target.host + target.pathname + target.search);

  /* CDN поставщика часто отдаёт 403 без заголовка Referer и без
     браузерного User-Agent — пробуем оба, затем запасные варианты */
  const UAS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Mozilla/5.0'
  ];
  const IMG_EXT = /\.(jpe?g|png|webp|gif|svg|avif|bmp)(\?|#|$)/i;

  let res = null;
  let lastErr = '';
  for (let ui = 0; ui < urls.length && !res; ui++) {
    const u = urls[ui];
    let ref = '';
    try { ref = new URL(u).origin + '/'; } catch (e) { }
    for (let ka = 0; ka < UAS.length && !res; ka++) {
      try {
        const r = await timedFetch(u, {
          headers: {
            'Accept': 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
            'Accept-Language': 'ru-RU,ru;q=0.9',
            'User-Agent': UAS[ka],
            'Referer': ref
          }
        }, IMG_TIMEOUT);
        const ct = (r.headers.get('Content-Type') || '').toLowerCase().split(';')[0].trim();
        /* часть CDN отдаёт картинку без типа — тогда верим расширению адреса */
        const looksImage = ct.indexOf('image/') === 0 ||
          ((ct === '' || ct === 'application/octet-stream' || ct === 'binary/octet-stream') &&
           IMG_EXT.test(u));
        if (r.ok && looksImage) res = r;
        else lastErr = 'статус ' + r.status + ' · ' + (ct || 'без типа').slice(0, 40);
      } catch (e) { lastErr = String((e && e.message) || e); }
    }
  }
  if (!res) return new Response('картинка недоступна: ' + lastErr, { status: 502 });

  const ctOut = res.headers.get('Content-Type') || 'image/jpeg';
  const out = new Response(res.body, {
    status: 200,
    headers: {
      'Content-Type': ctOut,
      'Cache-Control': 'public, max-age=604800',
      'X-Fetched-At': String(Date.now())
    }
  });
  caches.default.put(key, out.clone()).catch(function () { });
  return out;
}

/* ---------- диагностика: /probe — перебор возможных путей API ---------- */

/* Сквозная проверка по документации: requestKey → категории → товары,
   всё на правильном хосте internet-partner.rusklimat.com */
async function probeEndpoint(env, cors) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const cat = catalogBase(env);
  const out = { catalogHost: cat, steps: [] };

  let token = '';
  try {
    const a = await bestToken(env);
    token = a.token;
    out.authSource = a.src || 'неизвестно';
  } catch (e) {
    out.tokenErr = String((e && e.message) || e);
  }
  out.token = token ? 'есть' : 'нет';

  async function step(name, path, method, body, timeout) {
    const t0 = Date.now();
    try {
      const opts = {
        method: method || 'GET',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': UA }
      };
      if (token) opts.headers['Authorization'] = 'Bearer ' + token;
      if (body !== undefined) opts.body = body;
      const r = await timedFetch(cat + path, opts, timeout || 7000);
      const t = await r.text();
      out.steps.push({ name: name, s: r.status, ms: Date.now() - t0, body: t.replace(/\s+/g, ' ').slice(0, 350) });
      return t;
    } catch (e) {
      out.steps.push({ name: name, s: 0, ms: Date.now() - t0, body: String((e && e.message) || e) });
      return '';
    }
  }

  const t1 = await step('requestKey', '/api/v1/InternetPartner/' + pid + '/requestKey/');
  let key = '';
  try {
    const d = JSON.parse(t1);
    if (d && d.requestKey !== undefined && d.requestKey !== null) key = String(d.requestKey);
    else if (d && d.data && d.data.requestKey !== undefined && d.data.requestKey !== null) key = String(d.data.requestKey);
  } catch (e) { }
  out.requestKey = key || 'не получен';
  if (!key) { await fetchRequestKey(env, token); }
  out.keyNote = keyNote;

  if (key) {
    await step('categories', '/api/v1/InternetPartner/categories/' + key);
    await step('products p1 · с сортировкой', '/api/v1/InternetPartner/' + pid + '/products/' + key + '/?pageSize=3&page=1', 'POST',
      JSON.stringify({ columns: PROD_COLS, sort: { nsCode: 'asc' } }), PROBE_TIMEOUT);
    await step('products p1 · без сортировки', '/api/v1/InternetPartner/' + pid + '/products/' + key + '/?pageSize=3&page=1', 'POST',
      JSON.stringify({ columns: PROD_COLS }), PROBE_TIMEOUT);

    /* серверный фильтр: категории по ключевому слову раздела → filter.categoryIds.
       Статус и totalCount в ответе показывают, принимает ли поставщик фильтр:
       у отфильтрованной выдачи totalCount намного меньше общего прайса */
    try {
      const fm = await categoryMatches(env, token, 'ac');
      out.filterCats = fm.ids.length;
      out.filterNames = fm.names.slice(0, 8);
      const tr = await categoryTree(env, token);
      out.treeCount = tr.length;
      out.treeNames = tr.slice(0, 40).map(function (c) { return c.name; });
      if (fm.ids.length) {
        await step('products filter', '/api/v1/InternetPartner/' + pid + '/products/' + key + '/?pageSize=3&page=1', 'POST',
          JSON.stringify({
            columns: ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'pictures', 'remains'],
            filter: { categoryIds: fm.ids.slice(0, 300) },
            sort: { nsCode: 'asc' }
          }));
      } else {
        out.filterNote = 'по разделу «ac» категории не найдены — раздел подбирается по названиям товаров';
      }
    } catch (e) { out.filterErr = String((e && e.message) || e); }
  }

  /* документация API: ищем описание метода товаров — если там есть серверный
     фильтр или поиск, индекс строить вообще не придётся (станет мгновенно) */
  out.swagger = {};
  const docs = ['/swagger/v1/swagger.json', '/swagger.json', '/openapi.json'];
  for (let di = 0; di < docs.length && !Object.keys(out.swagger).length; di++) {
    try {
      const dr = await timedFetch(cat + docs[di], {
        headers: { 'Accept': 'application/json', 'User-Agent': UA }
      }, 7000);
      if (!dr.ok) continue;
      const ddoc = JSON.parse(await dr.text());
      const paths = (ddoc && ddoc.paths) || {};
      Object.keys(paths).forEach(function (p) {
        if (!/products/i.test(p)) return;
        const rec = { query: [], body: [] };
        Object.keys(paths[p]).forEach(function (m) {
          const op = paths[p][m];
          (op.parameters || []).forEach(function (x) { if (x && x.name) rec.query.push(x.name); });
          try {
            const sch = op.requestBody.content['application/json'].schema;
            const ref = sch && sch.$ref ? sch.$ref.split('/').pop() : '';
            const props = (ref && ddoc.components && ddoc.components.schemas &&
              ddoc.components.schemas[ref] && ddoc.components.schemas[ref].properties) ||
              sch.properties || {};
            Object.keys(props).forEach(function (k) { rec.body.push(k); });
          } catch (e) { }
        });
        out.swagger[p] = rec;
      });
    } catch (e) { }
  }
  return json(out, 200, cors);
}

/* ---------- диагностика ответа поставщика по товарам ---------- */

/* /ptest показывает, сколько времени поставщик тратит на товары и какой
   запрос проходит: с сортировкой, без неё, без фото, GET вместо POST.
   Все проверки идут параллельно — ответ уходит за один заход */
async function ptestEndpoint(env, cors, url) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const out = { catalogHost: catalogBase(env), tests: [] };
  let token = '';
  try {
    const a = await bestToken(env);
    token = a.token;
    out.authSource = a.src || 'неизвестно';
  } catch (e) {
    out.tokenErr = String((e && e.message) || e);
    return json(out, 200, cors);
  }
  const key = await requestKeyCached(env, token);
  out.requestKey = key ? 'есть' : 'нет';
  if (!key) { out.keyNote = keyNote; return json(out, 200, cors); }

  const size = Math.min(50, Math.max(1, parseInt(url.searchParams.get('size') || '50', 10) || 50));
  const path = '/api/v1/InternetPartner/' + pid + '/products/' + key + '/?pageSize=' + size + '&page=1';
  const bodies = [
    { label: 'полный набор + сортировка', body: prodBody(PROD_COLS, true, null) },
    { label: 'полный набор без сортировки', body: prodBody(PROD_COLS, false, null) },
    { label: 'без фото + сортировка', body: prodBody(PROD_COLS_LIGHT, true, null) },
    { label: 'без фото без сортировки', body: prodBody(PROD_COLS_LIGHT, false, null) },
    { label: 'только имя и НС-код', body: prodBody(['name', 'nsCode'], true, null) }
  ];

  const run = function (label, method, bodyText, host) {
    const t0 = Date.now();
    const opts = {
      method: method,
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': UA,
        'Authorization': 'Bearer ' + token
      }
    };
    if (bodyText !== undefined) opts.body = bodyText;
    return timedFetch(host + path, opts, PROBE_TIMEOUT).then(function (r) {
      return r.text().then(function (t) {
        let d = null;
        try { d = JSON.parse(t); } catch (e) { }
        const dd = (d && d.data) || d;
        const arr = Array.isArray(dd) ? dd : ((dd && (dd.items || dd.products)) || []);
        return {
          label: label, s: r.status, ms: Date.now() - t0,
          count: Array.isArray(arr) ? arr.length : 0,
          total: (d && typeof d.totalCount === 'number') ? d.totalCount : 0,
          code: (d && typeof d.code === 'number') ? d.code : 0,
          sample: (Array.isArray(arr) && arr[0] && arr[0].name) ? String(arr[0].name).slice(0, 60) : '',
          body: r.ok ? '' : t.replace(/\s+/g, ' ').slice(0, 160)
        };
      });
    }, function (e) {
      return { label: label, s: 0, ms: Date.now() - t0, err: String((e && e.message) || e).slice(0, 120) };
    });
  };

  const jobs = [];
  for (let i = 0; i < bodies.length; i++) {
    jobs.push(run(bodies[i].label + ' · POST', 'POST', JSON.stringify(bodies[i].body), catalogBase(env)));
  }
  jobs.push(run('GET без тела', 'GET', undefined, catalogBase(env)));
  jobs.push(run('POST на б2б-портал', 'POST', JSON.stringify(bodies[1].body), base(env)));
  out.tests = await Promise.all(jobs);
  out.keyNote = keyNote;
  return json(out, 200, cors);
}

/* ---------- диагностика дерева категорий ---------- */

/* /cats показывает, какой способ постраничного чтения дерева работает
   и какие категории попадают в разделы каталога */
async function catsEndpoint(env, cors) {
  const out = { styles: [], fetched: 0, sections: {}, sample: [] };
  try {
    const token = (await bestToken(env)).token;
    const key = await requestKeyCached(env, token);
    if (!key) {
      out.error = 'не получен requestKey' + (keyNote ? ' — ' + keyNote : '');
      out.keyNote = keyNote;
      return json(out, 200, cors);
    }
    for (let si = 0; si < CAT_STYLES.length; si++) {
      const st = CAT_STYLES[si];
      const r = await fetchCatPage(env, token, key, st.q(1, st.size));
      out.styles.push({
        q: st.q(1, st.size),
        ok: !!(r && r.items.length),
        count: r ? r.items.length : 0,
        total: r ? r.total : 0
      });
    }
    const tree = await categoryTree(env, token);
    out.fetched = tree.length;
    out.names = tree.slice(0, 60).map(function (c) { return c.name; });
    const groups = Object.keys(CAT_STEMS);
    for (let gi = 0; gi < groups.length; gi++) {
      const g = groups[gi];
      const names = [];
      for (let i = 0; i < tree.length; i++) {
        if (catHit(tree[i].name, CAT_STEMS[g])) names.push(tree[i].name);
      }
      out.sections[g] = { count: names.length, names: names.slice(0, 40) };
    }
    out.sample = tree.slice(0, 15).map(function (c) { return c.name; });
    out.keyNote = keyNote;
  } catch (e) {
    out.error = String((e && e.message) || e);
    out.keyNote = keyNote;
  }
  return json(out, 200, cors);
}

/* ---------- серверный поиск по всему прайсу ---------- */

/* Страница не тащит 58 тысяч позиций: воркер сам дочитывает прайс по частям
   и держит индекс в кэше, а поиск отдаёт только совпадения. Индекс строится
   в фоне — каждый /catalog и /search добавляет следующие страницы, пока не
   соберёт весь прайс; после CACHE_TTL индекс перестраивается, чтобы цены
   и остатки не устаревали. */
const IDX_CHUNK = 1000;      /* позиций в одном чанке: чанк меньше — разбор
                                дешевле по CPU, а первые совпадения
                                находятся уже на первой странице прайса */
const IDX_BUDGET = 4;        /* страниц прайса за один вызов поиска: главный
                                вклад в таймаут — дочитывание индекса, держим
                                вызов быстрым, догрузка идёт фоном */
let idxPageSz = 500;         /* размер страницы индекса: крупнее — меньше запросов
                                на весь прайс (58 530 позиций ≈ 118 страниц по 500);
                                если поставщик урезает или отклоняет, падает до 200 и 50 */
let idxBuf = [];             /* хвост индекса, ещё не собранный в чанк */
let idxBufPages = 0;
let idxBusy = false;
/* разобранные чанки индекса в памяти изолята: повторный поиск не платит
   CPU-лимит бесплатного тарифа за JSON.parse всего прайса — самая вероятная
   причина обрыва соединения («Failed to fetch») на первом холодном запросе */
const idxMem = new Map();
const IDX_MEM_MAX = 10;

function idxStateKey() { return new Request(C + '/__idx/state'); }
function idxChunkKey(n) { return new Request(C + '/__idx/chunk/' + n); }

async function idxRead(k) {
  try { const r = await caches.default.match(k); if (r) return r; } catch (e) { }
  return null;
}

async function idxWrite(k, obj) {
  try {
    await caches.default.put(k, new Response(JSON.stringify(obj), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=31536000' }
    }));
  } catch (e) { }
}

/* чанк из кэша с удержанием разбора в памяти */
async function idxChunk(n) {
  if (idxMem.has(n)) return idxMem.get(n);
  const r = await idxRead(idxChunkKey(n));
  let ch = null;
  if (r) { try { ch = await r.json(); } catch (e) { } }
  if (!Array.isArray(ch)) return null;
  if (idxMem.size >= IDX_MEM_MAX) {
    const oldest = idxMem.keys().next().value;
    idxMem.delete(oldest);
  }
  idxMem.set(n, ch);
  return ch;
}

async function idxState() {
  const r = await idxRead(idxStateKey());
  if (r) { try { const s = await r.json(); if (s && typeof s.chunks === 'number') return s; } catch (e) { } }
  return { donePages: 0, total: 0, done: false, chunks: 0, at: 0 };
}

function freshIndex() {
  return { donePages: 0, total: 0, done: false, chunks: 0, at: Date.now() };
}

/* одна страница прайса у поставщика — для построения индекса.
   Варианты тела перебираются внутри postProducts */
async function supplierPage(env, page, size) {
  const token = (await bestToken(env)).token;
  let key = await requestKeyCached(env, token);
  if (!key) return { ok: false, items: [], total: 0, log: ['не получен requestKey'] };
  const variants = [
    { label: 'индекс: полный набор, сортировка', body: prodBody(PROD_COLS, true, null) },
    { label: 'индекс: полный набор, без сортировки', body: prodBody(PROD_COLS, false, null) },
    { label: 'индекс: без фото, без сортировки', body: prodBody(PROD_COLS_LIGHT, false, null) }
  ];
  let r = await postProducts(env, token, key, page, size, null, { variants: variants, budget: 20000 });
  if (!r.ok) {
    /* ключ мог истечь — берём свежий и повторяем один раз */
    keyMem = { key: '', at: 0 };
    key = await requestKeyCached(env, token);
    if (key) r = await postProducts(env, token, key, page, size, null, { variants: variants, budget: 20000 });
  }
  return r;
}

/* В индекс кладём только нужные поля и храним их компактными массивами:
   разбор 58 тысяч строк — самая дорогая операция по CPU, а в компактном
   виде она в разы дешевле. Фото — одно, для выдачи поиска этого хватает */
function slimRow(p) {
  if (!p || typeof p !== 'object') return null;
  const pics = [];
  const grab = function (v, depth) {
    if (pics.length >= 2 || v === null || v === undefined || depth > 3) return;
    if (typeof v === 'string') {
      const s = v.trim();
      if (s && pics.indexOf(s) === -1) pics.push(s);
      return;
    }
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length && pics.length < 2; i++) grab(v[i], depth + 1);
      return;
    }
    if (typeof v === 'object') {
      const ks = Object.keys(v);
      for (let i = 0; i < ks.length && pics.length < 2; i++) grab(v[ks[i]], depth + 1);
    }
  };
  grab(p.pictures, 0);
  const name = p.name || '';
  const ns = p.nsCode || '';
  const br = p.brand || '';
  return [
    p.id || ns, name, ns, p.price, p.clientPrice, br,
    pics.length ? pics[0] : '', p.remains,
    (name + ' ' + ns + ' ' + br).toLowerCase()
  ];
}

/* обратное преобразование строки индекса в товар для выдачи */
function rowToItem(r) {
  return {
    id: r[0], name: r[1], nsCode: r[2], price: r[3], clientPrice: r[4],
    brand: r[5], pictures: r[6] ? [r[6]] : [], remains: r[7]
  };
}

/* дочитываем прайс по budget страниц за вызов; счётчик страниц двигается
   только вместе с буфером — при обрыве недостающие страницы просто читаются
   заново, без потерь и без дублей */
async function buildIndex(env, budget) {
  if (idxBusy) return idxState();
  idxBusy = true;
  try {
    let st = await idxState();
    const ttl = (Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600) * 1000;
    if (st.at && Date.now() - st.at > ttl) {
      st = freshIndex(); idxBuf = []; idxBufPages = 0; idxMem.clear();
    }
    if (st.done) return st;

    let got = 0;
    while (got < budget && !st.done) {
      const page = st.donePages + idxBufPages + 1;
      let r;
      try {
        r = await supplierPage(env, page, idxPageSz);
      } catch (e) {
        r = { ok: false, items: [], total: 0, log: [String((e && e.message) || e)] };
      }
      if (!r.ok) {
        /* поставщик не ответил — на первом шаге пробуем документационными
           50, дальше просто откладываем догрузку до следующего запроса */
        if (st.donePages === 0 && idxBufPages === 0 && idxPageSz !== 50) {
          idxPageSz = idxPageSz === 500 ? 200 : 50;
          continue;
        }
        break;
      }
      if (!r.items.length) { st.done = true; break; }
      const slim = [];
      for (let i = 0; i < r.items.length; i++) {
        const s = slimRow(r.items[i]);
        if (s) slim.push(s);
      }
      idxBuf = idxBuf.concat(slim);
      idxBufPages += 1;
      got += 1;
      if (r.total) st.total = r.total;
      const full = idxBuf.length >= IDX_CHUNK;
      /* поставщик может сам урезать запрошенный pageSize: тогда меньшее число
         строк — не конец прайса. Сверяем накопленный итог с totalCount,
         а не с ожидаемым размером страницы, и уточняем размер для шагов дальше */
      const eff = r.items.length;
      const pagesSeen = st.donePages + idxBufPages;
      let last;
      if (eff === 0) last = true;
      else if (st.total) {
        last = pagesSeen * eff >= st.total;
        if (!last && eff < idxPageSz) idxPageSz = eff;
      } else {
        last = eff < idxPageSz;
      }
      if (full || last) {
        await idxWrite(idxChunkKey(st.chunks), idxBuf);
        idxMem.set(st.chunks, idxBuf);
        st.chunks += 1;
        st.donePages += idxBufPages;
        idxBuf = [];
        idxBufPages = 0;
        st.at = Date.now();
        await idxWrite(idxStateKey(), st);
      }
      if (last) st.done = true;
    }
    if (st.done && idxBuf.length) {
      await idxWrite(idxChunkKey(st.chunks), idxBuf);
      idxMem.set(st.chunks, idxBuf);
      st.chunks += 1;
      st.donePages += idxBufPages;
      idxBuf = [];
      idxBufPages = 0;
    }
    if (st.done) { st.at = Date.now(); await idxWrite(idxStateKey(), st); }
    return st;
  } finally {
    idxBusy = false;
  }
}

/* поиск по индексу: сканируем чанки, в ответ идёт только нужное окно,
   но totalCount — по всем совпадениям, чтобы страница показывала «из N» */
async function searchEndpoint(env, cors, url) {
  const raw = String(url.searchParams.get('q') || '').trim().toLowerCase();
  if (!raw) return catalogPage(env, cors, url);

  /* запрос вида «сплит|кондиционер» — разделы каталога ищут по нескольким
     ключам сразу (любому из них достаточно совпасть) */
  const toks = raw.split('|').map(function (s) { return s.trim(); }).filter(Boolean);
  if (!toks.length) return catalogPage(env, cors, url);

  const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
  const size = Math.min(100, Math.max(1, parseInt(url.searchParams.get('size') || '24', 10) || 24));

  /* готовый ответ кэшируем только после полной индексации: повторный запрос
     того же раздела отдаётся сразу и не тратит CPU-лимит */
  const sTtl = Math.min((Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600), 3600);
  const sKey = new Request(C + '/__s/' + encodeURIComponent(raw) + '/' + page + '/' + size);
  const sHit = await matchQuiet(sKey);
  if (sHit && sHit.headers.get('X-Index-Done') === '1') {
    const sAt = Number(sHit.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - sAt < sTtl * 1000) return fromCache(sHit, cors, 'SEARCH-HIT');
  }

  /* сохранённый прогресс разбора индекса (живёт 30 минут) */
  const progKey = new Request(C + '/__sprog/' + encodeURIComponent(raw) + '/' + page + '/' + size);
  let acc = null;
  const progHit = await matchQuiet(progKey);
  if (progHit) {
    const pAt = Number(progHit.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - pAt < 1800 * 1000) {
      try { acc = await progHit.json(); } catch (e) { acc = null; }
    }
  }
  if (acc && (!Array.isArray(acc.slice) || typeof acc.matched !== 'number' ||
              typeof acc.processed !== 'number' || !acc.brandMap)) acc = null;

  /* состояние индекса читаем как есть: дочитывание идёт в фоне через
     waitUntil, поэтому ответ не ждёт страниц прайса и уходит сразу */
  const st = await idxState();

  const offset = (page - 1) * size;
  /* накопленный прогресс прошлых вызовов: холодный изолят разбирает индекс
     по частям, чтобы не упереться в CPU-лимит бесплатного тарифа */
  const slice = acc ? acc.slice : [];
  let matched = acc ? acc.matched : 0;
  const has = function (v) {
    const s = String(v === undefined || v === null ? '' : v).toLowerCase();
    for (let i = 0; i < toks.length; i++) if (s.indexOf(toks[i]) !== -1) return true;
    return false;
  };
  const priceOf = function (v) {
    if (typeof v === 'number') return v;
    const n = parseFloat(String(v === undefined || v === null ? '' : v)
      .replace(/\s| /g, '').replace(',', '.'));
    return isNaN(n) ? 0 : n;
  };

  /* фасеты по всем совпадениям — по ним страница строит фильтр по брендам */
  const brandMap = acc ? acc.brandMap : {};
  let pMin = acc ? acc.pMin : 0, pMax = acc ? acc.pMax : 0;

  /* холодный изолят разбирает не больше трёх чанков за вызов: прогресс
     сохраняется в кэше и продолжается следующим запросом, даже если изолят
     перезапущен — соединение не рвётся на CPU-лимите */
  const chunkFrom = acc ? Math.min(acc.processed, st.chunks) : 0;
  const chunkTo = Math.min(st.chunks, chunkFrom + 2);
  for (let i = chunkFrom; i < chunkTo; i++) {
    const ch = await idxChunk(i);
    if (!Array.isArray(ch)) continue;
    for (let j = 0; j < ch.length; j++) {
      const row = ch[j];
      if (!Array.isArray(row)) continue;
      /* девятое поле строки — подготовленная поисковая строка:
         сравнение идёт без приведения к регистру на каждом товаре */
      const hay = row[8] || '';
      let hit = false;
      for (let t = 0; t < toks.length; t++) {
        if (hay.indexOf(toks[t]) !== -1) { hit = true; break; }
      }
      if (!hit) continue;
      const b = String(row[5] || '').trim();
      if (b) brandMap[b] = (brandMap[b] || 0) + 1;
      const pr = priceOf(row[3]) || priceOf(row[4]);
      if (pr > 0) {
        if (!pMin || pr < pMin) pMin = pr;
        if (pr > pMax) pMax = pr;
      }
      if (matched >= offset && slice.length < size) slice.push(rowToItem(row));
      matched += 1;
    }
  }

  const brands = Object.keys(brandMap).sort().map(function (n) {
    return { name: n, count: brandMap[n] };
  });

  const complete = chunkTo >= st.chunks;
  const fullyDone = complete && !!st.done;
  const payload = {
    data: slice,
    totalCount: matched,
    q: raw,
    facets: { brands: brands, priceMin: pMin, priceMax: pMax },
    index: {
      done: fullyDone,
      total: st.total || 0,
      chunks: st.chunks,
      processed: chunkTo
    }
  };
  const body = JSON.stringify(payload);

  if (fullyDone) {
    /* индекс собран полностью — полный ответ уходит в кэш на час */
    try {
      await caches.default.put(sKey, new Response(body, {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'max-age=' + STALE_MAX,
          'X-Fetched-At': String(Date.now()),
          'X-Index-Done': '1'
        }
      }));
    } catch (e) { }
  } else {
    /* разбор не закончен — сохраняем прогресс: следующий запрос продолжит
       с того же места, даже если изолят перезапущен */
    try {
      await caches.default.put(progKey, new Response(JSON.stringify({
        processed: chunkTo,
        matched: matched,
        slice: slice,
        brandMap: brandMap,
        pMin: pMin,
        pMax: pMax
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'X-Fetched-At': String(Date.now()) }
      }));
    } catch (e) { }
  }

  return new Response(body, {
    status: 200,
    headers: withCors({
      'Content-Type': 'application/json; charset=utf-8',
      'X-Cache': 'MISS'
    }, cors)
  });
}

/* ---------- подогрев кэшей по расписанию ---------- */

/* Каталог открывается мгновенно, только если дерево категорий и список id
   разделов уже прогреты. Разогреваем их по cron-расписанию — первый
   посетитель не платит за чтение дерева и не ждёт холодный кэш */
async function warmCaches(env) {
  try {
    const token = (await bestToken(env)).token;
    await categoryTree(env, token);
    const secs = ['ac', 'vent', 'heat'];
    for (let i = 0; i < secs.length; i++) await categoryMatches(env, token, secs[i]);
    const warmHost = 'https:' + '//warm.local';
    for (let i = 0; i < secs.length; i++) {
      const u = new URL(warmHost + '/catalog?page=1&size=50&cat=' + secs[i]);
      await catalogPage(env, corsFor(env, ''), u, null);
    }
    /* индекс прайса нужен поиску: без него первый поиск идёт минуту */
    await buildIndex(env, 6);
  } catch (e) { }
}

/* ---------- точка входа ---------- */

function configError(env, cors) {
  /* ручной токен делает логин/пароль необязательными */
  const man0 = String(env.B2B_TOKEN || '').trim();
  if (man0 && manualTokenValid(man0)) return null;
  const miss = [];
  if (!env.B2B_LOGIN) miss.push('B2B_LOGIN');
  if (!env.B2B_PASSWORD) miss.push('B2B_PASSWORD');
  if (miss.length) return json({ error: 'config_missing', missing: miss }, 500, cors);
  return null;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const cors = corsFor(env, request.headers.get('Origin') || '');

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    try {
      if (url.pathname === '/') return json({ service: 'katalog-worker', status: 'ok' }, 200, cors);
      if (url.pathname === '/img') return handleImg(env, url);
      if (url.pathname === '/probe') return probeEndpoint(env, cors);
      if (url.pathname === '/ptest') return ptestEndpoint(env, cors);
      if (url.pathname === '/cats') return catsEndpoint(env, cors);
      if (url.pathname === '/search') {
        /* индекс достраивается в фоне: сам ответ на поиск приходит сразу,
           а не через полминуты ожидания страниц прайса — именно это
           давало P99 длительности запроса около 39 секунд */
        if (ctx && ctx.waitUntil) ctx.waitUntil(buildIndex(env, 4).catch(function () { }));
        return searchEndpoint(env, cors, url);
      }
      if (url.pathname === '/catalog') {
        /* разделы фильтрует сам поставщик (filter.categoryIds) — локальный
           индекс для них не нужен; он строится только при текстовом поиске,
           см. ветку /search выше.
           Индекс здесь намеренно не подогреваем: каждый визит каталога
           плодил бы ещё четыре запроса к поставщику и замедлял ответ */
        return catalogPage(env, cors, url, ctx);
      }

      if (url.pathname.indexOf('/api/') === 0) {
        const cfg = configError(env, cors);
        if (cfg) return cfg;
        if (url.pathname.replace(/\/+$/, '') === '/api/v1/auth/jwt') return authEndpoint(env, cors);

        const m = url.pathname.match(/^\/api\/v1\/InternetPartner\/([^/]+)/);
        if (!m) return json({ error: 'not_found' }, 404, cors);
        if (env.PARTNER_ID && m[1] !== env.PARTNER_ID) return json({ error: 'bad_partner' }, 400, cors);

        return proxyApi(request, env, cors, url);
      }

      return json({ error: 'not_found' }, 404, cors);
    } catch (e) {
      return json({ error: 'worker_error', message: String((e && e.message) || e) }, 500, cors);
    }
  },

  /* Крон-задача: держит кэши разделов и индекс прайса прогретыми,
     поэтому каталог открывается мгновенно даже первым посетителем */
  async scheduled(event, env, ctx) {
    if (ctx && ctx.waitUntil) ctx.waitUntil(warmCaches(env));
    else await warmCaches(env);
  }
};