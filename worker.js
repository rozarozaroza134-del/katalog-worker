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
    'Access-Control-Expose-Headers': 'X-Cache, X-Upstream, X-Auth-Source',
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

async function bestToken(env) {
  const manual = String(env.B2B_TOKEN || '').trim();
  if (manual && manualTokenValid(manual)) return { token: manual, raw: '' };
  return supplierJwt(env, false);
}

function matchQuiet(key) {
  return caches.default.match(key).catch(function () { return undefined; });
}

function fromCache(res, cors, tag) {
  return new Response(res.body, {
    status: res.status,
    headers: withCors({
      'Content-Type': res.headers.get('Content-Type') || 'application/json',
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

/* свежий requestKey напрямую у сервиса каталога — когда идентификатор
   в пути запроса истёк (по документации он живёт около 51 секунды) */
async function fetchRequestKey(env, token) {
  try {
    const r = await timedFetch(catalogBase(env) + '/api/v1/InternetPartner/' +
      (env.PARTNER_ID || '') + '/requestKey/', {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'User-Agent': UA,
          'Authorization': 'Bearer ' + token
        }
      }, SUP_TIMEOUT);
    if (!r.ok) return '';
    const d = JSON.parse(await r.text());
    if (d && d.requestKey !== undefined && d.requestKey !== null) return String(d.requestKey);
    if (d && d.data && d.data.requestKey !== undefined && d.data.requestKey !== null) return String(d.data.requestKey);
  } catch (e) { }
  return '';
}

/* requestKey живёт ~51 секунду — держим свежий ключ в памяти воркера,
   чтобы фоновая догрузка страниц не тратила лишний запрос на каждый шаг */
let keyMem = { key: '', at: 0 };

async function requestKeyCached(env, token) {
  if (keyMem.key && Date.now() - keyMem.at < 40000) return keyMem.key;
  const k = await fetchRequestKey(env, token);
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

/* Серверная цепочка авторизация → requestKey → товары, отданная странице
   одним обычным GET: браузеру не нужен ни preflight, ни заголовок
   Authorization, ни знание срока жизни ключа. Ошибки возвращаются с
   указанием этапа, чтобы плашка на странице показывала, где именно сбой. */
async function catalogPage(env, cors, url) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
  const size = Math.min(200, Math.max(1, parseInt(url.searchParams.get('size') || '50', 10) || 50));
  const ttl = Number(env.CACHE_TTL) > 0 ? Number(env.CACHE_TTL) : 21600;
  const ck = new Request(C + '/__cat/' + page + '/' + size);

  let stale = null;
  const hit = await matchQuiet(ck);
  if (hit) {
    const at = Number(hit.headers.get('X-Fetched-At')) || 0;
    if (Date.now() - at < ttl * 1000) return fromCache(hit, cors, 'HIT');
    stale = hit;
  }

  let stage = 'авторизация';
  try {
    const token = (await bestToken(env)).token;

    stage = 'получение ключа';
    let key = await requestKeyCached(env, token);
    if (!key) throw new Error('не получен requestKey');

    stage = 'загрузка товаров';
    const body = JSON.stringify({
      columns: ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'pictures', 'remains'],
      sort: { nsCode: 'asc' }
    });
    const send = function (sz) {
      return timedFetch(catalogBase(env) + '/api/v1/InternetPartner/' + pid +
        '/products/' + key + '/?pageSize=' + sz + '&page=' + page, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': UA,
            'Authorization': 'Bearer ' + token
          },
          body: body
        }, SUP_TIMEOUT);
    };

    let res = await send(size);
    if (res.status === 401 || res.status === 403) {
      /* ключ в пути мог истечь — берём свежий и повторяем один раз */
      keyMem = { key: '', at: 0 };
      key = await requestKeyCached(env, token);
      if (key) res = await send(size);
    }
    /* поставщик может не принимать крупный блок — повторяем документационными 50 */
    if (!res.ok && size !== 50) res = await send(50);
    if (!res.ok) {
      let snip = '';
      try { snip = (await res.text()).replace(/\s+/g, ' ').slice(0, 300); } catch (e) { }
      throw new Error('поставщик ответил HTTP ' + res.status + (snip ? ' · ' + snip : ''));
    }

    const text = await res.text();
    let wrapped = 0;
    try { const d0 = JSON.parse(text); if (d0 && typeof d0.code === 'number') wrapped = d0.code; } catch (e) { }
    if (wrapped && wrapped !== 200) throw new Error('поставщик вернул code ' + wrapped);

    const stored = new Response(text, {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'max-age=' + STALE_MAX,
        'X-Fetched-At': String(Date.now())
      }
    });
    caches.default.put(ck, stored.clone()).catch(function () { });
    return new Response(text, {
      status: 200,
      headers: withCors({
        'Content-Type': 'application/json; charset=utf-8',
        'X-Cache': 'MISS'
      }, cors)
    });
  } catch (e) {
    if (stale) return fromCache(stale, cors, 'STALE');
    return json({
      error: 'catalog_error',
      stage: stage,
      message: 'этап «' + stage + '»: ' + String((e && e.message) || e)
    }, 502, cors);
  }
}

/* ---------- прокси картинок ---------- */

function imgAllow(env) {
  const list = String(env.IMG_ALLOW || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
  try { list.push(new URL(base(env)).hostname); } catch (e) { }
  try { list.push(new URL(catalogBase(env)).hostname); } catch (e) { }
  /* картинки товаров по документации лежат на rkcdn.ru */
  if (list.indexOf('rkcdn.ru') === -1) list.push('rkcdn.ru');
  return list;
}

/* поддомены разрешённых хостов тоже свои (img.rkcdn.ru и т.п.) */
function imgHostAllowed(list, host) {
  const h = String(host || '').toLowerCase();
  for (let i = 0; i < list.length; i++) {
    const d = String(list[i]).toLowerCase().replace(/\/+$/, '');
    if (d && (h === d || h.slice(-(d.length + 1)) === '.' + d)) return true;
  }
  return false;
}

async function handleImg(env, url) {
  const raw = url.searchParams.get('u') || '';
  if (!raw) return new Response('нет параметра u', { status: 400 });
  let target;
  try {
    /* относительные пути картинок живут на сервисе каталога, не на б2б-портале */
    target = /^https?:\/\//i.test(raw) ? new URL(raw) : new URL(raw, catalogBase(env));
  } catch (e) { return new Response('битый адрес', { status: 400 }); }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') return new Response('неподдерживаемый протокол', { status: 400 });
  if (!imgHostAllowed(imgAllow(env), target.hostname)) return new Response('домен не входит в IMG_ALLOW', { status: 403 });

  const key = new Request(C + '/img?u=' + encodeURIComponent(target.href));
  const hit = await matchQuiet(key);
  if (hit) return hit;

  /* пробы: как указано, затем https-версия — страница на https не грузит
     http-картинки, это самая частая причина «фото не открылось» */
  const urls = [target.href];
  if (target.protocol === 'http:') urls.push('https://' + target.host + target.pathname + target.search);

  let res = null;
  let lastErr = '';
  for (let i = 0; i < urls.length && !res; i++) {
    try {
      const r = await timedFetch(urls[i], {
        headers: { 'Accept': 'image/*', 'User-Agent': 'Mozilla/5.0' }
      }, IMG_TIMEOUT);
      const ct = r.headers.get('Content-Type') || '';
      if (r.ok && ct.indexOf('image/') === 0) res = r;
      else lastErr = 'статус ' + r.status + ' · ' + (ct || 'без типа').slice(0, 40);
    } catch (e) { lastErr = String((e && e.message) || e); }
  }
  if (!res) return new Response('картинка недоступна: ' + lastErr, { status: 502 });

  const ct = res.headers.get('Content-Type') || 'image/jpeg';
  const out = new Response(res.body, {
    status: 200,
    headers: { 'Content-Type': ct, 'Cache-Control': 'public, max-age=86400' }
  });
  caches.default.put(key, out.clone()).catch(function () { });
  return out;
}

/* ---------- диагностика: /probe — перебор возможных путей API ---------- */

/* Раунд 6: раунд 5 закрыл гипотезу "API живёт на другом домене" — все
   кандидаты либо отдают тот же ответ, либо чужие сервисы (api.rusklimat.ru —
   Hologram, api.rusklimat.com — битый SSL). Учётка везде отклоняется.
   Остаётся нетронутый источник — сам сайт портала: главная, robots.txt,
   страницы документации и список его скриптов. Ищем там реальные пути API
   и ссылки на документацию, чтобы не гадать, а вызывать то, что работает. */
async function probeRound6(env, cors) {
  const out = { token: '', hosts: [], pages: [] };

  /* декодируем наш токен — покажем срок его действия вместо догадок */
  const manual = String(env.B2B_TOKEN || '').trim();
  if (manual) {
    try {
      const p = JSON.parse(atob(manual.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      out.token = {
        guid: p.guid || '',
        exp: typeof p.exp === 'number' ? new Date(p.exp * 1000).toISOString() : 'нет'
      };
    } catch (e) { out.token = 'не декодируется'; }
  } else { out.token = 'нет'; }

  async function grab(origin, path) {
    try {
      const r = await timedFetch(origin + path, {
        headers: { 'User-Agent': UA, 'Accept': 'text/html,application/xml,text/plain,*/*' }
      }, 7000);
      const t = await r.text();
      return { s: r.status, t: t };
    } catch (e) {
      return { s: 0, t: '', err: String((e && e.message) || e) };
    }
  }

  function uniq(a) {
    const o = [];
    a.forEach(function (x) { if (x && o.indexOf(x) === -1) o.push(x); });
    return o;
  }

  const hosts = ['https://tyumen.b2b.rusklimat.com', 'https://b2b.rusklimat.com'];

  for (let hi = 0; hi < hosts.length; hi++) {
    const host = hosts[hi];
    const rec = { host: host.replace('https://', '') };

    const home = await grab(host, '/');
    rec.homeStatus = home.s;
    if (home.s === 200 && home.t) {
      const html = home.t;
      const tm = html.match(/<title>([^<]*)<\/title>/i);
      rec.title = tm ? tm[1].replace(/\s+/g, ' ').trim().slice(0, 90) : '';

      /* упоминания путей /api/... в разметке и инлайн-скриптах главной */
      rec.apiPaths = uniq(html.match(/\/api\/[A-Za-z0-9_.\-\/]+/g) || []).slice(0, 25);

      /* ссылки на документацию / справку / api */
      const links = [];
      const re = /(?:href|src)\s*=\s*["']([^"']+)["']/gi;
      let mm;
      while ((mm = re.exec(html)) !== null && links.length < 40) {
        if (/api|doc|swagger|help|manual|spravk/i.test(mm[1])) links.push(mm[1]);
      }
      rec.docLinks = uniq(links).slice(0, 20);

      /* подключённые скрипты — в них могут лежать вызовы API */
      const scripts = [];
      const re2 = /<script[^>]+src\s*=\s*["']([^"']+)["']/gi;
      let ms;
      while ((ms = re2.exec(html)) !== null && scripts.length < 20) scripts.push(ms[1]);
      rec.scripts = uniq(scripts);

      /* фрагменты вокруг "API" — где на сайте о нём говорится */
      const sn = [];
      let idx = 0;
      while (sn.length < 6) {
        idx = html.indexOf('API', idx);
        if (idx === -1) break;
        sn.push(html.slice(Math.max(0, idx - 70), idx + 110).replace(/\s+/g, ' '));
        idx += 3;
      }
      rec.apiSnippets = sn;
    } else {
      rec.homeNote = home.err || ('статус ' + home.s);
    }

    const rb = await grab(host, '/robots.txt');
    rec.robots = rb.s === 200 ? rb.t.replace(/\s+/g, ' ').trim().slice(0, 400) : 'статус ' + rb.s;

    out.hosts.push(rec);
  }

  /* кандидаты страниц документации на главном шлюзе */
  const cand = ['/docs/', '/documentation/', '/api/docs/', '/help/', '/personal/api/', '/api/documentation/'];
  for (let ci = 0; ci < cand.length; ci++) {
    const r = await grab('https://b2b.rusklimat.com', cand[ci]);
    const t = r.t ? r.t.match(/<title>([^<]*)<\/title>/i) : null;
    out.pages.push({
      p: cand[ci],
      s: r.s,
      title: t ? t[1].replace(/\s+/g, ' ').trim().slice(0, 70)
              : (r.t ? r.t.replace(/\s+/g, ' ').trim().slice(0, 90) : (r.err || ''))
    });
  }

  return json(out, 200, cors);
}

/* Раунд 7: раунд 6 нашёл два факта — robots.txt главного шлюза запрещает
   индексацию /api (директория существует, но скрыта от поиска), а на /help/
   живёт «Справочный центр РУСКЛИМАТ для Бизнеса». Страницы /docs/ и
   /documentation/ отдают 404. Ищем документацию API внутри справочного
   центра: вытаскиваем ссылки, фильтруем по теме API/интеграций, затем
   читаем сами статьи в поисках точных путей запросов. */
async function probeRound7(env, cors) {
  const out = { found: [], candidates: [], textHits: [] };

  function uniq(a) {
    const o = [];
    a.forEach(function (x) { if (x && o.indexOf(x) === -1) o.push(x); });
    return o;
  }

  async function grab(origin, path, referer) {
    try {
      const h = { 'User-Agent': UA, 'Accept': 'text/html,application/json,text/plain,*/*' };
      if (referer) h['Referer'] = referer;
      const r = await timedFetch(origin + path, { headers: h }, 7000);
      return { s: r.status, t: await r.text() };
    } catch (e) {
      return { s: 0, t: '', err: String((e && e.message) || e) };
    }
  }

  const ORIGIN = 'https://b2b.rusklimat.com';

  /* 1. сама главная справочного центра */
  const help = await grab(ORIGIN, '/help/');
  out.helpStatus = help.s;
  if (help.t) {
    const tm = help.t.match(/<title>([^<]*)<\/title>/i);
    out.helpTitle = tm ? tm[1].replace(/\s+/g, ' ').trim().slice(0, 90) : '';

    /* все ссылки справочного центра — ищем про API/интеграции/выгрузку */
    const links = [];
    const re = /(?:href|src)\s*=\s*["']([^"']+)["']/gi;
    let m;
    while ((m = re.exec(help.t)) !== null && links.length < 120) links.push(m[1]);
    const uniqL = uniq(links);
    out.helpLinks = uniqL.filter(function (l) {
      return /api|requestkey|интеграц|выгруз|1c|1с|webhook|парс|каталог.*товар|документац/i.test(l);
    }).slice(0, 15);
    out.helpLinksSample = uniqL.slice(0, 25);

    /* платформа справочного центра — по скриптам и формам */
    out.helpScripts = uniq((help.t.match(/<script[^>]+src\s*=\s*["']([^"']+)["']/gi) || [])
      .map(function (s) { return (s.match(/["']([^"']+)["']/) || [])[1] || ''; })
      .filter(function (s) { return s && !/bitrix|jquery/i.test(s); })).slice(0, 10);

    /* фрагменты текста вокруг «API» на странице справки */
    const sn = [];
    let idx = 0;
    while (sn.length < 8) {
      idx = help.t.indexOf('API', idx);
      if (idx === -1) break;
      sn.push(help.t.slice(Math.max(0, idx - 90), idx + 140).replace(/\s+/g, ' '));
      idx += 3;
    }
    out.textHits = sn;
  }

  /* 2. поиск по справочному центру — разные форматы URL поиска */
  const searches = ['/help/search/?q=API', '/help/?q=API', '/help/?search=API',
                    '/help/search/api/'];
  for (let i = 0; i < searches.length; i++) {
    const r = await grab(ORIGIN, searches[i], ORIGIN + '/help/');
    const title = r.t ? ((r.t.match(/<title>([^<]*)<\/title>/i) || [])[1] || '') : '';
    const snip = r.t ? r.t.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 260) : '';
    out.candidates.push({ p: searches[i], s: r.s, title: title.trim().slice(0, 70), body: snip });
    /* из выдачи поиска вытаскиваем ссылки на статьи */
    if (r.s === 200 && r.t) {
      const hl = [];
      const re2 = /href\s*=\s*["']([^"']+)["']/gi;
      let mm;
      while ((mm = re2.exec(r.t)) !== null && hl.length < 60) hl.push(mm[1]);
      const art = uniq(hl).filter(function (l) {
        return /\/help\//.test(l) && /api|requestkey|интеграц|выгруз|token|jwt/i.test(l);
      });
      art.forEach(function (l) { if (out.found.indexOf(l) === -1) out.found.push(l); });
    }
  }

  /* 3. читаем до 4 найденных статей — ищем в них точные пути запросов */
  for (let f = 0; f < out.found.length && f < 4; f++) {
    const u = out.found[f];
    const path = u.indexOf('http') === 0 ? u.replace(/^https?:\/\/[^/]+/, '') : u;
    const r = await grab(ORIGIN, path, ORIGIN + '/help/');
    const apiIdx = [];
    if (r.t) {
      const re3 = /\/api\/[A-Za-z0-9_.\-\/]+/g;
      let mm2;
      while ((mm2 = re3.exec(r.t)) !== null && apiIdx.length < 20) apiIdx.push(mm2[0]);
      const curl = [];
      const re4 = /(?:curl|GET |POST |Authorization|Bearer)[^<]{0,120}/gi;
      let mc;
      while ((mc = re4.exec(r.t)) !== null && curl.length < 6) curl.push(mc[0].replace(/\s+/g, ' '));
      out.found[f] = { url: u, s: r.s, apiPaths: uniq(apiIdx), curls: curl };
    } else {
      out.found[f] = { url: u, s: r.s, err: r.err || '' };
    }
  }

  return json(out, 200, cors);
}

/* Сквозная проверка по документации: requestKey → категории → товары,
   всё на правильном хосте internet-partner.rusklimat.com */
async function probeEndpoint(env, cors) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const cat = catalogBase(env);
  const out = { catalogHost: cat, steps: [] };

  let token = '';
  try { token = (await bestToken(env)).token; } catch (e) { out.tokenErr = String((e && e.message) || e); }
  out.token = token ? 'есть' : 'нет';

  async function step(name, path, method, body) {
    try {
      const opts = {
        method: method || 'GET',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': UA }
      };
      if (token) opts.headers['Authorization'] = 'Bearer ' + token;
      if (body !== undefined) opts.body = body;
      const r = await timedFetch(cat + path, opts, 7000);
      const t = await r.text();
      out.steps.push({ name: name, s: r.status, body: t.replace(/\s+/g, ' ').slice(0, 350) });
      return t;
    } catch (e) {
      out.steps.push({ name: name, s: 0, body: String((e && e.message) || e) });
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

  if (key) {
    await step('categories', '/api/v1/InternetPartner/categories/' + key);
    await step('products p1', '/api/v1/InternetPartner/' + pid + '/products/' + key + '/?pageSize=3&page=1', 'POST',
      JSON.stringify({ columns: ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'pictures', 'remains'], sort: { nsCode: 'asc' } }));
  }
  return json(out, 200, cors);
}

/* eslint-disable no-unused-vars */
async function probeLegacy(env, cors) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const origins = [];
  const pushO = function (v) {
    try { const o = new URL(v).origin; if (origins.indexOf(o) === -1) origins.push(o); } catch (e) { }
  };
  pushO(base(env));
  pushO(String(env.AUTH_HOST || '').trim() || 'https://b2b.rusklimat.com');
  pushO('https://api.b2b.rusklimat.com');

  let token = '';
  try { token = (await bestToken(env)).token; } catch (e) { }

  /* Раунд 3: раунд 2 показал, что API-роутер отвечает на НИЖНИЙ регистр
     контроллера (internetpartner) сообщением "Метод API не найден" — значит,
     контроллер найден, а имя метода/формат другое. Ищем имя метода.
     Один хост — чтобы не упереться в лимит подзапросов Workers (50). */
  const P = '/api/v1/internetpartner/' + pid + '/';
  const lg = String(env.B2B_LOGIN || '').trim();
  const pw = String(env.B2B_PASSWORD || '').trim();
  const authBody = JSON.stringify({ login: lg, password: pw });

  /* Раунд 4: раунд 3 показал, что роутер /api/v1/ отвечает одинаковой
     заглушкой «Метод API не найден» на ЛЮБОЙ путь — перебор адресов
     исчерпан. Проверяем две другие гипотезы:
     (а) документационный метод auth/jwt с логином/паролью — если он
         отвечает токеном, документация рабочая и отличается только requestKey;
     (б) формат передачи route: query-параметр, точечная нотация, тело POST —
         ошибка приходит в поле "route", значит роутер читает маршрут откуда-то
         ещё, а не только из пути. */
  /* Раунд 5: раунд 4 показал, что POST /api/v1/auth/jwt/ на региональном
     домене живой ("Invalid user/password") — формат документации верный,
     отклоняется учётка. Проверяем: (а) ту же учётку на главном шлюзе
     b2b.rusklimat.com и кандидатах API-доменов; (б) сам requestKey на этих
     доменах — вдруг API живёт на отдельном сервере. Один хост основным
     потоком не считаем: всего ~14 подзапросов, лимит 50 не заденет. */
  const altHosts = [
    base(env),
    'https://b2b.rusklimat.com',
    'https://api.b2b.rusklimat.com',
    'https://api.rusklimat.com',
    'https://api.rusklimat.ru'
  ];
  const specs = [];
  altHosts.forEach(function (o) {
    const isBase = o === base(env);
    /* авторизация: только на трёх основных доменах — на кандидатах DNS может не отвечать */
    if (o.indexOf('rusklimat.com') !== -1) {
      specs.push({ o: o, p: '/api/v1/auth/jwt/', m: 'POST', b: authBody, mask: true });
    }
    /* requestKey в документационном виде на каждом домене */
    specs.push({ o: o, p: '/api/v1/InternetPartner/' + pid + '/requestKey/', m: 'GET' });
    if (isBase) {
      /* базовые варианты на основном домене — без них раунд 5 слабее раунда 4 */
      specs.push({ o: o, p: '/api/v1/auth/jwt', m: 'POST', b: authBody, mask: true });
      specs.push({ o: o, p: P + 'requestkey/', m: 'GET' });
    }
  });

  const jobs = specs.map(function (s) {
    return { origin: s.o, path: s.p, method: s.m, body: s.b, mask: s.mask };
  });

  const results = [];
  const CHUNK = 6;
  for (let i = 0; i < jobs.length; i += CHUNK) {
    const batch = jobs.slice(i, i + CHUNK);
    const out = await Promise.all(batch.map(function (j) {
      const opts = {
        method: j.method,
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': UA }
      };
      if (j.method === 'POST') opts.body = j.body || '{}';
      if (token) opts.headers['Authorization'] = 'Bearer ' + token;
      return timedFetch(j.origin + j.path, opts, 5000).then(function (r) {
        return r.text().then(function (t) {
          let body = t.replace(/\s+/g, ' ').slice(0, 400);
          /* ответы авторизации маскируем: в чат не утекает ни токен, ни пароль */
          if (j.mask) {
            const tm = t.match(/"(?:jwtToken|accessToken|token)"\s*:\s*"([A-Za-z0-9._-]{20,})"/);
            body = tm ? ('ТОКЕН ПОЛУЧЕН (' + tm[1].length + ' симв.)') : body;
          }
          return {
            m: j.method,
            origin: j.origin.replace('https://', ''),
            path: j.path,
            s: r.status,
            ct: (r.headers.get('Content-Type') || '').slice(0, 30),
            body: body
          };
        });
      }, function (e) {
        return { m: j.method, origin: j.origin.replace('https://', ''), path: j.path, s: 0, body: String((e && e.message) || e) };
      });
    }));
    results.push.apply(results, out);
  }
  return json({ token: token ? 'есть' : 'нет', results: results }, 200, cors);
}

/* ---------- серверный поиск по всему прайсу ---------- */

/* Страница не тащит 58 тысяч позиций: воркер сам дочитывает прайс по частям
   и держит индекс в кэше, а поиск отдаёт только совпадения. Индекс строится
   в фоне — каждый /catalog и /search добавляет следующие страницы, пока не
   соберёт весь прайс; после CACHE_TTL индекс перестраивается, чтобы цены
   и остатки не устаревали. */
const IDX_CHUNK = 2000;      /* позиций в одном чанке: меньше чанк — первые
                                совпадения находятся на 10-й странице прайса,
                                а не на 20-й */
const IDX_BUDGET = 3;        /* страниц прайса за один вызов поиска: главный
                                вклад в таймаут — дочитывание индекса, держим
                                вызов быстрым, догрузка идёт фоном */
let idxPageSz = 200;         /* размер страницы индекса (падает до 50, если 200 отклонён) */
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

/* одна страница прайса у поставщика — тем же запросом, что отдаёт /catalog */
async function supplierPage(env, page, size) {
  const pid = env.PARTNER_ID || '50d51c50-de7e-4da8-99a6-ef17104b0888';
  const token = (await bestToken(env)).token;
  let key = await requestKeyCached(env, token);
  if (!key) throw new Error('не получен requestKey');
  const body = JSON.stringify({
    columns: ['name', 'nsCode', 'price', 'clientPrice', 'brand', 'pictures', 'remains'],
    sort: { nsCode: 'asc' }
  });
  const send = function (sz) {
    return timedFetch(catalogBase(env) + '/api/v1/InternetPartner/' + pid +
      '/products/' + key + '/?pageSize=' + sz + '&page=' + page, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'User-Agent': UA,
          'Authorization': 'Bearer ' + token
        },
        body: body
      }, SUP_TIMEOUT);
  };
  let res = await send(size);
  if (res.status === 401 || res.status === 403) {
    keyMem = { key: '', at: 0 };
    key = await requestKeyCached(env, token);
    if (key) res = await send(size);
  }
  if (!res.ok) throw new Error('поставщик ответил HTTP ' + res.status);
  let d = null;
  try { d = JSON.parse(await res.text()); } catch (e) { throw new Error('поставщик вернул не JSON'); }
  if (d && typeof d.code === 'number' && d.code !== 200) throw new Error('поставщик вернул code ' + d.code);
  const dd = (d && d.data) || d;
  const arr = Array.isArray(dd) ? dd : ((dd && (dd.items || dd.products || dd.list || dd.rows)) || []);
  let total = 0;
  if (d && typeof d.totalCount === 'number') total = d.totalCount;
  else if (dd && typeof dd.totalCount === 'number') total = dd.totalCount;
  return { items: Array.isArray(arr) ? arr : [], total: total };
}

/* в индекс кладём только нужные поля — чанки остаются лёгкими */
function slimItem(p) {
  if (!p || typeof p !== 'object') return null;
  return {
    id: p.id, name: p.name, nsCode: p.nsCode, price: p.price,
    clientPrice: p.clientPrice, brand: p.brand, pictures: p.pictures, remains: p.remains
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
        /* поставщик не ответил — на первом шаге пробуем документационными
           50, дальше просто откладываем догрузку до следующего запроса */
        if (st.donePages === 0 && idxBufPages === 0 && idxPageSz !== 50) {
          idxPageSz = 50;
          continue;
        }
        break;
      }
      if (!r.items.length) { st.done = true; break; }
      const slim = [];
      for (let i = 0; i < r.items.length; i++) {
        const s = slimItem(r.items[i]);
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

  const st = await buildIndex(env, IDX_BUDGET);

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
      .replace(/\s|\u00a0/g, '').replace(',', '.'));
    return isNaN(n) ? 0 : n;
  };

  /* фасеты по всем совпадениям — по ним страница строит фильтр по брендам */
  const brandMap = acc ? acc.brandMap : {};
  let pMin = acc ? acc.pMin : 0, pMax = acc ? acc.pMax : 0;

  /* холодный изолят разбирает не больше трёх чанков за вызов: прогресс
     сохраняется в кэше и продолжается следующим запросом, даже если изолят
     перезапущен — соединение не рвётся на CPU-лимите */
  const chunkFrom = acc ? Math.min(acc.processed, st.chunks) : 0;
  const chunkTo = Math.min(st.chunks, chunkFrom + 3);
  for (let i = chunkFrom; i < chunkTo; i++) {
    const ch = await idxChunk(i);
    if (!Array.isArray(ch)) continue;
    for (let j = 0; j < ch.length; j++) {
      const it = ch[j];
      if (!(has(it.name) || has(it.nsCode) || has(it.brand))) continue;
      const b = String(it.brand || '').trim();
      if (b) brandMap[b] = (brandMap[b] || 0) + 1;
      const pr = priceOf(it.price) || priceOf(it.clientPrice);
      if (pr > 0) {
        if (!pMin || pr < pMin) pMin = pr;
        if (pr > pMax) pMax = pr;
      }
      if (matched >= offset && slice.length < size) slice.push(it);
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
      if (url.pathname === '/search') return searchEndpoint(env, cors, url);
      if (url.pathname === '/catalog') {
        /* фоном дочитываем прайс для серверного индекса — поиск становится
           доступнее с каждым открытием каталога */
        if (ctx && ctx.waitUntil) {
          ctx.waitUntil(buildIndex(env, 4).catch(function () { }));
        }
        return catalogPage(env, cors, url);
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
  }
};
