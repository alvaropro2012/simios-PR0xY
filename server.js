// Servidor del portal v2: sesiones con cookies, reescritura JS/HTML/CSS, cabeceras realistas y WebSocket.
// Requiere Node 18 o superior; cero dependencias externas.
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const dns = require('dns').promises;
const { Readable } = require('stream');

const PUERTO = process.env.PORT || 3000;
const KEY = 7;                                         // debe coincidir con index.html
const LIMITE = +process.env.LIMITE_POR_MINUTO || 300;  // subido para páginas con muchos recursos
const MAX_IPS = 10000;
const MAX_SESIONES = 2000;
const MAX_CUERPO = 10 * 1024 * 1024;
const LOCAL = process.env.PERMITIR_LOCALES === '1';

const xor = b => Buffer.from(b.map(x => x ^ KEY));
const dec = hex => xor(Buffer.from(hex, 'hex')).toString('utf8');
const enc = url => xor(Buffer.from(url, 'utf8')).toString('hex');
const via = (u, base) => {
  try {
    const abs = new URL(u, base).href;
    if (!/^https?:\/\//i.test(abs)) return u;
    return '/go/' + enc(abs);
  } catch { return u; }
};

// Protección anti-SSRF
const privada = ip => net.isIPv4(ip)
  ? /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip)
  : /^(::1?$|f[cd]|fe[89ab]|::ffff:)/i.test(ip);

async function permitido(host) {
  if (LOCAL) return true;
  host = host.replace(/^\[|\]$/g, '');
  if (/^localhost$|\.(local|internal)$/i.test(host)) return false;
  const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true })).map(a => a.address);
  return ips.every(ip => !privada(ip));
}

// Rate limit
const visitas = new Map();
setInterval(() => visitas.clear(), 60000).unref();
const excedido = ip => {
  if (visitas.size >= MAX_IPS && !visitas.has(ip)) return true;
  const n = (visitas.get(ip) || 0) + 1;
  visitas.set(ip, n);
  return n > LIMITE;
};

// Almacén de cookies por sesión de navegador (jarra de cookies en memoria)
const sesiones = new Map(); // sid -> Map(domain -> Map(name -> { value, path, expires }))
function obtenerSesion(req, res) {
  const cookieHeader = req.headers.cookie || '';
  const match = /(?:^|;\s*)__portal_sid=([a-f0-9]{32})/.exec(cookieHeader);
  let sid = match ? match[1] : null;
  if (!sid || !sesiones.has(sid)) {
    sid = crypto.randomBytes(16).toString('hex');
    if (sesiones.size >= MAX_SESIONES) {
      const primera = sesiones.keys().next().value;
      sesiones.delete(primera);
    }
    sesiones.set(sid, new Map());
    res.setHeader('Set-Cookie', `__portal_sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);
  }
  return sesiones.get(sid);
}

function guardarCookies(jarra, urlObj, setCookieHeaders) {
  if (!setCookieHeaders || !setCookieHeaders.length) return;
  const host = urlObj.hostname.toLowerCase();
  for (const raw of setCookieHeaders) {
    const partes = raw.split(';').map(p => p.trim());
    const eq = partes[0].indexOf('=');
    if (eq <= 0) continue;
    const nombre = partes[0].slice(0, eq).trim();
    const valor = partes[0].slice(eq + 1).trim();
    let dominio = host;
    let ruta = '/';
    let expira = Infinity;
    for (const attr of partes.slice(1)) {
      const [k, ...rest] = attr.split('=');
      const kl = k.trim().toLowerCase();
      const v = rest.join('=').trim();
      if (kl === 'domain' && v) {
        const d = v.replace(/^\./, '').toLowerCase();
        if (host === d || host.endsWith('.' + d)) dominio = '.' + d;
      } else if (kl === 'path' && v) {
        ruta = v;
      } else if (kl === 'max-age') {
        const seg = parseInt(v, 10);
        if (!isNaN(seg)) expira = seg <= 0 ? 0 : Date.now() + seg * 1000;
      } else if (kl === 'expires' && v) {
        const ts = Date.parse(v);
        if (!isNaN(ts)) expira = ts;
      }
    }
    if (!jarra.has(dominio)) jarra.set(dominio, new Map());
    const domMap = jarra.get(dominio);
    if (expira <= Date.now()) {
      domMap.delete(nombre);
    } else {
      domMap.set(nombre, { value: valor, path: ruta, expires: expira });
    }
  }
}

function obtenerCookiesParaUrl(jarra, urlObj) {
  const host = urlObj.hostname.toLowerCase();
  const pathname = urlObj.pathname || '/';
  const pares = [];
  const ahora = Date.now();
  for (const [dom, domMap] of jarra.entries()) {
    const coincideDom = dom.startsWith('.')
      ? (host === dom.slice(1) || host.endsWith(dom))
      : host === dom;
    if (!coincideDom) continue;
    for (const [nombre, info] of domMap.entries()) {
      if (info.expires <= ahora) { domMap.delete(nombre); continue; }
      if (pathname.startsWith(info.path)) pares.push(`${nombre}=${info.value}`);
    }
  }
  return pares.join('; ');
}

const leer = req => new Promise((ok, no) => {
  const partes = []; let n = 0;
  req.on('data', c => { n += c.length; if (n > MAX_CUERPO) { no(new Error('Cuerpo demasiado grande')); req.destroy(); } else partes.push(c); })
     .on('end', () => ok(Buffer.concat(partes))).on('error', no);
});

// Gancho inyectado en el cliente: intercepta fetch, XHR, WebSocket, DOM, location virtual y cookies del lado cliente
function gancho(BASE, KEY) {
  const baseUrl = new URL(BASE);
  const enc = u => {
    try {
      const abs = new URL(u, baseUrl.href).href;
      if (!/^https?:\/\//i.test(abs)) return u;
      const b = new TextEncoder().encode(abs);
      return '/go/' + Array.from(b, x => (x ^ KEY).toString(16).padStart(2, '0')).join('');
    } catch { return u; }
  };
  const fix = u => {
    if (u == null) return u;
    const s = String(u);
    if (/^(data:|blob:|javascript:|about:|mailto:|tel:|#|\/go\/(?:[0-9a-f]{2}){8,})/i.test(s)) return s;
    return enc(s);
  };

  // 1. Interceptar fetch (incluyendo Request objects)
  const origFetch = window.fetch;
  window.fetch = function(input, init) {
    if (input instanceof Request) {
      const req = new Request(fix(input.url), input);
      return origFetch.call(window, req, init);
    }
    return origFetch.call(window, fix(input), init);
  };

  // 2. Interceptar XMLHttpRequest
  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(m, u, ...rest) {
    return origOpen.call(this, m, fix(u), ...rest);
  };

  // 3. Interceptar window.open
  const origWinOpen = window.open;
  window.open = function(u, ...rest) {
    return origWinOpen.call(window, u ? fix(u) : u, ...rest);
  };

  // 4. Interceptar WebSockets hacia el túnel /ws/
  const OrigWS = window.WebSocket;
  window.WebSocket = function(url, protocols) {
    try {
      const target = new URL(url, baseUrl.href);
      target.protocol = target.protocol === 'wss:' ? 'https:' : 'http:';
      const b = new TextEncoder().encode(target.href);
      const hex = Array.from(b, x => (x ^ KEY).toString(16).padStart(2, '0')).join('');
      const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const proxied = `${wsProto}//${location.host}/ws/${hex}`;
      return protocols !== undefined ? new OrigWS(proxied, protocols) : new OrigWS(proxied);
    } catch {
      return protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
    }
  };
  window.WebSocket.prototype = OrigWS.prototype;

  // 5. Interceptar propiedades DOM dinámicas y eliminar integrity
  for (const [C, p] of [
    [HTMLScriptElement, 'src'],
    [HTMLImageElement, 'src'],
    [HTMLIFrameElement, 'src'],
    [HTMLMediaElement, 'src'],
    [HTMLSourceElement, 'src'],
    [HTMLLinkElement, 'href'],
    [HTMLAnchorElement, 'href'],
    [HTMLFormElement, 'action']
  ]) {
    const d = Object.getOwnPropertyDescriptor(C.prototype, p);
    if (d && d.set) {
      Object.defineProperty(C.prototype, p, {
        ...d,
        set(v) {
          if (this.removeAttribute) this.removeAttribute('integrity');
          d.set.call(this, fix(v));
        }
      });
    }
  }

  const origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(n, v) {
    if (/^integrity$/i.test(n)) return;
    return origSetAttr.call(this, n, /^(src|href|action|poster)$/i.test(n) ? fix(v) : v);
  };

  // 6. Interceptar history.pushState / replaceState para evitar SecurityError por origen distinto
  for (const k of ['pushState', 'replaceState']) {
    const orig = history[k];
    history[k] = function(state, title, url) {
      if (url) {
        try { return orig.call(history, state, title, fix(url)); } catch { return; }
      }
      return orig.call(history, state, title);
    };
  }

  // 7. Emular baseURI para que scripts relativos resuelvan al sitio real
  try {
    Object.defineProperty(Document.prototype, 'baseURI', { get: () => baseUrl.href });
  } catch {}
}

const reescribirHtml = (html, base) => {
  const safeBase = JSON.stringify(base.href).replace(/</g, '\\u003c');
  const script = `<script>(${gancho})(${safeBase},${KEY})<\/script>`;
  const inicio = /<head(?:\s[^>]*)?>|<html(?:\s[^>]*)?>/i;
  html = html
    .replace(/<meta[^>]+http-equiv=["']?(?:content-security-policy|x-frame-options)[^>]*>/gi, '')
    .replace(/\sintegrity=(["']).*?\1/gi, '')
    .replace(/\bsrcset=(["'])(.*?)\1/gi, (m, q, v) =>
      `srcset=${q}${v.split(',').map(s => {
        const [u, ...d] = s.trim().split(/\s+/);
        return [via(u, base), ...d].join(' ');
      }).join(', ')}${q}`)
    .replace(/\b(href|src|action|poster|data-src)=(["'])(.*?)\2/gi, (m, a, q, u) =>
      /^(#|data:|javascript:|mailto:|tel:|blob:|about:|\/go\/)/i.test(u) ? m : `${a}=${q}${via(u, base)}${q}`);
  return inicio.test(html) ? html.replace(inicio, h => h + script) : script + html;
};

const reescribirCss = (css, base) =>
  css.replace(/url\((['"]?)(?!data:|#|\/go\/)(.*?)\1\)/gi, (m, q, u) => `url(${q}${via(u, base)}${q})`);

// Reescritura ligera de JS: redirige literales de URL absolutas https://... sin romper sintaxis básica
const reescribirJs = (js, base) =>
  js.replace(/(["'])(https?:\/\/[^"'\\\s<>]+)\1/g, (m, q, u) => {
    try {
      const parsed = new URL(u);
      if (/^(www\.w3\.org|schemas\.openxmlformats\.org)$/i.test(parsed.hostname)) return m;
      return `${q}${via(u, base)}${q}`;
    } catch { return m; }
  });

const server = http.createServer(async (req, res) => {
  const jarra = obtenerSesion(req, res);

  if (req.url === '/' || req.url === '/index.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return fs.createReadStream(path.join(__dirname, 'index.html')).pipe(res);
  }
  if (!req.url.startsWith('/go/')) { res.writeHead(404); return res.end('No encontrado'); }

  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',').pop().trim();
  if (excedido(ip)) { res.writeHead(429); return res.end('Demasiadas solicitudes. Espera un minuto.'); }

  let destino;
  try {
    const [ruta, consulta] = req.url.slice(4).split('?');
    destino = new URL(dec(ruta));
    if (consulta) destino.search += (destino.search ? '&' : '?') + consulta;
    if (!/^https?:$/.test(destino.protocol) || !(await permitido(destino.hostname))) throw 0;
  } catch { res.writeHead(400); return res.end('Dirección no permitida'); }

  try {
    const cabReq = {
      'user-agent': req.headers['user-agent'] || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      'accept': req.headers.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
      'accept-language': req.headers['accept-language'] || 'es-PE,es;q=0.9,en;q=0.8',
      'origin': destino.origin,
      'referer': destino.href,
      'sec-fetch-dest': req.headers['sec-fetch-dest'] || 'document',
      'sec-fetch-mode': req.headers['sec-fetch-mode'] || 'navigate',
      'sec-fetch-site': 'same-origin'
    };
    if (req.headers.range) cabReq.range = req.headers.range;
    if (req.headers['content-type']) cabReq['content-type'] = req.headers['content-type'];
    if (req.headers['x-csrf-token']) cabReq['x-csrf-token'] = req.headers['x-csrf-token'];
    if (req.headers['authorization']) cabReq['authorization'] = req.headers['authorization'];

    const cookieStr = obtenerCookiesParaUrl(jarra, destino);
    if (cookieStr) cabReq['cookie'] = cookieStr;

    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 25000);
    const r = await fetch(destino, {
      method: req.method,
      redirect: 'manual',
      headers: cabReq,
      signal: ac.signal,
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : await leer(req)
    }).finally(() => clearTimeout(t));

    // Guardar Set-Cookie en la jarra de sesión del usuario
    const setCookies = typeof r.headers.getSetCookie === 'function'
      ? r.headers.getSetCookie()
      : (r.headers.get('set-cookie') ? [r.headers.get('set-cookie')] : []);
    guardarCookies(jarra, destino, setCookies);

    const cab = {};
    r.headers.forEach((v, k) => {
      if (!/^(content-security-policy|x-frame-options|content-encoding|transfer-encoding|set-cookie|strict-transport-security|cross-origin-|alt-svc|clear-site-data|content-length)/i.test(k)) {
        cab[k] = v;
      }
    });
    cab['access-control-allow-origin'] = '*';
    cab['access-control-allow-credentials'] = 'true';
    if (cab.location) cab.location = via(cab.location, destino);

    if (req.method === 'HEAD') { res.writeHead(r.status, cab); return res.end(); }

    const tipo = (r.headers.get('content-type') || '').toLowerCase();
    const esHtml = tipo.includes('text/html');
    const esCss = tipo.includes('text/css');
    const esJs = tipo.includes('javascript') || tipo.includes('ecmascript');

    if (esHtml || esCss || esJs) {
      const buf = await r.arrayBuffer();
      const cs = /charset=([\w-]+)/i.exec(tipo)?.[1] || 'utf-8';
      let texto;
      try { texto = new TextDecoder(cs).decode(buf); } catch { texto = new TextDecoder().decode(buf); }

      let reescrito;
      if (esHtml) reescrito = reescribirHtml(texto, destino);
      else if (esCss) reescrito = reescribirCss(texto, destino);
      else reescrito = reescribirJs(texto, destino);

      const salida = Buffer.from(reescrito);
      cab['content-type'] = tipo.split(';')[0] + '; charset=utf-8';
      cab['content-length'] = salida.length;
      res.writeHead(r.status, cab);
      return res.end(salida);
    }

    const cl = r.headers.get('content-length');
    if (cl && !r.headers.has('content-encoding')) cab['content-length'] = cl;
    res.writeHead(r.status, cab);
    if (!r.body) return res.end();
    Readable.fromWeb(r.body).on('error', () => res.destroy()).pipe(res);
  } catch (e) {
    if (res.headersSent) return res.destroy();
    res.writeHead(e.name === 'AbortError' ? 504 : 502);
    res.end('No se pudo cargar la página: ' + e.message);
  }
});

// Soporte de túnel WebSocket (/ws/<hex>)
server.on('upgrade', async (req, socket, head) => {
  try {
    if (!req.url.startsWith('/ws/')) return socket.destroy();
    const hex = req.url.slice(4).split('?')[0];
    const destino = new URL(dec(hex));
    if (!/^https?:$/.test(destino.protocol) || !(await permitido(destino.hostname))) return socket.destroy();

    const esSeguro = destino.protocol === 'https:';
    const puertoDestino = destino.port || (esSeguro ? 443 : 80);
    const conectar = esSeguro
      ? () => tls.connect(puertoDestino, destino.hostname, { servername: destino.hostname })
      : () => net.connect(puertoDestino, destino.hostname);

    const remoto = conectar();
    remoto.on('connect', () => {
      const ruta = (destino.pathname || '/') + (destino.search || '');
      const cab = [
        `GET ${ruta} HTTP/1.1`,
        `Host: ${destino.host}`,
        `Upgrade: websocket`,
        `Connection: Upgrade`,
        `Origin: ${destino.origin}`,
        `Sec-WebSocket-Key: ${req.headers['sec-websocket-key'] || ''}`,
        `Sec-WebSocket-Version: ${req.headers['sec-websocket-version'] || '13'}`
      ];
      if (req.headers['sec-websocket-protocol']) cab.push(`Sec-WebSocket-Protocol: ${req.headers['sec-websocket-protocol']}`);
      remoto.write(cab.join('\r\n') + '\r\n\r\n');
      if (head && head.length) remoto.write(head);
      socket.pipe(remoto).pipe(socket);
    });
    remoto.on('error', () => socket.destroy());
    socket.on('error', () => remoto.destroy());
  } catch {
    socket.destroy();
  }
});

server.listen(PUERTO, () => console.log('Portal v2 en http://localhost:' + PUERTO));
process.on('uncaughtException', e => console.error('Error:', e.message));
process.on('unhandledRejection', e => console.error('Error:', e && e.message));
