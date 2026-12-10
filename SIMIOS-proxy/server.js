// Servidor del portal. Requiere Node 18 o superior; no tiene dependencias.
const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns').promises;
const { Readable } = require('stream');

const PUERTO = process.env.PORT || 3000;
const KEY = 7;                                         // debe coincidir con index.html
const LIMITE = +process.env.LIMITE_POR_MINUTO || 120;  // solicitudes por IP y minuto
const MAX_IPS = 10000;                                 // tope de IPs almacenadas en memoria
const MAX_CUERPO = 5 * 1024 * 1024;                    // tamaño máximo de un POST
const LOCAL = process.env.PERMITIR_LOCALES === '1';    // solo para probar en tu equipo

const xor = b => Buffer.from(b.map(x => x ^ KEY));
const dec = hex => xor(Buffer.from(hex, 'hex')).toString('utf8');
const enc = url => xor(Buffer.from(url, 'utf8')).toString('hex');
const via = (u, base) => { try { return '/go/' + enc(new URL(u, base).href); } catch { return u; } };

// Bloquea destinos de red interna. Resuelve el DNS antes de conectar, pero no cubre
// el "DNS rebinding"; si lo publicas para mucha gente, ponlo detrás de un firewall de salida.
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

const visitas = new Map();
setInterval(() => visitas.clear(), 60000).unref();
const excedido = ip => {
  if (visitas.size >= MAX_IPS && !visitas.has(ip)) return true;
  const n = (visitas.get(ip) || 0) + 1;
  visitas.set(ip, n);
  return n > LIMITE;
};

const leer = req => new Promise((ok, no) => {
  const partes = []; let n = 0;
  req.on('data', c => { n += c.length; if (n > MAX_CUERPO) { no(new Error('Cuerpo demasiado grande')); req.destroy(); } else partes.push(c); })
     .on('end', () => ok(Buffer.concat(partes))).on('error', no);
});

// Se ejecuta dentro de cada página: redirige fetch, XHR, window.open y los atributos
// que el sitio cree dinámicamente (src, href, action) para que pasen por el proxy.
function gancho(BASE, KEY) {
  const enc = u => {
    try {
      const b = new TextEncoder().encode(new URL(u, BASE).href);
      return '/go/' + Array.from(b, x => (x ^ KEY).toString(16).padStart(2, '0')).join('');
    } catch { return u; }
  };
  const fix = u => (u = String(u), /^(data:|blob:|javascript:|about:|mailto:|tel:|#|\/go\/(?:[0-9a-f]{2}){8,})/i.test(u) ? u : enc(u));
  const f = window.fetch;
  window.fetch = (i, o) => {
    if (i instanceof Request) {
      return f.call(window, new Request(fix(i.url), i), o);
    }
    return f.call(window, fix(i), o);
  };
  const xo = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u, ...r) { return xo.call(this, m, fix(u), ...r); };
  const wo = window.open;
  window.open = (u, ...r) => wo.call(window, u ? fix(u) : u, ...r);
  for (const [C, p] of [[HTMLScriptElement, 'src'], [HTMLImageElement, 'src'], [HTMLIFrameElement, 'src'], [HTMLMediaElement, 'src'], [HTMLSourceElement, 'src'], [HTMLLinkElement, 'href'], [HTMLAnchorElement, 'href'], [HTMLFormElement, 'action']]) {
    const d = Object.getOwnPropertyDescriptor(C.prototype, p);
    if (d && d.set) Object.defineProperty(C.prototype, p, { ...d, set(v) { d.set.call(this, fix(v)); } });
  }
  const sa = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (n, v) { return sa.call(this, n, /^(src|href|action)$/i.test(n) ? fix(v) : v); };
  for (const k of ['pushState', 'replaceState']) { const o = history[k]; history[k] = (s, t) => o.call(history, s, t); }
}

const reescribirHtml = (html, base) => {
  const safeBase = JSON.stringify(base.href).replace(/</g, '\\u003c');
  const script = `<script>(${gancho})(${safeBase},${KEY})<\/script>`;
  const inicio = /<head(?:\s[^>]*)?>|<html(?:\s[^>]*)?>/i;
  html = html
    .replace(/<meta[^>]+http-equiv=["']?content-security-policy[^>]*>/gi, '')
    .replace(/\bsrcset=(["'])(.*?)\1/gi, (m, q, v) =>
      `srcset=${q}${v.split(',').map(s => { const [u, ...d] = s.trim().split(/\s+/); return [via(u, base), ...d].join(' '); }).join(', ')}${q}`)
    .replace(/\b(href|src|action|poster)=(["'])(.*?)\2/gi, (m, a, q, u) =>
      /^(#|data:|javascript:|mailto:|tel:|blob:|about:)/i.test(u) ? m : `${a}=${q}${via(u, base)}${q}`);
  return inicio.test(html) ? html.replace(inicio, h => h + script) : script + html;
};

const reescribirCss = (css, base) =>
  css.replace(/url\((['"]?)(?!data:|#)(.*?)\1\)/gi, (m, q, u) => `url(${q}${via(u, base)}${q})`);

http.createServer(async (req, res) => {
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
      'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
      'accept': req.headers.accept || '*/*',
      'accept-language': req.headers['accept-language'] || 'es'
    };
    if (req.headers.range) cabReq.range = req.headers.range;
    if (req.headers['content-type']) cabReq['content-type'] = req.headers['content-type'];

    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 20000); // espera máxima por la respuesta
    const r = await fetch(destino, {
      method: req.method, redirect: 'manual', headers: cabReq, signal: ac.signal,
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : await leer(req)
    }).finally(() => clearTimeout(t));

    const cab = {};
    r.headers.forEach((v, k) => {
      if (!/^(content-security-policy|x-frame-options|content-encoding|transfer-encoding|set-cookie|strict-transport-security|cross-origin-|alt-svc|clear-site-data)/i.test(k)) cab[k] = v;
    });
    if (r.headers.has('content-encoding')) delete cab['content-length'];
    if (cab.location) cab.location = via(cab.location, destino);

    if (req.method === 'HEAD') { res.writeHead(r.status, cab); return res.end(); }

    const tipo = r.headers.get('content-type') || '';
    const esHtml = tipo.includes('text/html'), esCss = tipo.includes('text/css');
    if (esHtml || esCss) {
      const buf = await r.arrayBuffer();
      const cs = /charset=([\w-]+)/i.exec(tipo)?.[1] || 'utf-8';
      let texto;
      try { texto = new TextDecoder(cs).decode(buf); } catch { texto = new TextDecoder().decode(buf); }
      const salida = Buffer.from(esHtml ? reescribirHtml(texto, destino) : reescribirCss(texto, destino));
      cab['content-type'] = tipo.split(';')[0] + '; charset=utf-8';
      cab['content-length'] = salida.length;
      res.writeHead(r.status, cab);
      return res.end(salida);
    }

    res.writeHead(r.status, cab); // el resto (imágenes, video, descargas) se envía sin cargarlo entero en memoria
    if (!r.body) return res.end();
    Readable.fromWeb(r.body).on('error', () => res.destroy()).pipe(res);
  } catch (e) {
    if (res.headersSent) return res.destroy();
    res.writeHead(e.name === 'AbortError' ? 504 : 502);
    res.end('No se pudo cargar la página: ' + e.message);
  }
}).listen(PUERTO, () => console.log('Portal en http://localhost:' + PUERTO));

process.on('uncaughtException', e => console.error('Error:', e.message));
process.on('unhandledRejection', e => console.error('Error:', e && e.message));
