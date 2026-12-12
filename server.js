'use strict';

const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns').promises;
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const BODY_LIMIT = 64 * 1024;
const RESPONSE_LIMIT = 1024 * 1024;
const UPSTREAM_TIMEOUT = 30_000;
const MAX_TOKENS = 8192;
const RATE_WINDOW = 60_000;
const RATE_MAX = 30;
const hits = new Map();

const PUBLIC_FILES = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/index.html', ['index.html', 'text/html; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
]);

function json(res, status, data) {
  const bytes = Buffer.from(JSON.stringify(data));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': bytes.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  });
  res.end(bytes);
}

function securityHeaders(res) {
  res.setHeader('content-security-policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('cache-control', 'no-store');
  res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
}

function isPublicIPv4(ip) {
  if (net.isIP(ip) !== 4) return false;
  const a = ip.split('.').map(Number);
  const [x, y] = a;
  if (a.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (x === 0 || x === 10 || x === 127 || x >= 224) return false;
  if (x === 100 && y >= 64 && y <= 127) return false;
  if (x === 169 && y === 254) return false;
  if (x === 172 && y >= 16 && y <= 31) return false;
  if (x === 192 && (y === 0 || y === 168)) return false;
  if (x === 192 && y === 88 && a[2] === 99) return false;
  if (x === 198 && (y === 18 || y === 19 || (y === 51 && a[2] === 100))) return false;
  if (x === 203 && y === 0 && a[2] === 113) return false;
  if (x === 255) return false;
  return true;
}

function ipv6Words(ip) {
  let s = ip.toLowerCase().split('%')[0];
  if (s.includes('.')) {
    const i = s.lastIndexOf(':');
    const v4 = s.slice(i + 1).split('.').map(Number);
    if (v4.length !== 4 || v4.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    s = `${s.slice(0, i)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - left.length - right.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return null;
  const parts = [...left, ...Array(fill).fill('0'), ...right];
  if (parts.length !== 8 || parts.some(p => !/^[0-9a-f]{1,4}$/.test(p))) return null;
  return parts.map(p => parseInt(p, 16));
}

function isPublicIPv6(ip) {
  if (net.isIP(ip) !== 6) return false;
  const w = ipv6Words(ip);
  if (!w) return false;
  // Only global-unicast 2000::/3; deny unspecified, loopback, ULA, link-local, multicast,
  // mapped IPv4, transition tunnels, documentation and benchmarking ranges.
  if ((w[0] & 0xe000) !== 0x2000) return false;
  if (w[0] === 0x2001 && (w[1] <= 0x01ff || w[1] === 0x0db8)) return false;
  if (w[0] === 0x2002) return false;
  if (w[0] === 0x3fff && w[1] <= 0x0fff) return false;
  return true;
}

function isPublicAddress(ip) {
  const family = net.isIP(ip);
  return family === 4 ? isPublicIPv4(ip) : family === 6 ? isPublicIPv6(ip) : false;
}

async function resolveAndValidate(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || net.isIP(host)) {
    throw new Error('Host customizado não permitido. Use um domínio público HTTPS.');
  }
  let addresses;
  try { addresses = await dns.lookup(host, { all: true, verbatim: true }); }
  catch { throw new Error('Não foi possível resolver o domínio do provedor.'); }
  if (!addresses.length || addresses.some(a => !isPublicAddress(a.address))) {
    throw new Error('O domínio resolve para um endereço não público e foi bloqueado.');
  }
  return { host, address: addresses[0].address, family: addresses[0].family };
}

function validateCustomUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) throw new Error('URL do provedor inválida.');
  let u;
  try { u = new URL(value); } catch { throw new Error('Informe uma URL HTTPS válida.'); }
  if (u.protocol !== 'https:' || u.port && u.port !== '443' || u.username || u.password || u.search || u.hash) {
    throw new Error('Provedor personalizado aceita somente HTTPS na porta 443, sem credenciais, query ou fragmento.');
  }
  if (!u.hostname || u.hostname.length > 253) throw new Error('Host da URL inválido.');
  return u;
}

function readBody(req, limit = BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        reject(Object.assign(new Error('Corpo da solicitação muito grande.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => reject(Object.assign(new Error('Solicitação interrompida.'), { status: 400 })));
  });
}

function validateInput(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Dados inválidos.');
  const provider = data.provider;
  if (!['openai', 'anthropic', 'gemini', 'custom'].includes(provider)) throw new Error('Provedor inválido.');
  if (typeof data.apiKey !== 'string' || data.apiKey.length < 8 || data.apiKey.length > 4096 || /[\u0000-\u001f\u007f]/.test(data.apiKey)) throw new Error('Informe uma chave de API válida.');
  if (typeof data.model !== 'string' || !data.model.trim() || data.model.length > 200 || /[\r\n]/.test(data.model)) throw new Error('Informe o nome exato do modelo.');
  const maxTokens = Number(data.maxTokens);
  if (!Number.isInteger(maxTokens) || maxTokens < 1 || maxTokens > MAX_TOKENS) throw new Error(`Limite de saída deve ser de 1 a ${MAX_TOKENS} tokens.`);
  if (!Array.isArray(data.messages) || data.messages.length < 1 || data.messages.length > 40) throw new Error('Histórico inválido (máximo de 40 mensagens).');
  let total = 0;
  const messages = data.messages.map(m => {
    if (!m || !['user', 'assistant'].includes(m.role) || typeof m.content !== 'string' || !m.content.trim() || m.content.length > 12000) throw new Error('Mensagem inválida ou longa demais.');
    total += m.content.length;
    return { role: m.role, content: m.content };
  });
  if (total > 30000) throw new Error('Histórico muito longo (máximo de 30.000 caracteres).');
  return { provider, apiKey: data.apiKey, model: data.model.trim(), maxTokens, messages, baseUrl: data.baseUrl };
}

function providerRequest(input) {
  const { provider, apiKey, model, maxTokens, messages } = input;
  if (provider === 'openai') return {
    url: 'https://api.openai.com/v1/chat/completions',
    headers: { authorization: `Bearer ${apiKey}` },
    payload: { model, messages, max_tokens: maxTokens },
  };
  if (provider === 'anthropic') {
    const system = messages.filter(m => m.role === 'system').map(m => m.content).join('\n');
    return {
      url: 'https://api.anthropic.com/v1/messages',
      headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' },
      payload: { model, max_tokens: maxTokens, ...(system ? { system } : {}), messages: messages.filter(m => m.role !== 'system') },
    };
  }
  if (provider === 'gemini') {
    const system = messages.filter(m => m.role === 'system').map(m => m.content).join('\n');
    const contents = messages.filter(m => m.role !== 'system').map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }));
    const u = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    return { url: u, headers: {}, payload: { ...(system ? { systemInstruction: { parts: [{ text: system }] } } : {}), contents, generationConfig: { maxOutputTokens: maxTokens } } };
  }
  throw new Error('Provedor inválido.');
}

function requestHttps(urlString, headers, payload, pinned) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlString);
    if (u.protocol !== 'https:' || (u.port && u.port !== '443')) return reject(new Error('Destino HTTPS recusado.'));
    const body = Buffer.from(JSON.stringify(payload));
    let finished = false;
    const finishReject = err => { if (!finished) { finished = true; reject(err); } };
    const opts = {
      protocol: 'https:', hostname: pinned ? pinned.host : u.hostname, port: 443,
      method: 'POST', path: `${u.pathname}${u.search}`,
      headers: { ...headers, 'content-type': 'application/json', 'content-length': body.length, accept: 'application/json', 'user-agent': 'ai-test-douglas/1.0' },
      agent: false, servername: pinned ? pinned.host : u.hostname,
      timeout: UPSTREAM_TIMEOUT,
      ...(pinned ? { lookup: (_hostname, _options, callback) => callback(null, pinned.address, pinned.family) } : {}),
    };
    const req = https.request(opts, res => {
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.resume(); finishReject(new Error('O provedor tentou redirecionar a solicitação; redirecionamentos são bloqueados.')); return;
      }
      const chunks = []; let size = 0;
      res.on('data', chunk => {
        size += chunk.length;
        if (size > RESPONSE_LIMIT) { req.destroy(new Error('Resposta do provedor excedeu o limite.')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (finished) return;
        finished = true;
        resolve({ status: res.statusCode || 502, body: Buffer.concat(chunks).toString('utf8') });
      });
      res.on('error', finishReject);
    });
    req.on('timeout', () => req.destroy(new Error('Tempo limite do provedor excedido.')));
    req.on('error', finishReject);
    req.end(body);
  });
}

function extractResult(provider, responseText) {
  let obj;
  try { obj = JSON.parse(responseText); } catch { throw new Error('O provedor retornou uma resposta inválida.'); }
  if (provider === 'anthropic') {
    const content = Array.isArray(obj.content) ? obj.content.filter(x => x.type === 'text').map(x => x.text).join('') : '';
    return { text: content, usage: obj.usage ? { inputTokens: obj.usage.input_tokens, outputTokens: obj.usage.output_tokens } : null };
  }
  if (provider === 'gemini') {
    const text = obj.candidates?.[0]?.content?.parts?.filter(p => typeof p.text === 'string').map(p => p.text).join('') || '';
    const u = obj.usageMetadata;
    return { text, usage: u ? { inputTokens: u.promptTokenCount, outputTokens: u.candidatesTokenCount, totalTokens: u.totalTokenCount } : null };
  }
  const choice = obj.choices?.[0];
  const content = choice?.message?.content;
  const text = typeof content === 'string' ? content : Array.isArray(content) ? content.map(x => x.text || '').join('') : '';
  const u = obj.usage;
  return { text, usage: u ? { inputTokens: u.prompt_tokens, outputTokens: u.completion_tokens, totalTokens: u.total_tokens } : null };
}

function sanitizeError(message, apiKey) {
  let text = String(message || 'Falha ao consultar o provedor.');
  if (apiKey) {
    for (const secret of new Set([apiKey, encodeURIComponent(apiKey)])) {
      if (secret) text = text.split(secret).join('[chave ocultada]');
    }
  }
  return text.replace(/[\r\n\t]+/g, ' ').slice(0, 600);
}

async function handleChat(req, res, sendUpstream) {
  let input;
  try {
    const raw = await readBody(req);
    if (!raw || Buffer.byteLength(raw) > BODY_LIMIT) return json(res, 413, { error: 'Solicitação vazia ou grande demais.' });
    let data;
    try { data = JSON.parse(raw); } catch { return json(res, 400, { error: 'JSON inválido.' }); }
    input = validateInput(data);
    let target, headers, payload, pinned = null;
    if (input.provider === 'custom') {
      const base = validateCustomUrl(input.baseUrl);
      pinned = await resolveAndValidate(base.hostname);
      target = new URL(base.toString());
      let p = target.pathname.replace(/\/+$/, '');
      if (!p.endsWith('/chat/completions')) p += '/chat/completions';
      target.pathname = p;
      headers = { authorization: `Bearer ${input.apiKey}` };
      payload = { model: input.model, messages: input.messages, max_tokens: input.maxTokens };
    } else {
      const call = providerRequest(input);
      target = call.url; headers = call.headers; payload = call.payload;
    }
    const result = await sendUpstream(String(target), headers, payload, pinned);
    if (result.status < 200 || result.status >= 300) {
      let detail = 'O provedor recusou a solicitação.';
      try {
        const e = JSON.parse(result.body);
        detail = e.error?.message || e.message || detail;
      } catch {}
      return json(res, 502, { error: sanitizeError(detail, input.apiKey), upstreamStatus: result.status });
    }
    const output = extractResult(input.provider === 'custom' ? 'custom' : input.provider, result.body);
    if (!output.text) return json(res, 502, { error: 'O provedor não retornou texto. Verifique o modelo, os filtros e a resposta da API.' });
    return json(res, 200, { text: output.text.slice(0, 30000), usage: output.usage, model: input.model, provider: input.provider });
  } catch (err) {
    const status = err.status || (err.message?.includes('não permitido') || err.message?.includes('não público') || err.message?.includes('somente HTTPS') || err.message?.includes('URL HTTPS') ? 400 : 502);
    return json(res, status, { error: sanitizeError(err.message, input?.apiKey) });
  }
}

function rateLimited(req) {
  const now = Date.now();
  const forwarded = process.env.RENDER === 'true' ? req.headers['x-forwarded-for'] : null;
  const ip = (typeof forwarded === 'string' ? forwarded.split(',').at(-1).trim() : '') || req.socket.remoteAddress || 'unknown';
  let entry = hits.get(ip);
  if (!entry || now - entry.start >= RATE_WINDOW) entry = { start: now, count: 0 };
  entry.count++;
  hits.set(ip, entry);
  if (hits.size > 1000) for (const [key, value] of hits) if (now - value.start >= RATE_WINDOW) hits.delete(key);
  return entry.count > RATE_MAX;
}

function createServer(options = {}) {
  const sendUpstream = options.sendUpstream || ((url, headers, payload, pinned) => requestHttps(url, headers, payload, pinned));
  return http.createServer(async (req, res) => {
    securityHeaders(res);
    if (req.method === 'GET' && req.url === '/healthz') return json(res, 200, { status: 'ok' });
    if (req.method === 'POST' && req.url === '/api/chat') {
      if (rateLimited(req)) return json(res, 429, { error: 'Muitas solicitações. Aguarde um minuto e tente novamente.' });
      if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) return json(res, 415, { error: 'Use application/json.' });
      return handleChat(req, res, sendUpstream);
    }
    if (req.method === 'GET') {
      const file = PUBLIC_FILES.get(req.url);
      if (file) {
        try {
          const bytes = fs.readFileSync(path.join(ROOT, file[0]));
          res.writeHead(200, { 'content-type': file[1], 'content-length': bytes.length });
          return res.end(bytes);
        } catch { return json(res, 500, { error: 'Arquivo da interface indisponível.' }); }
      }
    }
    return json(res, 404, { error: 'Não encontrado.' });
  });
}

if (require.main === module) {
  const server = createServer();
  server.on('error', () => {}); // Nunca registrar detalhes da solicitação ou segredos.
  server.listen(PORT, '0.0.0.0');
}

module.exports = { createServer, isPublicAddress, validateCustomUrl, resolveAndValidate, validateInput, providerRequest, extractResult };
