#!/usr/bin/env node
/**
 * sqli-proxy.mjs - proxy local (Node puro, sem dependencias) que elimina a
 * restricao de CORS do navegador. O scanner web usa este endereco para
 *scanear alvos que nao liberam CORS.
 *
 * Uso: node sqli-proxy.mjs [--port 8787] [--host 127.0.0.1]
 *
 * Aviso: use apenas em alvos com autorizacao formal para teste.
 */
import http from 'node:http'

const args = process.argv.slice(2)
function arg(name, def) {
  const i = args.indexOf(`--${name}`)
  return i >= 0 && args[i + 1] ? args[i + 1] : def
}

const PORT = Number(arg('port', 8787))
const HOST = arg('host', '127.0.0.1')
const ALLOW_ORIGIN = arg('origin', '*')

function log(msg) {
  console.log(`[proxy] ${msg}`)
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', ALLOW_ORIGIN)
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type')

  if (req.method === 'OPTIONS') {
    res.writeHead(204)
    res.end()
    return
  }

  if (req.method !== 'POST') {
    res.writeHead(405, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ error: 'Use POST com { url, method, headers, body, timeoutMs }' }))
    return
  }

  let raw = ''
  req.on('data', (c) => {
    raw += c
    if (raw.length > 2_000_000) req.destroy()
  })
  req.on('end', async () => {
    let payload
    try {
      payload = JSON.parse(raw || '{}')
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'JSON invalido' }))
      return
    }
    const url = String(payload.url || '')
    if (!/^https?:\/\//i.test(url)) {
      res.writeHead(400, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'URL invalida' }))
      return
    }
    const method = payload.method === 'POST' ? 'POST' : 'GET'
    const timeoutMs = Math.min(60000, Number(payload.timeoutMs) || 15000)
    const headers = {}
    for (const [k, v] of Object.entries(payload.headers || {})) {
      if (typeof v === 'string') headers[k] = v
    }
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    const started = Date.now()
    try {
      const upstream = await fetch(url, {
        method,
        headers,
        body: method === 'POST' ? payload.body ?? '' : undefined,
        redirect: 'follow',
        signal: controller.signal,
      })
      const text = await upstream.text()
      const outHeaders = {}
      upstream.headers.forEach((v, k) => {
        outHeaders[k] = v
      })
      log(`${method} ${url} -> ${upstream.status} (${text.length}b, ${Date.now() - started}ms)`)
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          status: upstream.status,
          body: text,
          headers: outHeaders,
          timeMs: Date.now() - started,
        }),
      )
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err)
      log(`ERRO ${method} ${url}: ${message}`)
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          status: 0,
          body: '',
          headers: {},
          timeMs: Date.now() - started,
          error: /abort/i.test(message) ? `timeout apos ${timeoutMs}ms` : message,
        }),
      )
    } finally {
      clearTimeout(timer)
    }
  })
})

server.listen(PORT, HOST, () => {
  log(`escutando em http://${HOST}:${PORT}/proxy`)
  log('use no scanner web: transporte "Proxy local" com URL http://' + HOST + ':' + PORT + '/proxy')
})
