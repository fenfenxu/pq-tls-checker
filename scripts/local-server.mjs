#!/usr/bin/env node
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(__dirname, '..')
const publicDir = path.join(root, 'public')
const mockDir = path.join(root, '.local-mock')
fs.mkdirSync(mockDir, { recursive: true })
const queueFile = path.join(mockDir, 'queue.json')
const port = Number(process.env.PORT || 8787)

function readQueue() {
  try { return JSON.parse(fs.readFileSync(queueFile, 'utf8')) } catch { return [] }
}
function writeQueue(q) { fs.writeFileSync(queueFile, JSON.stringify(q, null, 2)) }

function send(res, status, body, type = 'application/json; charset=utf-8') {
  let data = body
  if (Buffer.isBuffer(body) || typeof body === 'string') {
    data = body
  } else {
    data = JSON.stringify(body)
  }
  res.writeHead(status, {
    'content-type': type,
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
  })
  res.end(data)
}

function contentType(p) {
  if (p.endsWith('.html')) return 'text/html; charset=utf-8'
  if (p.endsWith('.js')) return 'text/javascript; charset=utf-8'
  if (p.endsWith('.css')) return 'text/css; charset=utf-8'
  if (p.endsWith('.json')) return 'application/json; charset=utf-8'
  return 'application/octet-stream'
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${port}`)
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'content-type,x-cron-secret',
    })
    return res.end()
  }

  if (u.pathname === '/eo/results' || u.pathname === '/api/results') {
    const raw = fs.readFileSync(path.join(publicDir, 'data/results.json'), 'utf8')
    const doc = JSON.parse(raw)
    doc.source = doc.source || 'local-static'
    return send(res, 200, doc)
  }

  if (u.pathname === '/eo/submit' || u.pathname === '/api/submit' && req.method === 'POST') {
    let body = ''
    for await (const chunk of req) body += chunk
    let host = ''
    try { host = JSON.parse(body).host || '' } catch { return send(res, 400, { error: 'invalid json' }) }
    host = String(host).trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0]
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(host)) {
      return send(res, 400, { error: '域名格式无效' })
    }
    const q = readQueue()
    if (!q.some((x) => x.host === host)) {
      q.push({ host, submitted_at: new Date().toISOString(), ip_hash: 'local' })
      writeQueue(q)
    }
    return send(res, 200, { ok: true, queued: true, host, message: '已加入本地模拟队列（次日批次）' })
  }

  if (u.pathname === '/eo/cron' || u.pathname === '/api/cron') {
    return send(res, 200, {
      ok: true,
      message: '本地模拟：请运行 go run ./cmd/pqscan 更新 public/data/results.json；云上 cron 会调 /api/probe 并写 KV',
      queue: readQueue(),
    })
  }

  if (u.pathname === '/api/probe') {
    // optional: shell out to go for one-off local probe
    return send(res, 501, { error: '本地请用: cd cloud-functions && go run ./cmd/pqscan -host example.com' })
  }

  let rel = u.pathname === '/' ? '/index.html' : u.pathname
  const fp = path.normalize(path.join(publicDir, rel))
  if (!fp.startsWith(publicDir)) return send(res, 403, { error: 'forbidden' })
  if (!fs.existsSync(fp) || fs.statSync(fp).isDirectory()) return send(res, 404, { error: 'not found' })
  send(res, 200, fs.readFileSync(fp), contentType(fp))
})

server.listen(port, '127.0.0.1', () => {
  console.log(`local preview http://127.0.0.1:${port}/`)
})
