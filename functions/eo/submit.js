const QUEUE_KEY = 'submit_queue'
const RATE_PREFIX = 'submit_rate_'

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
    },
  })
}

const hostRe = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i

function normalizeHost(raw) {
  let h = String(raw || '').trim().toLowerCase()
  h = h.replace(/^https?:\/\//, '')
  h = h.split('/')[0].split('?')[0].split(':')[0]
  return h
}

function clientIP(request) {
  return (
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-real-ip') ||
    'unknown'
  )
}

export async function onRequest({ request }) {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'POST, OPTIONS',
        'access-control-allow-headers': 'content-type',
      },
    })
  }
  if (request.method !== 'POST') {
    return json({ error: 'method not allowed' }, 405)
  }

  if (typeof pqtls_kv === 'undefined' || !pqtls_kv) {
    return json({
      error: '队列存储未配置（需要绑定 EdgeOne KV 命名空间变量 pqtls_kv）',
      queued: false,
    }, 503)
  }

  let body
  try {
    body = await request.json()
  } catch {
    return json({ error: 'invalid json' }, 400)
  }

  const host = normalizeHost(body.host)
  if (!host || host.length > 253 || !hostRe.test(host)) {
    return json({ error: '域名格式无效' }, 400)
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return json({ error: '不允许的域名' }, 400)
  }

  const ip = clientIP(request)
  const rateKey = RATE_PREFIX + ip.replace(/[^a-zA-Z0-9_.:]/g, '_')
  const now = Date.now()
  const prev = Number(await pqtls_kv.get(rateKey)) || 0
  if (prev && now - prev < 60_000) {
    return json({ error: '提交过于频繁，请约 1 分钟后再试', queued: false }, 429)
  }

  let queue = []
  try {
    const raw = await pqtls_kv.get(QUEUE_KEY)
    if (raw) queue = JSON.parse(typeof raw === 'string' ? raw : JSON.stringify(raw))
  } catch {
    queue = []
  }
  if (!Array.isArray(queue)) queue = []

  if (queue.some((x) => x.host === host)) {
    return json({ ok: true, queued: true, message: '该域名已在次日批次队列中', host })
  }
  if (queue.length >= 500) {
    return json({ error: '队列已满，请稍后再试', queued: false }, 503)
  }

  queue.push({
    host,
    submitted_at: new Date().toISOString(),
    ip_hash: ip.slice(0, 8),
  })
  await pqtls_kv.put(QUEUE_KEY, JSON.stringify(queue))
  await pqtls_kv.put(rateKey, String(now))

  return json({
    ok: true,
    queued: true,
    host,
    message: '已加入次日批次队列，不会即时扫描',
  })
}
