const RESULTS_KEY = 'results_latest'
const QUEUE_KEY = 'submit_queue'
const SEEDS_URL = '/data/seeds.json'

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  })
}

function originOf(request) {
  const u = new URL(request.url)
  return u.origin
}

export async function onRequest({ request, env }) {
  if (request.method !== 'POST' && request.method !== 'GET') {
    return json({ error: 'method not allowed' }, 405)
  }

  const secret = (typeof CRON_SECRET !== 'undefined' && CRON_SECRET) || (env && env.CRON_SECRET) || ''
  const got = request.headers.get('x-cron-secret') || new URL(request.url).searchParams.get('secret') || ''
  // Allow EdgeOne schedules without secret if unset; if set, require match.
  if (secret && got !== secret) {
    return json({ error: 'unauthorized' }, 401)
  }

  if (typeof pqtls_kv === 'undefined' || !pqtls_kv) {
    return json({ error: 'pqtls_kv not bound' }, 503)
  }

  const origin = originOf(request)
  let seeds = []
  try {
    const sres = await fetch(origin + SEEDS_URL)
    const sdoc = await sres.json()
    seeds = sdoc.hosts || []
  } catch (e) {
    return json({ error: 'load seeds failed', detail: String(e) }, 500)
  }

  let queue = []
  try {
    const raw = await pqtls_kv.get(QUEUE_KEY)
    if (raw) queue = JSON.parse(typeof raw === 'string' ? raw : JSON.stringify(raw))
  } catch {
    queue = []
  }
  if (!Array.isArray(queue)) queue = []

  const queuedHosts = queue.map((x) => x.host).filter(Boolean)
  const hosts = [...new Set([...seeds, ...queuedHosts].map((h) => String(h).toLowerCase()))]

  // Probe via Go Cloud Function in chunks
  const results = []
  const chunkSize = 8
  for (let i = 0; i < hosts.length; i += chunkSize) {
    const chunk = hosts.slice(i, i + chunkSize)
    const pres = await fetch(origin + '/api/probe', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'pq-tls-checker-cron/1.0',
      },
      body: JSON.stringify({ hosts: chunk }),
    })
    if (!pres.ok) {
      return json({ error: 'probe failed', status: pres.status, body: await pres.text() }, 502)
    }
    const pdata = await pres.json()
    results.push(...(pdata.results || []))
  }

  const loc = 'Asia/Shanghai'
  const generated_at = new Date().toLocaleString('sv-SE', { timeZone: loc }).replace(' ', 'T') + '+08:00'
  const doc = {
    generated_at,
    timezone: loc,
    method: 'go crypto/tls exclusive CurvePreferences via /api/probe',
    source: 'edgeone-cron',
    results,
  }
  await pqtls_kv.put(RESULTS_KEY, JSON.stringify(doc))
  await pqtls_kv.put(QUEUE_KEY, JSON.stringify([]))

  const support = results.filter((r) => r.support_x25519_mlkem768).map((r) => r.host)
  const nosupport = results.filter((r) => !r.support_x25519_mlkem768).map((r) => r.host)

  return json({
    ok: true,
    counted: results.length,
    support_x25519_mlkem768: support,
    no_support: nosupport,
    cleared_queue: queuedHosts.length,
  })
}
