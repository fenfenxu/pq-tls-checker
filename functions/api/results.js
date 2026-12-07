const RESULTS_KEY = 'results_latest'
const FALLBACK_URL = '/data/results.json'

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

export async function onRequest({ request }) {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'GET, OPTIONS',
        'access-control-allow-headers': 'content-type',
      },
    })
  }
  if (request.method !== 'GET') {
    return json({ error: 'method not allowed' }, 405)
  }

  try {
    if (typeof pqtls_kv !== 'undefined' && pqtls_kv) {
      const raw = await pqtls_kv.get(RESULTS_KEY)
      if (raw) {
        const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw
        parsed.source = parsed.source || 'kv'
        return json(parsed)
      }
    }
  } catch (e) {
    // fall through to static seed
  }

  try {
    const url = new URL(FALLBACK_URL, request.url)
    const res = await fetch(url.toString())
    if (!res.ok) {
      return json({ error: 'no results yet', results: [] }, 404)
    }
    const data = await res.json()
    data.source = data.source || 'static-seed'
    return json(data)
  } catch (e) {
    return json({ error: String(e), results: [] }, 500)
  }
}
