const TRACE_URLS = [
  'https://www.cloudflare.com/cdn-cgi/trace',
  'https://cloudflare.com/cdn-cgi/trace',
]

function parseTrace(text) {
  const map = {}
  for (const line of text.split('\n')) {
    const i = line.indexOf('=')
    if (i > 0) map[line.slice(0, i)] = line.slice(i + 1).trim()
  }
  return map
}

function isPQ(kex) {
  if (!kex) return false
  return /MLKEM|Kyber/i.test(kex)
}

async function checkBrowser() {
  const out = document.getElementById('browser-out')
  out.hidden = false
  out.textContent = '请求中…'
  const lines = []
  for (const url of TRACE_URLS) {
    try {
      const res = await fetch(url, { cache: 'no-store', credentials: 'omit' })
      if (!res.ok) {
        lines.push(`${url}\n  HTTP ${res.status}`)
        continue
      }
      const text = await res.text()
      const t = parseTrace(text)
      const kex = t.kex || '(无 kex 字段)'
      const pq = isPQ(kex)
      lines.push(
        `${url}\n  kex=${kex}\n  tls=${t.tls || '?'} http=${t.http || '?'}\n  结论: ${pq ? '后量子混合密钥交换' : '经典 / 非 PQ'}`
      )
      // first success is enough for primary verdict
      if (t.kex) {
        out.textContent = lines.join('\n\n')
        return
      }
    } catch (e) {
      lines.push(`${url}\n  失败: ${e.message || e}`)
    }
  }
  out.textContent = lines.join('\n\n') || '无法读取 Cloudflare trace（请检查网络或扩展拦截）'
}

function badge(ok) {
  return ok
    ? '<span class="badge ok">支持</span>'
    : '<span class="badge no">不支持</span>'
}

function fmtTime(s) {
  if (!s) return '—'
  // show Asia/Shanghai-ish string as-is
  return s.replace('T', ' ').replace(/\+08:00$/, ' CST')
}

async function loadBoard() {
  const meta = document.getElementById('board-meta')
  const body = document.getElementById('board-body')
  let data
  try {
    let res = await fetch('/api/results', { cache: 'no-store' })
    if (!res.ok) res = await fetch('/data/results.json', { cache: 'no-store' })
    data = await res.json()
  } catch (e) {
    meta.textContent = '加载失败：' + e
    return
  }
  const results = data.results || []
  meta.textContent = `共 ${results.length} 站 · 生成于 ${fmtTime(data.generated_at)} · 来源 ${data.source || '—'} · 时区 ${data.timezone || 'Asia/Shanghai'}`
  body.innerHTML = results.map((r) => {
    const note = r.note || r.error ? `<div class="err">${escapeHtml(r.note || r.error)}</div>` : ''
    return `<tr>
      <td><code>${escapeHtml(r.host)}</code>${note}</td>
      <td>${badge(!!r.support_x25519_mlkem768)}</td>
      <td>${badge(!!r.support_secp256r1_mlkem768)}</td>
      <td>${escapeHtml(r.tls_version || '—')}</td>
      <td>${escapeHtml(r.cert_public_key || '—')}</td>
      <td>${escapeHtml(fmtTime(r.checked_at))}</td>
    </tr>`
  }).join('')
}

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

async function submitHost(ev) {
  ev.preventDefault()
  const msg = document.getElementById('submit-msg')
  const host = document.getElementById('submit-host').value
  msg.textContent = '提交中…'
  try {
    const res = await fetch('/api/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ host }),
    })
    const data = await res.json()
    if (!res.ok) {
      msg.textContent = data.error || ('HTTP ' + res.status)
      return
    }
    msg.textContent = data.message || '已加入队列'
  } catch (e) {
    msg.textContent = '提交失败：' + e
  }
}

document.getElementById('btn-browser').addEventListener('click', checkBrowser)
document.getElementById('submit-form').addEventListener('submit', submitHost)
loadBoard()
