require('dotenv').config()
const express = require('express')
const helmet = require('helmet')
const rateLimit = require('express-rate-limit')
const multer = require('multer')
const crypto = require('crypto')
const { v2: cloudinary } = require('cloudinary')

const supabaseUrlEnv = process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL
const anonKeyEnv = process.env.SUPABASE_ANON_KEY || process.env.VITE_SUPABASE_ANON_KEY
if (!supabaseUrlEnv || !anonKeyEnv) throw new Error('SUPABASE_URL and SUPABASE_ANON_KEY are required in .env')
const app = express()
app.disable('x-powered-by')
app.use(helmet({ crossOriginResourcePolicy: false }))
app.use(express.json({ limit: '100kb' }))
const frontendOrigin = process.env.APP_ORIGIN || 'http://localhost:5180'
app.use((req, res, next) => {
  if (req.get('origin') === frontendOrigin) {
    res.setHeader('Access-Control-Allow-Origin', frontendOrigin)
    res.setHeader('Vary', 'Origin')
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type')
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS')
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204)
  next()
})
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }))

const baseUrl = supabaseUrlEnv.replace(/\/$/, '')
const anonKey = anonKeyEnv
const tables = new Set(['profiles', 'colleges', 'resources', 'blogs', 'discussions', 'replies', 'reports', 'blog_likes', 'blog_comments', 'college_follows', 'anonymous_confessions', 'anonymous_confession_reactions', 'townhall_posts', 'townhall_comments'])
const rpcs = new Set(['increment_resource_download', 'increment_discussion_replies_count', 'sync_discussion_replies_count', 'sync_townhall_comments_count'])
const authHeader = req => req.get('authorization') || `Bearer ${anonKey}`
const oauthAttempts = new Map()
const base64url = value => Buffer.from(value).toString('base64url')
const publicBackendUrl = () => process.env.BACKEND_PUBLIC_URL || `http://localhost:${process.env.PORT || 8787}`
function allowedOrigin(value) {
  const origin = new URL(value).origin
  const configured = process.env.APP_ORIGIN ? new URL(process.env.APP_ORIGIN).origin : null
  if (configured === origin || /^http:\/\/localhost:(5173|5180)$/.test(origin)) return origin
  const error = new Error('Unsupported OAuth redirect origin'); error.status = 400; throw error
}

async function call(path, { method = 'GET', req, body, headers = {} } = {}) {
  const response = await fetch(`${baseUrl}${path}`, { method, headers: { apikey: anonKey, authorization: authHeader(req), ...headers, ...(body ? { 'content-type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) })
  const text = await response.text(); let data
  try { data = text ? JSON.parse(text) : null } catch { data = text }
  if (!response.ok) { const error = new Error(data?.message || data?.msg || 'Request failed'); error.status = response.status; throw error }
  return { data, count: response.headers.get('content-range')?.split('/')[1] }
}
const respond = (res, fn) => Promise.resolve(fn()).then(data => res.json({ data })).catch(e => res.status(e.status || 500).json({ error: e.message || 'Server error' }))
app.get('/api/health', (_req, res) => res.json({ ok: true }))
app.post('/api/auth/signup', (req, res) => respond(res, () => call('/auth/v1/signup', { method: 'POST', req, body: req.body }).then(x => x.data)))
app.post('/api/auth/login', (req, res) => respond(res, () => call('/auth/v1/token?grant_type=password', { method: 'POST', req, body: req.body }).then(x => x.data)))
app.get('/api/auth/user', (req, res) => respond(res, () => call('/auth/v1/user', { req }).then(x => x.data)))
app.post('/api/auth/logout', (req, res) => respond(res, () => call('/auth/v1/logout', { method: 'POST', req }).then(x => x.data)))
app.post('/api/auth/oauth', (req, res) => respond(res, () => {
  const origin = allowedOrigin(req.body.redirectTo)
  const state = base64url(crypto.randomBytes(32))
  const verifier = base64url(crypto.randomBytes(64))
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url')
  oauthAttempts.set(state, { origin, verifier, expiresAt: Date.now() + 10 * 60 * 1000 })
  const callback = `${publicBackendUrl()}/api/auth/callback`
  const params = new URLSearchParams({ provider: 'google', redirect_to: callback, code_challenge: challenge, code_challenge_method: 's256', state })
  return { url: `${baseUrl}/auth/v1/authorize?${params}` }
}))
app.get('/api/auth/callback', async (req, res) => {
  const attempt = oauthAttempts.get(req.query.state)
  oauthAttempts.delete(req.query.state)
  if (!attempt || attempt.expiresAt < Date.now()) return res.status(400).send('Google sign-in expired. Please return to the app and try again.')
  if (req.query.error) return res.redirect(`${attempt.origin}/#error=${encodeURIComponent(req.query.error)}&error_description=${encodeURIComponent(req.query.error_description || 'Google sign-in was cancelled')}`)
  try {
    const token = await call('/auth/v1/token?grant_type=pkce', { method: 'POST', req, body: { auth_code: req.query.code, code_verifier: attempt.verifier } })
    const session = token.data
    const fragment = new URLSearchParams({ access_token: session.access_token, refresh_token: session.refresh_token || '', token_type: session.token_type || 'bearer', expires_in: String(session.expires_in || 3600) })
    return res.redirect(`${attempt.origin}/#${fragment}`)
  } catch (error) {
    return res.redirect(`${attempt.origin}/#error=oauth_exchange_failed&error_description=${encodeURIComponent(error.message)}`)
  }
})

app.post('/api/db/query', (req, res) => respond(res, async () => {
  const { table, action = 'select', fields = '*', filters = [], order, limit, single, count, head, onConflict, values, or } = req.body || {}
  if (!tables.has(table)) { const e = new Error('Unsupported data collection'); e.status = 400; throw e }
  const params = new URLSearchParams(); if (action === 'select') params.set('select', fields)
  for (const f of filters) if (/^[a-z_]+$/i.test(f.column) && ['eq', 'in'].includes(f.op)) params.set(f.column, `${f.op}.${f.op === 'in' ? `(${f.value.join(',')})` : f.value}`)
  if (or && typeof or === 'string' && or.length < 500) params.set('or', `(${or})`)
  if (order?.column && /^[a-z_]+$/i.test(order.column)) params.set('order', `${order.column}.${order.ascending === false ? 'desc' : 'asc'}`)
  if (limit) params.set('limit', String(Math.min(Number(limit), 100)))
  if (onConflict) params.set('on_conflict', onConflict)
  const methods = { select: 'GET', insert: 'POST', update: 'PATCH', delete: 'DELETE', upsert: 'POST' }
  const headers = {}; if (['insert', 'update', 'upsert'].includes(action)) headers.prefer = `${action === 'upsert' ? 'resolution=merge-duplicates,' : ''}return=representation`; if (count === 'exact') headers.prefer = `${headers.prefer ? `${headers.prefer},` : ''}count=exact`
  const output = await call(`/rest/v1/${table}?${params}`, { method: methods[action], req, body: ['insert', 'update', 'upsert'].includes(action) ? values : undefined, headers })
  return { result: head ? null : (single ? (Array.isArray(output.data) ? output.data[0] || null : output.data) : output.data), count: output.count ? Number(output.count) : null }
}))
app.post('/api/db/rpc', (req, res) => respond(res, async () => { if (!rpcs.has(req.body?.name)) { const e = new Error('Unsupported operation'); e.status = 400; throw e }; return call(`/rest/v1/rpc/${req.body.name}`, { method: 'POST', req, body: req.body.args || {} }).then(x => x.data) }))

const cloudName = process.env.CLOUDINARY_CLOUD_NAME || process.env.VITE_CLOUDINARY_CLOUD_NAME
cloudinary.config({ cloud_name: cloudName, api_key: process.env.CLOUDINARY_API_KEY, api_secret: process.env.CLOUDINARY_API_SECRET, secure: true })
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 20 * 1024 * 1024, files: 1 } })
app.post('/api/uploads/:kind', upload.single('file'), (req, res) => respond(res, async () => {
  if (!req.file) { const e = new Error('A file is required'); e.status = 400; throw e }
  await call('/auth/v1/user', { req })
  if (!cloudName || !process.env.CLOUDINARY_API_KEY || !process.env.CLOUDINARY_API_SECRET) throw new Error('Cloudinary server configuration is missing')
  const image = req.params.kind === 'image'; const allowed = image ? /^image\// : /^(application\/pdf|application\/msword|application\/vnd\.openxmlformats-officedocument\.wordprocessingml\.document|image\/)/
  if (!allowed.test(req.file.mimetype)) { const e = new Error('Unsupported file type'); e.status = 400; throw e }
  const result = await new Promise((resolve, reject) => { const stream = cloudinary.uploader.upload_stream({ resource_type: image ? 'image' : 'auto', folder: 'collegehub' }, (err, value) => err ? reject(err) : resolve(value)); stream.end(req.file.buffer) })
  return { secure_url: result.secure_url, public_id: result.public_id }
}))
app.use((err, _req, res, _next) => res.status(err.status || 500).json({ error: err.message || 'Server error' }))
app.listen(Number(process.env.PORT || 8787), '127.0.0.1', () => console.log(`Backend listening on http://127.0.0.1:${process.env.PORT || 8787}`))
