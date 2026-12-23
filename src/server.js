require('dotenv').config()
const express = require('express')
const cors = require('cors')
const helmet = require('helmet')
const morgan = require('morgan')
const cookieParser = require('cookie-parser')
const rateLimit = require('express-rate-limit')
const bcrypt = require('bcryptjs')
const crypto = require('crypto')
const { z } = require('zod')

const app = express()
const port = process.env.PORT || 4000

app.use(helmet())
app.use(morgan('dev'))
app.use(express.json({ limit: '1mb' }))
app.use(cookieParser())
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:5173',
  credentials: true,
}))

const products = [
  { id: 'signal-management', name: 'Signal Management', category: 'Pharmacovigilance', description: 'Intelligent pharmaceutical safety signal detection.', published: true },
  { id: 'biomed-literature', name: 'BioMed Literature', category: 'Literature Intelligence', description: 'Biomedical literature analysis using NLP.', published: true },
  { id: 'imdrf-coding', name: 'IMDRF Coding', category: 'Device Safety', description: 'Standardized medical device complaint coding.', published: true },
  { id: 'regintel', name: 'RegIntel', category: 'Regulatory Intelligence', description: 'Healthcare regulatory tracking and intelligence.', published: true },
]
const solutions = [
  { id: 'drug-safety', title: 'Drug Safety Analytics', description: 'Adverse drug reaction analytics and signal insight.' },
  { id: 'pharmacovigilance', title: 'Pharmacovigilance', description: 'Connected case and safety monitoring workflows.' },
]
const enquiries = []
const sessions = new Map()
const passwordHash = bcrypt.hashSync('admin123', 12)

function validate(schema) {
  return (req, res, next) => {
    const result = schema.safeParse(req.body)
    if (!result.success) {
      return res.status(400).json({ message: 'Invalid request', errors: result.error.flatten() })
    }
    req.validated = result.data
    next()
  }
}

function requireAdmin(req, res, next) {
  const token = req.cookies.zynovara_session
  if (!token || !sessions.has(token)) {
    return res.status(401).json({ message: 'Authentication required' })
  }
  next()
}

app.get('/api/health', (_req, res) => res.json({ status: 'ok', service: 'Zynovara API' }))

app.post('/api/admin/login',
  rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 }),
  validate(z.object({
    email: z.string().email(),
    password: z.string().min(6),
  })),
  async (req, res) => {
    const { email, password } = req.validated
    if (email !== 'admin@zynovara.com' || !await bcrypt.compare(password, passwordHash)) {
      return res.status(401).json({ message: 'Invalid credentials' })
    }
    const token = crypto.randomBytes(32).toString('hex')
    sessions.set(token, { email, expiresAt: Date.now() + 8 * 60 * 60 * 1000 })
    res.cookie('zynovara_session', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 8 * 60 * 60 * 1000,
    })
    res.json({ email, name: 'Zynovara Administrator' })
  },
)

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  sessions.delete(req.cookies.zynovara_session)
  res.clearCookie('zynovara_session')
  res.json({ message: 'Logged out' })
})

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json(sessions.get(req.cookies.zynovara_session))
})

app.get('/api/products', (_req, res) => res.json(products))
app.get('/api/products/:id', (req, res) => {
  const product = products.find(item => item.id === req.params.id)
  return product ? res.json(product) : res.status(404).json({ message: 'Product not found' })
})
app.post('/api/products', requireAdmin, validate(z.object({
  id: z.string().min(2),
  name: z.string().min(2),
  category: z.string().min(2),
  description: z.string().min(10),
  published: z.boolean().optional(),
})), (req, res) => {
  const product = { ...req.validated, published: req.validated.published ?? true }
  products.push(product)
  res.status(201).json(product)
})
app.put('/api/products/:id', requireAdmin, (req, res) => {
  const index = products.findIndex(item => item.id === req.params.id)
  if (index === -1) return res.status(404).json({ message: 'Product not found' })
  products[index] = { ...products[index], ...req.body }
  res.json(products[index])
})
app.delete('/api/products/:id', requireAdmin, (req, res) => {
  const index = products.findIndex(item => item.id === req.params.id)
  if (index === -1) return res.status(404).json({ message: 'Product not found' })
  const removed = products.splice(index, 1)[0]
  res.json(removed)
})

app.get('/api/solutions', (_req, res) => res.json(solutions))
app.post('/api/solutions', requireAdmin, validate(z.object({
  id: z.string().min(2),
  title: z.string().min(2),
  description: z.string().min(10),
})), (req, res) => {
  solutions.push(req.validated)
  res.status(201).json(req.validated)
})

const enquirySchema = z.object({
  fullName: z.string().trim().min(2).max(100),
  email: z.string().email(),
  phone: z.string().max(30).optional().default(''),
  company: z.string().max(100).optional().default(''),
  subject: z.string().trim().min(2).max(200),
  message: z.string().trim().min(10).max(3000),
})

app.post('/api/enquiries',
  rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 }),
  validate(enquirySchema),
  (req, res) => {
    const enquiry = { id: crypto.randomUUID(), ...req.validated, status: 'new', createdAt: new Date().toISOString() }
    enquiries.unshift(enquiry)
    res.status(201).json({ message: 'Enquiry received', id: enquiry.id })
  },
)
app.get('/api/enquiries', requireAdmin, (_req, res) => res.json(enquiries))
app.get('/api/enquiries/:id', requireAdmin, (req, res) => {
  const enquiry = enquiries.find(item => item.id === req.params.id)
  return enquiry ? res.json(enquiry) : res.status(404).json({ message: 'Enquiry not found' })
})
app.put('/api/enquiries/:id', requireAdmin, validate(z.object({
  status: z.enum(['new', 'contacted', 'resolved']),
})), (req, res) => {
  const enquiry = enquiries.find(item => item.id === req.params.id)
  if (!enquiry) return res.status(404).json({ message: 'Enquiry not found' })
  enquiry.status = req.validated.status
  res.json(enquiry)
})
app.delete('/api/enquiries/:id', requireAdmin, (req, res) => {
  const index = enquiries.findIndex(item => item.id === req.params.id)
  if (index === -1) return res.status(404).json({ message: 'Enquiry not found' })
  res.json(enquiries.splice(index, 1)[0])
})

app.use((req, res) => res.status(404).json({ message: 'API route not found' }))
app.use((err, _req, res, _next) => {
  console.error(err)
  res.status(500).json({ message: 'Internal server error' })
})

app.listen(port, () => console.log(`Zynovara backend listening on http://localhost:${port}`))
