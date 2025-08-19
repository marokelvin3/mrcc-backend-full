import express from 'express'
import cors from 'cors'
import helmet from 'helmet'
import morgan from 'morgan'
import dotenv from 'dotenv'
import sqlite3 from 'sqlite3'
import { open } from 'sqlite'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'

dotenv.config()
const app = express()
app.use(express.json())
app.use(helmet())
app.use(morgan('dev'))

// CORS: allow localhost:3000 by default (Netlify/Vercel can be added via ORIGIN env)
const ORIGIN = process.env.ORIGIN || 'http://localhost:3000'
app.use(cors({ origin: [ORIGIN, 'http://localhost:5173', 'http://127.0.0.1:5173'], credentials: false }))

const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey'
const PORT = process.env.PORT || 5000

let db
async function init() {
  db = await open({
    filename: './db.sqlite',
    driver: sqlite3.Database
  })
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      email TEXT UNIQUE,
      password TEXT,
      role TEXT DEFAULT 'user'
    );
  `)

  // Seed admin if not exists
  const admin = await db.get('SELECT * FROM users WHERE username = ?', 'Admin')
  if (!admin) {
    const hash = await bcrypt.hash('admin@12345', 10)
    await db.run('INSERT INTO users(username, email, password, role) VALUES (?,?,?,?)',
      'Admin', 'admin@12345', hash, 'admin')
    console.log('Seeded Admin user (username: Admin, password: admin@12345)')
  }
}

function auth(requiredRole) {
  return (req,res,next)=>{
    const header = req.headers.authorization || ''
    const token = header.startsWith('Bearer ') ? header.slice(7) : null
    if(!token) return res.status(401).json({message:'No token'})
    try {
      const payload = jwt.verify(token, JWT_SECRET)
      req.user = payload
      if (requiredRole && payload.role !== requiredRole) {
        return res.status(403).json({message:'Forbidden'})
      }
      next()
    } catch(e) {
      return res.status(401).json({message:'Invalid token'})
    }
  }
}

// Routes
app.get('/', (req,res)=> res.json({ ok:true, service:'MRCC WorkForce Hub API' }))

app.post('/api/auth/login', async (req,res)=>{
  const { username, password } = req.body
  if(!username || !password) return res.status(400).json({message:'Missing fields'})
  const user = await db.get('SELECT * FROM users WHERE username = ?', username)
  if(!user) return res.status(401).json({message:'Invalid credentials'})
  const ok = await bcrypt.compare(password, user.password)
  if(!ok) return res.status(401).json({message:'Invalid credentials'})
  const token = jwt.sign({ id:user.id, username:user.username, role:user.role }, JWT_SECRET, { expiresIn:'7d' })
  res.json({ token })
})

app.get('/api/auth/me', auth(), async (req,res)=>{
  const user = await db.get('SELECT id, username, email, role FROM users WHERE id=?', req.user.id)
  res.json(user)
})

// Simple users list (admin only)
app.get('/api/users', auth('admin'), async (req,res)=>{
  const users = await db.all('SELECT id, username, email, role FROM users ORDER BY id DESC')
  res.json(users)
})

init().then(()=>{
  app.listen(PORT, ()=> console.log(`API running on port ${PORT}`))
}).catch(err=>{
  console.error('Failed to init DB', err)
  process.exit(1)
})
