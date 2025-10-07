# IBM-NJ-JWT-Token-Refresh
# Repository: ibm-nj-jwt-phase5

=== README.md ===
# IBM-NJ-JWT (Phase-5)

Simple Node.js/Express demonstration of JWT Access Token + Refresh Token pattern with token expiry and refresh handling. Includes:
- login (issues access + refresh tokens)
- refresh endpoint (exchanges refresh token for new access token and rotates refresh tokens)
- logout (revokes refresh token)
- protected route guarded by access-token middleware

See usage, env, and push instructions below.

---

=== package.json ===
{
  "name": "ibm-nj-jwt-phase5",
  "version": "1.0.0",
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "dev": "nodemon server.js"
  },
  "dependencies": {
    "bcrypt": "^5.1.0",
    "dotenv": "^16.0.0",
    "express": "^4.18.2",
    "jsonwebtoken": "^9.0.0",
    "uuid": "^9.0.0"
  },
  "devDependencies": {
    "nodemon": "^3.0.1"
  }
}

---

=== .env.example ===
PORT=4000
ACCESS_TOKEN_SECRET=change_this_access_secret
REFRESH_TOKEN_SECRET=change_this_refresh_secret
ACCESS_TOKEN_EXP=15m
REFRESH_TOKEN_EXP=7d

---

=== server.js ===
const express = require('express');
const dotenv = require('dotenv');
const authRoutes = require('./routes/auth');
const protectedRoutes = require('./routes/protected');

dotenv.config();

// Basic env checks to help debugging in dev
if (!process.env.ACCESS_TOKEN_SECRET || !process.env.REFRESH_TOKEN_SECRET) {
  console.warn('Warning: ACCESS_TOKEN_SECRET or REFRESH_TOKEN_SECRET not set. Copy .env.example to .env and set secrets for production.');
}

const app = express();
app.use(express.json());

app.use('/auth', authRoutes);
app.use('/api', protectedRoutes);

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));

---

=== routes/auth.js ===
const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcrypt');

// Demo in-memory user store. In production use a proper DB.
// Create demo user synchronously so server startup/login isn't racy.
const users = [
  { id: '1', username: 'alice', passwordHash: bcrypt.hashSync('password123', 10) }
];

// In-memory refresh token store (jti -> { token, userId, createdAt })
const refreshTokenStore = new Map();

function signAccessToken(user) {
  if (!process.env.ACCESS_TOKEN_SECRET) throw new Error('ACCESS_TOKEN_SECRET not set');
  return jwt.sign({ sub: user.id, username: user.username }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: process.env.ACCESS_TOKEN_EXP || '15m' });
}

function signRefreshToken(user) {
  if (!process.env.REFRESH_TOKEN_SECRET) throw new Error('REFRESH_TOKEN_SECRET not set');
  const jti = uuidv4();
  const token = jwt.sign({ sub: user.id, jti }, process.env.REFRESH_TOKEN_SECRET, { expiresIn: process.env.REFRESH_TOKEN_EXP || '7d' });

  // store token server-side so we can revoke/rotate
  refreshTokenStore.set(jti, { token, userId: user.id, createdAt: Date.now() });
  return token;
}

// login
router.post('/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ message: 'username and password required' });

  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ message: 'Invalid credentials' });

  const accessToken = signAccessToken(user);
  const refreshToken = signRefreshToken(user);

  // For demo: return both tokens in body. In production consider httpOnly secure cookie for refresh token.
  res.json({ accessToken, refreshToken });
});

// refresh (rotate refresh token)
router.post('/refresh', (req, res) => {
  const { refreshToken } = req.body || {};
  if (!refreshToken) return res.status(400).json({ message: 'Missing refreshToken' });

  try {
    const payload = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
    const jti = payload.jti;

    const stored = refreshTokenStore.get(jti);
    if (!stored || stored.token !== refreshToken) return res.status(401).json({ message: 'Invalid refresh token (not found or revoked)' });

    // rotate: revoke old token and issue new access + refresh tokens
    refreshTokenStore.delete(jti);

    const user = users.find(u => u.id === payload.sub);
    if (!user) return res.status(401).json({ message: 'User not found' });

    const newAccessToken = signAccessToken(user);
    const newRefreshToken = signRefreshToken(user);

    return res.json({ accessToken: newAccessToken, refreshToken: newRefreshToken });
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired refresh token' });
  }
});

// logout - revoke refresh token
router.post('/logout', (req, res) => {
  const { refreshToken } = req.body || {};
  if (!refreshToken) return res.sendStatus(204);
  try {
    const payload = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
    refreshTokenStore.delete(payload.jti);
  } catch (e) {
    // ignore invalid token
  }
  res.sendStatus(204);
});

module.exports = router;

---

=== routes/protected.js ===
const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');

function authenticateAccessToken(req, res, next) {
  const auth = req.headers['authorization'];
  if (!auth) return res.status(401).json({ message: 'Missing Authorization header' });
  const parts = auth.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ message: 'Invalid Authorization header' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
    req.user = { id: payload.sub, username: payload.username };
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired access token' });
  }
}

router.get('/profile', authenticateAccessToken, (req, res) => {
  res.json({ message: 'Protected data', user: req.user });
});

module.exports = router;

---

=== Dockerfile ===
FROM node:18-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install --production
COPY . .
ENV PORT=4000
EXPOSE 4000
CMD ["node", "server.js"]

---

=== README: DEMO USAGE (instructions snippet) ===
1. copy `.env.example` to `.env` and set secrets.
2. npm install
3. npm run dev

Example flows (Postman / curl):

# login
curl -X POST http://localhost:4000/auth/login -H "Content-Type: application/json" -d '{"username":"alice","password":"password123"}'

# call protected endpoint
curl -H "Authorization: Bearer <ACCESS_TOKEN>" http://localhost:4000/api/profile

# refresh
curl -X POST http://localhost:4000/auth/refresh -H "Content-Type: application/json" -d '{"refreshToken":"<REFRESH_TOKEN>"}'

# logout(revoke refresh token)
curl -X POST http://localhost:4000/auth/logout -H "Content-Type: application/json" -d '{"refreshToken":"<REFRESH_TOKEN>"}'

---

=== GIT PUSH / CREATE REPO (commands) ===
# create local repo and push to GitHub (replace placeholders)
git init
git add .
git commit -m "Initial commit - IBM NJ JWT Phase5"
# create repo on GitHub (example with GitHub CLI):
# gh repo create your-username/ibm-nj-jwt-phase5 --public --source=. --remote=origin
git branch -M main
git push -u origin main


---

=== NOTES ===
- This is a demo. For production:
  - store users & refresh tokens in a secure database
  - use httpOnly, Secure cookies for refresh tokens where appropriate
  - apply rate-limiting, CSRF protections, secure secret management
  - consider rotating refresh tokens and storing jti blacklist
