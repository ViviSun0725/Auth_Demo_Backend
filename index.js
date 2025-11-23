import express from "express"
import jwt from "jsonwebtoken"
import bcrypt from "bcryptjs"
import cookieParser from "cookie-parser"
import cors from "cors"

const app = express()
app.use(express.json())
app.use(cookieParser())

const PORT = 5000

// allow your frontend origin, allow credentials for HttpOnly cookie
app.use(cors({
    origin: "http://localhost:3000", // 前端 origin
    credentials: true,
}))

// === demo "DB" ===
// 用 memory 儲存 demo users 與 refresh tokens；生產務必改成 DB
const users = [
  { id: 1, email: 'vivi@example.com', passwordHash: bcrypt.hashSync('password123', 8), name: 'Vivi' }
];
let refreshTokenStore = []; // { token, userId, expiresAt }

const ACCESS_TOKEN_SECRET = 'replace_with_strong_random_secret_access';
const REFRESH_TOKEN_SECRET = 'replace_with_strong_random_secret_refresh';

// token 時效
const ACCESS_TOKEN_TTL = '15m';   // access token 15 分鐘
const REFRESH_TOKEN_TTL = '7d';   // refresh token 7 天

// utility
function createAccessToken(payload) {
  return jwt.sign(payload, ACCESS_TOKEN_SECRET, { expiresIn: ACCESS_TOKEN_TTL });
}
function createRefreshToken(payload) {
  return jwt.sign(payload, REFRESH_TOKEN_SECRET, { expiresIn: REFRESH_TOKEN_TTL });
}

// === routes ===
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const user = users.find(u => u.email === email);
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ message: 'Invalid credentials' });

  const accessToken = createAccessToken({ userId: user.id });
  const refreshToken = createRefreshToken({ userId: user.id });

  // 儲存 refresh token（server side store / DB）
  refreshTokenStore.push({ token: refreshToken, userId: user.id, expiresAt: Date.now() + 7 * 24 * 3600 * 1000 });

  // set HttpOnly cookie for refresh token
  res.cookie('refreshToken', refreshToken, {
    httpOnly: true,
    secure: false, // production: true (requires https)
    sameSite: 'lax',
    path: '/auth/refresh',
    maxAge: 7 * 24 * 3600 * 1000,
  });

  res.json({
    accessToken,
    user: { id: user.id, email: user.email, name: user.name }
  });
});

app.post('/auth/refresh', (req, res) => {
  // refresh token 來自 HttpOnly cookie
  const token = req.cookies.refreshToken;
  if (!token) return res.status(401).json({ message: 'No refresh token' });

  // 檢查在儲存器（是否已 logout 或被撤銷）
  const stored = refreshTokenStore.find(r => r.token === token);
  if (!stored) return res.status(401).json({ message: 'Invalid refresh token' });

  try {
    const payload = jwt.verify(token, REFRESH_TOKEN_SECRET);
    const accessToken = createAccessToken({ userId: payload.userId });
    // （可選）發新的 refresh token（rotation）
    res.json({ accessToken });
  } catch (err) {
    return res.status(401).json({ message: 'Invalid token' });
  }
});

app.post('/auth/logout', (req, res) => {
  const token = req.cookies.refreshToken;
  if (token) {
    // remove from store
    refreshTokenStore = refreshTokenStore.filter(r => r.token !== token);
    // clear cookie
    res.clearCookie('refreshToken', { path: '/auth/refresh' });
  }
  res.json({ ok: true });
});

// middleware: requireAuth (檢查 access token)
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: 'No auth header' });

  const parts = authHeader.split(' ');
  if (parts.length !== 2) return res.status(401).json({ message: 'Bad auth header' });

  const token = parts[1];
  try {
    const payload = jwt.verify(token, ACCESS_TOKEN_SECRET);
    req.user = { id: payload.userId };
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid/expired token' });
  }
}

// sample protected route
app.get('/api/me', requireAuth, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ message: 'User not found' });
  res.json({ id: user.id, email: user.email, name: user.name });
});

// dev only: endpoint to revoke all refresh tokens (demo)
app.post('/auth/revoke-all', (req, res) => {
  refreshTokenStore = [];
  res.json({ ok: true });
});



app.listen(PORT, () => console.log('Server running on http://localhost:' + PORT));