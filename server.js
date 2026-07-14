// server.php -> server.js
// Secure Login System
// Features implemented per spec:
//   1. User registration and login using hashed passwords (bcrypt)
//   2. Input validation + protection from SQL injection (parameterized queries)
//   3. Session management with logout
//   4. Optional Two-Factor Authentication (TOTP, e.g. Google Authenticator)

require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');

const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = 12;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes

// ---------- Core middleware ----------
app.set('view engine', 'ejs');
app.set('views', __dirname + '/views');
app.use(express.urlencoded({ extended: false }));
app.use(express.static(__dirname + '/public'));
app.use(helmet());

app.use(
  session({
    name: 'sid',
    secret: process.env.SESSION_SECRET || 'dev_only_secret_change_me',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true, // not readable by client-side JS -> mitigates XSS token theft
      sameSite: 'lax', // mitigates CSRF on cookie-based sessions
      secure: process.env.NODE_ENV === 'production', // HTTPS-only cookie in prod
      maxAge: 1000 * 60 * 60 * 2, // 2 hours
    },
  })
);

// Slow down brute-force attempts against auth endpoints specifically
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many attempts from this device. Please try again later.',
});

// ---------- Helpers ----------
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  next();
}

function requireNoAuth(req, res, next) {
  if (req.session.userId) return res.redirect('/dashboard');
  next();
}

function getUserByEmail(email) {
  // Parameterized query - the ? placeholder means `email` is always
  // treated as data, never as part of the SQL statement itself.
  return db.prepare('SELECT * FROM users WHERE email = ?').get(email);
}

function getUserById(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}

// ---------- Routes ----------
app.get('/', (req, res) => res.redirect(req.session.userId ? '/dashboard' : '/login'));

// --- Registration ---
app.get('/register', requireNoAuth, (req, res) => {
  res.render('register', { errors: [], email: '' });
});

app.post(
  '/register',
  requireNoAuth,
  authLimiter,
  [
    body('email')
      .trim()
      .isEmail()
      .withMessage('Enter a valid email address.')
      .normalizeEmail(),
    body('password')
      .isLength({ min: 10 })
      .withMessage('Password must be at least 10 characters.')
      .matches(/[a-z]/)
      .withMessage('Password needs a lowercase letter.')
      .matches(/[A-Z]/)
      .withMessage('Password needs an uppercase letter.')
      .matches(/[0-9]/)
      .withMessage('Password needs a number.'),
    body('confirmPassword').custom((value, { req }) => {
      if (value !== req.body.password) {
        throw new Error('Passwords do not match.');
      }
      return true;
    }),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    const email = (req.body.email || '').trim();

    if (!errors.isEmpty()) {
      return res.status(400).render('register', {
        errors: errors.array().map((e) => e.msg),
        email,
      });
    }

    try {
      if (getUserByEmail(email)) {
        return res.status(400).render('register', {
          errors: ['An account with that email already exists.'],
          email,
        });
      }

      const passwordHash = await bcrypt.hash(req.body.password, SALT_ROUNDS);

      db.prepare(
        'INSERT INTO users (email, password_hash) VALUES (?, ?)'
      ).run(email, passwordHash);

      res.redirect('/login?registered=1');
    } catch (err) {
      console.error('Registration error:', err);
      res.status(500).render('register', {
        errors: ['Something went wrong. Please try again.'],
        email,
      });
    }
  }
);

// --- Login ---
app.get('/login', requireNoAuth, (req, res) => {
  res.render('login', {
    errors: [],
    email: '',
    registered: req.query.registered === '1',
  });
});

app.post(
  '/login',
  requireNoAuth,
  authLimiter,
  [
    body('email').trim().isEmail().withMessage('Enter a valid email address.').normalizeEmail(),
    body('password').notEmpty().withMessage('Password is required.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    const email = (req.body.email || '').trim();
    const genericError = 'Invalid email or password.';

    if (!errors.isEmpty()) {
      return res.status(400).render('login', { errors: [genericError], email, registered: false });
    }

    try {
      const user = getUserByEmail(email);

      if (!user) {
        // Same generic message as a bad password, so an attacker can't
        // use this endpoint to discover which emails are registered.
        return res.status(400).render('login', { errors: [genericError], email, registered: false });
      }

      if (user.locked_until && user.locked_until > Date.now()) {
        const minutesLeft = Math.ceil((user.locked_until - Date.now()) / 60000);
        return res.status(423).render('login', {
          errors: [`Account temporarily locked. Try again in ${minutesLeft} minute(s).`],
          email,
          registered: false,
        });
      }

      const passwordMatches = await bcrypt.compare(req.body.password, user.password_hash);

      if (!passwordMatches) {
        const attempts = user.failed_attempts + 1;
        if (attempts >= MAX_FAILED_ATTEMPTS) {
          db.prepare('UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?').run(
            Date.now() + LOCKOUT_MS,
            user.id
          );
          return res.status(423).render('login', {
            errors: ['Too many failed attempts. Account locked for 15 minutes.'],
            email,
            registered: false,
          });
        }
        db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(attempts, user.id);
        return res.status(400).render('login', { errors: [genericError], email, registered: false });
      }

      // Successful password check - reset lockout counters
      db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(user.id);

      if (user.totp_enabled) {
        // Don't fully authenticate yet - stash a pending id and require
        // the 2FA code before the real session is granted.
        req.session.pendingUserId = user.id;
        return res.redirect('/login/2fa');
      }

      req.session.regenerate((err) => {
        if (err) {
          console.error(err);
          return res.status(500).render('login', { errors: ['Login failed.'], email, registered: false });
        }
        req.session.userId = user.id;
        res.redirect('/dashboard');
      });
    } catch (err) {
      console.error('Login error:', err);
      res.status(500).render('login', { errors: ['Something went wrong. Please try again.'], email, registered: false });
    }
  }
);

// --- Login step 2: TOTP verification ---
app.get('/login/2fa', authLimiter, (req, res) => {
  if (!req.session.pendingUserId) return res.redirect('/login');
  res.render('login-2fa', { errors: [] });
});

app.post(
  '/login/2fa',
  authLimiter,
  [body('token').trim().isLength({ min: 6, max: 6 }).isNumeric().withMessage('Enter the 6-digit code.')],
  (req, res) => {
    if (!req.session.pendingUserId) return res.redirect('/login');

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('login-2fa', { errors: errors.array().map((e) => e.msg) });
    }

    const user = getUserById(req.session.pendingUserId);
    if (!user) return res.redirect('/login');

    const verified = speakeasy.totp.verify({
      secret: user.totp_secret,
      encoding: 'base32',
      token: req.body.token,
      window: 1, // allow 1 step of clock drift (~30s)
    });

    if (!verified) {
      return res.status(400).render('login-2fa', { errors: ['Invalid or expired code.'] });
    }

    const pendingId = req.session.pendingUserId;
    req.session.regenerate((err) => {
      if (err) {
        console.error(err);
        return res.status(500).render('login-2fa', { errors: ['Login failed.'] });
      }
      req.session.userId = pendingId;
      res.redirect('/dashboard');
    });
  }
);

// --- Dashboard (protected) ---
app.get('/dashboard', requireAuth, (req, res) => {
  const user = getUserById(req.session.userId);
  res.render('dashboard', { user });
});

// --- 2FA setup (protected) ---
app.get('/2fa/setup', requireAuth, async (req, res) => {
  const user = getUserById(req.session.userId);
  if (user.totp_enabled) return res.redirect('/dashboard');

  const secret = speakeasy.generateSecret({
    name: `SecureLoginApp (${user.email})`,
  });
  req.session.pendingTotpSecret = secret.base32;

  const qrDataUrl = await qrcode.toDataURL(secret.otpauth_url);
  res.render('2fa-setup', { qrDataUrl, secret: secret.base32, errors: [] });
});

app.post(
  '/2fa/setup',
  requireAuth,
  [body('token').trim().isLength({ min: 6, max: 6 }).isNumeric().withMessage('Enter the 6-digit code.')],
  async (req, res) => {
    const user = getUserById(req.session.userId);
    const pendingSecret = req.session.pendingTotpSecret;

    if (!pendingSecret) return res.redirect('/2fa/setup');

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      const qrDataUrl = await qrcode.toDataURL(
        speakeasy.otpauthURL({ secret: pendingSecret, label: user.email, encoding: 'base32' })
      );
      return res.status(400).render('2fa-setup', {
        qrDataUrl,
        secret: pendingSecret,
        errors: errors.array().map((e) => e.msg),
      });
    }

    const verified = speakeasy.totp.verify({
      secret: pendingSecret,
      encoding: 'base32',
      token: req.body.token,
      window: 1,
    });

    if (!verified) {
      const qrDataUrl = await qrcode.toDataURL(
        speakeasy.otpauthURL({ secret: pendingSecret, label: user.email, encoding: 'base32' })
      );
      return res.status(400).render('2fa-setup', {
        qrDataUrl,
        secret: pendingSecret,
        errors: ['That code did not match. Scan the QR code again and retry.'],
      });
    }

    db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?').run(
      pendingSecret,
      user.id
    );
    delete req.session.pendingTotpSecret;

    res.redirect('/dashboard');
  }
);

app.post('/2fa/disable', requireAuth, (req, res) => {
  db.prepare('UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?').run(
    req.session.userId
  );
  res.redirect('/dashboard');
});

// --- Logout ---
app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('sid');
    res.redirect('/login');
  });
});

// ---------- 404 ----------
app.use((req, res) => {
  res.status(404).render('404');
});

app.listen(PORT, () => {
  console.log(`Secure Login System running at http://localhost:${PORT}`);
});
