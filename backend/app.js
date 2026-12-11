const path = require('path');
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo');

const { securityHeaders, nosqlGuard } = require('./middleware/security');
const { attachCsrfToken, verifyCsrfToken } = require('./middleware/csrf');
const { loadCurrentUser } = require('./middleware/auth');

const authRoutes = require('./routes/auth');
const documentRoutes = require('./routes/documents');
const auditRoutes = require('./routes/audit');
const dashboardRoutes = require('./routes/dashboard');
const apiRoutes = require('./routes/api');

function createApp({ mongoUri, sessionSecret }) {
  if (!mongoUri) {
    throw new Error('createApp requires mongoUri');
  }
  if (!sessionSecret) {
    throw new Error('createApp requires sessionSecret');
  }

  const app = express();
  const isProd = process.env.NODE_ENV === 'production';

  // Trust reverse proxy (Render/Railway) for secure cookies and client IP
  app.set('trust proxy', 1);
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '../frontend/views'));

  app.use(securityHeaders);
  app.use(express.urlencoded({ extended: false, limit: '100kb' }));
  app.use(express.json({ limit: '100kb' }));
  app.use(nosqlGuard);

  app.use(
    session({
      name: 'ledgerlock.sid',
      secret: sessionSecret,
      resave: false,
      saveUninitialized: false,
      store: MongoStore.create({
        mongoUrl: mongoUri,
        ttl: 60 * 60 * 8, // 8 hours
      }),
      cookie: {
        httpOnly: true,
        sameSite: 'strict',
        secure: isProd,
        maxAge: 1000 * 60 * 60 * 8,
      },
    })
  );

  app.use(attachCsrfToken);
  app.use(loadCurrentUser);

  // Multipart upload verifies CSRF right after multer parses req.body._csrf
  app.use((req, res, next) => {
    if (
      req.method === 'POST' &&
      (req.path === '/documents/upload' || req.path === '/api/documents/upload')
    ) {
      return next();
    }
    return verifyCsrfToken(req, res, next);
  });

  app.get('/health', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  app.get('/', (req, res) => {
    if (req.user) {
      return res.redirect('/dashboard');
    }
    return res.render('landing', { title: 'Your Documents. Your Control. Your Trust.' });
  });

  app.use('/', authRoutes);
  app.use('/', dashboardRoutes);
  app.use('/documents', documentRoutes);
  app.use('/', auditRoutes);
  app.use('/api', apiRoutes);

  // 404 fallback
  app.use((req, res) => {
    res.status(404).render('error', {
      title: 'Not Found',
      status: 404,
      message: 'The requested page or resource was not found.',
    });
  });

  // Global error handler (no stack traces leaked to client)
  app.use((err, _req, res, _next) => {
    if (!isProd && process.env.NODE_ENV !== 'test') {
      console.error(err);
    }
    const status = err.status || 500;
    res.status(status).render('error', {
      title: 'Error',
      status,
      message: status >= 500 ? 'An unexpected server error occurred.' : err.message,
    });
  });

  return app;
}

module.exports = { createApp };
