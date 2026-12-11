const crypto = require('crypto');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Ensure the session has a CSRF token and expose it to EJS templates via res.locals.csrfToken.
 */
function attachCsrfToken(req, res, next) {
  if (!req.session) {
    return next(new Error('Session middleware must be mounted before CSRF middleware'));
  }
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.locals.csrfToken = req.session.csrfToken;
  return next();
}

/**
 * Verify CSRF token on state-changing requests using constant-time comparison.
 */
function verifyCsrfToken(req, res, next) {
  if (SAFE_METHODS.has(req.method)) {
    return next();
  }

  const expected = req.session && req.session.csrfToken;
  const provided =
    (req.body && typeof req.body._csrf === 'string' && req.body._csrf) ||
    (typeof req.headers['x-csrf-token'] === 'string' && req.headers['x-csrf-token']) ||
    '';

  if (!expected || !provided) {
    if (req.originalUrl.startsWith('/api/')) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
    }
    return res.status(403).render('error', {
      title: 'Forbidden',
      status: 403,
      message: 'Invalid or missing CSRF token.',
    });
  }

  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(provided, 'utf8');

  if (
    expectedBuf.length !== providedBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, providedBuf)
  ) {
    if (req.originalUrl.startsWith('/api/')) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
    }
    return res.status(403).render('error', {
      title: 'Forbidden',
      status: 403,
      message: 'Invalid or missing CSRF token.',
    });
  }

  return next();
}

module.exports = {
  attachCsrfToken,
  verifyCsrfToken,
};
