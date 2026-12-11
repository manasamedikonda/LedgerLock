const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const sanitize = require('mongo-sanitize');

/**
 * Helmet security headers with strict Content Security Policy.
 */
const securityHeaders = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      objectSrc: ["'none'"],
      frameSrc: ["'self'"],
      frameAncestors: ["'self'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
    },
  },
  referrerPolicy: { policy: 'no-referrer' },
});

/**
 * Recursively check if an object contains MongoDB operator keys ($...) or dot-notation keys.
 */
function hasDangerousKey(value) {
  if (Array.isArray(value)) {
    return value.some(hasDangerousKey);
  }
  if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) {
      if (key.startsWith('$') || key.includes('.')) {
        return true;
      }
      if (hasDangerousKey(value[key])) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Reject object-valued query fields (e.g. ?email[$ne]=x) and strip Mongo operators
 * using mongo-sanitize across query, params, and body.
 */
function nosqlGuard(req, res, next) {
  // Reject any object-valued or array-valued query parameter
  if (req.query && typeof req.query === 'object') {
    for (const [key, val] of Object.entries(req.query)) {
      if (key.startsWith('$') || key.includes('.') || (typeof val === 'object' && val !== null)) {
        return res.status(400).send('Invalid query parameter');
      }
    }
  }

  if (hasDangerousKey(req.body) || hasDangerousKey(req.params)) {
    return res.status(400).send('Invalid request payload');
  }

  if (req.body) req.body = sanitize(req.body);
  if (req.query) req.query = sanitize(req.query);
  if (req.params) req.params = sanitize(req.params);

  return next();
}

/**
 * Strict rate limiter for login and signup endpoints to mitigate brute-force attacks.
 */
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: process.env.NODE_ENV === 'test' ? 200 : 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many authentication attempts. Please try again later.',
});

module.exports = {
  securityHeaders,
  nosqlGuard,
  authLimiter,
};
