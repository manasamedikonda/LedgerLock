const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const { body, validationResult } = require('express-validator');
const User = require('../models/User');
const { authLimiter } = require('../middleware/security');
const { requireAuth } = require('../middleware/auth');
const { logAudit } = require('../services/auditLogger');

const router = express.Router();
const BCRYPT_COST = 12;
// Pre-computed dummy hash for constant-time login failure when email does not exist
const DUMMY_HASH = '$2b$12$C6UzMDM.H6dfI/f/IKcEeO6v7kS0n5h8p8m9k4o8t8g5W2w6k5G6K';

/**
 * Regenerate the session ID on login/signup to prevent session fixation,
 * then set userId and rotate the CSRF token.
 */
function establishSession(req, userId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      req.session.userId = userId;
      req.session.csrfToken = crypto.randomBytes(32).toString('hex');
      req.session.save((saveErr) => {
        if (saveErr) return reject(saveErr);
        return resolve();
      });
    });
  });
}

router.get('/signup', (req, res) => {
  if (req.user) return res.redirect('/dashboard');
  return res.render('signup', { title: 'Sign Up', error: null });
});

router.post(
  '/signup',
  authLimiter,
  [
    body('name').optional({ values: 'falsy' }).isString().trim().isLength({ min: 1, max: 80 }),
    body('email').isEmail().withMessage('Valid email is required.').normalizeEmail(),
    body('password')
      .isString()
      .isLength({ min: 8, max: 128 })
      .withMessage('Password must be between 8 and 128 characters.'),
    body('confirmPassword').custom((val, { req }) => {
      if (val !== undefined && val !== req.body.password) {
        throw new Error('Passwords do not match.');
      }
      return true;
    }),
  ],
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).render('signup', {
          title: 'Sign Up',
          error: errors.array()[0].msg,
        });
      }

      const { email, password } = req.body;
      const name = (req.body.name && req.body.name.trim()) || email.split('@')[0];
      const existing = await User.findOne({ email }).select('_id').lean();
      if (existing) {
        return res.status(400).render('signup', {
          title: 'Sign Up',
          error: 'An account with that email already exists.',
        });
      }

      const passwordHash = await bcrypt.hash(password, BCRYPT_COST);

      // Security: Never accept role from req.body; always default to 'user'
      const user = await User.create({
        name,
        email,
        passwordHash,
        role: 'user',
      });

      await establishSession(req, user._id.toString());
      return res.redirect('/dashboard');
    } catch (err) {
      return next(err);
    }
  }
);

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/dashboard');
  return res.render('login', { title: 'Log In', error: null });
});

router.post(
  '/login',
  authLimiter,
  [
    body('email').isEmail().withMessage('Valid email is required.').normalizeEmail(),
    body('password').isString().notEmpty().withMessage('Password is required.'),
  ],
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).render('login', {
          title: 'Log In',
          error: errors.array()[0].msg,
        });
      }

      const { email, password } = req.body;
      const user = await User.findOne({ email }).lean();

      const hashToCheck = user ? user.passwordHash : DUMMY_HASH;
      const match = await bcrypt.compare(password, hashToCheck);

      if (!user || !match) {
        await logAudit({
          actorId: user ? user._id : null,
          action: 'login_failed',
          documentId: null,
          outcome: 'failure',
          ip: req.ip,
        });
        return res.status(401).render('login', {
          title: 'Log In',
          error: 'Invalid email or password.',
        });
      }

      await establishSession(req, user._id.toString());
      await logAudit({
        actorId: user._id,
        action: 'login',
        documentId: null,
        outcome: 'success',
        ip: req.ip,
      });

      return res.redirect('/dashboard');
    } catch (err) {
      return next(err);
    }
  }
);

router.post('/logout', requireAuth, async (req, res, next) => {
  try {
    await logAudit({
      actorId: req.user.id,
      action: 'logout',
      documentId: null,
      outcome: 'success',
      ip: req.ip,
    });

    req.session.destroy((err) => {
      if (err) return next(err);
      res.clearCookie('ledgerlock.sid');
      return res.redirect('/login');
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
