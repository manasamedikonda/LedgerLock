const User = require('../models/User');

/**
 * Populate res.locals.currentUser if a session exists.
 */
async function loadCurrentUser(req, res, next) {
  res.locals.currentUser = null;
  if (!req.session || !req.session.userId) {
    return next();
  }

  try {
    const user = await User.findById(req.session.userId).select('_id name email role createdAt').lean();
    if (!user) {
      // Session points to a deleted user: clear it
      req.session.userId = null;
      return next();
    }
    req.user = {
      id: user._id.toString(),
      name: user.name || user.email.split('@')[0],
      email: user.email,
      role: user.role,
      createdAt: user.createdAt,
    };
    res.locals.currentUser = req.user;
    return next();
  } catch (err) {
    return next(err);
  }
}

/**
 * Require an authenticated server-side session.
 */
function requireAuth(req, res, next) {
  if (!req.user) {
    if (
      req.originalUrl.startsWith('/api/') ||
      (req.headers.accept && req.headers.accept.includes('application/json'))
    ) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    return res.redirect('/login');
  }
  return next();
}

module.exports = {
  loadCurrentUser,
  requireAuth,
};
