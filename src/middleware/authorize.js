const mongoose = require('mongoose');
const User = require('../models/User');
const Document = require('../models/Document');
const Grant = require('../models/Grant');
const { logAudit } = require('../services/auditLogger');

/**
 * Central authorisation function (G1, G2, G3, G4).
 * Deny by default. Re-reads User, Document, and Grant fresh from MongoDB on every call.
 *
 * @param {string} userId
 * @param {string} docId
 * @param {'view'|'download'|'owner'} requiredLevel
 * @returns {Promise<{allowed: boolean, status: number, doc?: object, user?: object, grant?: object, accessType?: string, reason?: string}>}
 */
async function authorize(userId, docId, requiredLevel) {
  if (!userId || !mongoose.Types.ObjectId.isValid(userId)) {
    return { allowed: false, status: 401, reason: 'unauthenticated' };
  }

  // Invalid ObjectId returns 404 so attackers cannot probe ID formats
  if (!docId || !mongoose.Types.ObjectId.isValid(docId)) {
    return { allowed: false, status: 404, reason: 'invalid_doc_id' };
  }

  const [user, doc] = await Promise.all([
    User.findById(userId).select('_id email role').lean(),
    Document.findById(docId).lean(),
  ]);

  if (!user) {
    return { allowed: false, status: 401, reason: 'user_not_found' };
  }

  // G1: Return 404 when document does not exist
  if (!doc) {
    return { allowed: false, status: 404, reason: 'document_not_found' };
  }

  // G4: Owner or admin has full access
  const isOwner = doc.ownerId.toString() === user._id.toString();
  const isAdmin = user.role === 'admin';
  if (isOwner || isAdmin) {
    return {
      allowed: true,
      status: 200,
      doc,
      user,
      accessType: isOwner ? 'owner' : 'admin',
    };
  }

  // G2: Always re-read the grant from MongoDB (never cache)
  const grant = await Grant.findOne({
    documentId: doc._id,
    userId: user._id,
  }).lean();

  // G1 & G2: No grant, revoked grant, or expired grant -> 404 (do not leak existence)
  if (!grant) {
    return { allowed: false, status: 404, doc, reason: 'no_grant' };
  }
  if (grant.revokedAt !== null && grant.revokedAt !== undefined) {
    return { allowed: false, status: 404, doc, reason: 'grant_revoked' };
  }
  if (grant.expiresAt && new Date(grant.expiresAt) <= new Date()) {
    return { allowed: false, status: 404, doc, reason: 'grant_expired' };
  }

  // G4: Owner-only actions (share, revoke, delete, audit) are blocked even with a valid grant
  if (requiredLevel === 'owner') {
    return { allowed: false, status: 403, doc, grant, reason: 'owner_required' };
  }

  // G3: 'download' requires a 'download' grant; 'view' allows 'view' or 'download'
  if (requiredLevel === 'download' && grant.level !== 'download') {
    return { allowed: false, status: 403, doc, grant, reason: 'insufficient_level' };
  }

  if (requiredLevel === 'view' || (requiredLevel === 'download' && grant.level === 'download')) {
    return {
      allowed: true,
      status: 200,
      doc,
      user,
      grant,
      accessType: 'grant',
    };
  }

  // Deny by default for any unknown requiredLevel
  return { allowed: false, status: 403, doc, reason: 'denied_by_default' };
}

/**
 * Express middleware wrapper around authorize(userId, docId, requiredLevel).
 * Logs an 'access_denied' audit entry on denial and attaches req.authz on success.
 */
function requireDocumentAccess(requiredLevel) {
  return async (req, res, next) => {
    try {
      const userId = req.user ? req.user.id : null;
      const docId = req.params.id;
      const result = await authorize(userId, docId, requiredLevel);

      if (!result.allowed) {
        const validDocId = mongoose.Types.ObjectId.isValid(docId) ? docId : null;
        await logAudit({
          actorId: userId,
          action: 'access_denied',
          documentId: validDocId,
          outcome: 'denied',
          ip: req.ip,
        });

        const message =
          result.status === 404
            ? 'Document not found.'
            : 'You do not have permission to perform this action.';

        if (
          req.originalUrl.startsWith('/api/') ||
          (req.headers.accept && req.headers.accept.includes('application/json'))
        ) {
          return res.status(result.status).json({ error: message });
        }
        return res.status(result.status).render('error', {
          title: result.status === 404 ? 'Not Found' : 'Forbidden',
          status: result.status,
          message,
        });
      }

      req.authz = result;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

module.exports = {
  authorize,
  requireDocumentAccess,
};
