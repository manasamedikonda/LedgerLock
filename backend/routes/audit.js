const express = require('express');
const User = require('../models/User');
const { getAuditLogModel } = require('../models/AuditLog');
const { requireAuth } = require('../middleware/auth');
const { requireDocumentAccess } = require('../middleware/authorize');
const { verifyChain } = require('../services/auditLogger');

const router = express.Router();

/**
 * Helper to resolve actorId -> email map without cross-connection populate issues.
 */
async function attachActorEmails(entries) {
  const actorIds = [
    ...new Set(entries.filter((e) => e.actorId).map((e) => String(e.actorId))),
  ];
  const users = actorIds.length
    ? await User.find({ _id: { $in: actorIds } }).select('_id email').lean()
    : [];
  const emailMap = new Map(users.map((u) => [String(u._id), u.email]));

  return entries.map((e) => ({
    ...e,
    actorEmail: e.actorId ? emailMap.get(String(e.actorId)) || String(e.actorId) : 'anonymous',
  }));
}

// Verify the entire hash chain and report the first broken link
router.get('/audit/verify', requireAuth, async (req, res, next) => {
  try {
    const result = await verifyChain();
    if (req.headers.accept && req.headers.accept.includes('text/html')) {
      return res.status(result.valid ? 200 : 409).render('audit-verify', {
        title: 'Audit Integrity Verification',
        result,
      });
    }
    return res.status(result.valid ? 200 : 409).json(result);
  } catch (err) {
    return next(err);
  }
});

// View full audit trail for a document (owner or admin only)
router.get(
  '/documents/:id/audit',
  requireAuth,
  requireDocumentAccess('owner'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const AuditLog = getAuditLogModel();
      const rawEntries = await AuditLog.find({ documentId: doc._id })
        .sort({ seq: -1 })
        .lean();

      const entries = await attachActorEmails(rawEntries);

      return res.render('audit-log', {
        title: `Audit Trail: ${doc.filename}`,
        doc,
        entries,
      });
    } catch (err) {
      return next(err);
    }
  }
);

// Per-document Access Report (view/download timeline + chain integrity badge)
router.get(
  '/documents/:id/report',
  requireAuth,
  requireDocumentAccess('owner'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const AuditLog = getAuditLogModel();

      const [rawEvents, chainStatus] = await Promise.all([
        AuditLog.find({
          documentId: doc._id,
          action: { $in: ['view', 'download'] },
          outcome: 'success',
        })
          .sort({ seq: -1 })
          .lean(),
        verifyChain(),
      ]);

      const events = await attachActorEmails(rawEvents);

      return res.render('access-report', {
        title: `Access Report: ${doc.filename}`,
        doc,
        events,
        chainStatus,
      });
    } catch (err) {
      return next(err);
    }
  }
);

module.exports = router;
