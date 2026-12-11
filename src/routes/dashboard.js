const express = require('express');
const User = require('../models/User');
const Document = require('../models/Document');
const Grant = require('../models/Grant');
const { getAuditLogModel } = require('../models/AuditLog');
const { requireAuth } = require('../middleware/auth');
const { verifyChain } = require('../services/auditLogger');

const router = express.Router();

// User Dashboard
router.get('/dashboard', requireAuth, async (req, res, next) => {
  try {
    const now = new Date();
    const AuditLog = getAuditLogModel();

    const ownedDocs = await Document.find({ ownerId: req.user.id })
      .sort({ createdAt: -1 })
      .lean();
    const ownedDocIds = ownedDocs.map((d) => d._id);

    const [activeSharedByMe, sharedWithMeCount, deniedCount, recentEvents] = await Promise.all([
      ownedDocIds.length
        ? Grant.countDocuments({
            documentId: { $in: ownedDocIds },
            revokedAt: null,
            $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
          })
        : 0,
      Grant.countDocuments({
        userId: req.user.id,
        revokedAt: null,
        $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
      }),
      ownedDocIds.length
        ? AuditLog.countDocuments({
            documentId: { $in: ownedDocIds },
            action: 'access_denied',
            outcome: 'denied',
          })
        : 0,
      AuditLog.find({
        $or: [{ actorId: req.user.id }, { documentId: { $in: ownedDocIds } }],
      })
        .sort({ seq: -1 })
        .limit(10)
        .lean(),
    ]);

    return res.render('dashboard', {
      title: 'Dashboard',
      stats: {
        ownedCount: ownedDocs.length,
        sharedByMeCount: activeSharedByMe,
        sharedWithMeCount,
        deniedCount,
      },
      recentDocs: ownedDocs.slice(0, 5),
      recentEvents,
    });
  } catch (err) {
    return next(err);
  }
});

// User Profile
router.get('/profile', requireAuth, (req, res) => {
  return res.render('profile', {
    title: 'My Profile',
    user: req.user,
  });
});

// Admin Dashboard (strictly gated to ADMIN role)
router.get('/admin', requireAuth, async (req, res, next) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).render('error', {
        title: 'Forbidden',
        status: 403,
        message: 'Administrator privileges are required to view this page.',
      });
    }

    const AuditLog = getAuditLogModel();
    const [totalUsers, totalDocs, activeGrants, rawLogs, chainStatus] = await Promise.all([
      User.countDocuments({}),
      Document.countDocuments({}),
      Grant.countDocuments({
        revokedAt: null,
        $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }],
      }),
      AuditLog.find({}).sort({ seq: -1 }).limit(30).lean(),
      verifyChain(),
    ]);

    const actorIds = [...new Set(rawLogs.filter((l) => l.actorId).map((l) => String(l.actorId)))];
    const users = actorIds.length
      ? await User.find({ _id: { $in: actorIds } }).select('_id email').lean()
      : [];
    const emailMap = new Map(users.map((u) => [String(u._id), u.email]));

    const logs = rawLogs.map((l) => ({
      ...l,
      actorEmail: l.actorId ? emailMap.get(String(l.actorId)) || String(l.actorId) : 'anonymous',
    }));

    return res.render('admin', {
      title: 'Admin Dashboard',
      stats: { totalUsers, totalDocs, activeGrants },
      chainStatus,
      logs,
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
