const path = require('path');
const express = require('express');
const multer = require('multer');
const mongoose = require('mongoose');
const { body, validationResult } = require('express-validator');

const Document = require('../models/Document');
const Grant = require('../models/Grant');
const User = require('../models/User');
const { getAuditLogModel } = require('../models/AuditLog');
const { getGridFSBucket } = require('../config/db');
const { requireAuth } = require('../middleware/auth');
const { authorize, requireDocumentAccess } = require('../middleware/authorize');
const { verifyCsrfToken } = require('../middleware/csrf');
const { logAudit, verifyChain } = require('../services/auditLogger');
const { validateFileSignature } = require('../utils/fileValidation');

const router = express.Router();

const MAX_FILE_SIZE = Number(process.env.MAX_FILE_SIZE_BYTES) || 5 * 1024 * 1024;
const ALLOWED_MIMES = new Set([
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'text/plain',
  'image/png',
  'image/jpeg',
  'image/webp',
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE },
  fileFilter: (_req, file, cb) => {
    if (!ALLOWED_MIMES.has(file.mimetype)) {
      const err = new Error('Unsupported file type.');
      err.status = 400;
      return cb(err);
    }
    return cb(null, true);
  },
});

function sanitizeFilename(rawName) {
  const base = path.basename(rawName || 'document');
  return base.replace(/[^a-zA-Z0-9._-]/g, '_') || 'document';
}

function setNoCacheHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

function handleApiUpload(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (err) {
      return res.status(err.status || 400).json({ error: err.message || 'File upload failed.' });
    }
    return next();
  });
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

router.get('/health', (_req, res) => {
  res.status(200).json({ status: 'ok' });
});

// Search registered users by email (authenticated, never leaks passwordHash)
router.get('/users/search', requireAuth, async (req, res, next) => {
  try {
    const emailQuery = typeof req.query.email === 'string' ? req.query.email.trim() : '';
    if (!emailQuery) {
      return res.json({ users: [] });
    }
    const users = await User.find({
      email: { $regex: escapeRegex(emailQuery), $options: 'i' },
      _id: { $ne: req.user.id },
    })
      .select('_id name email')
      .limit(10)
      .lean();

    return res.json({ users });
  } catch (err) {
    return next(err);
  }
});

// List owned documents (JSON, paginated)
router.get('/documents', requireAuth, async (req, res, next) => {
  try {
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const limit = Math.min(50, Math.max(1, parseInt(req.query.limit, 10) || 20));
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';

    const filter = { ownerId: req.user.id };
    if (q) filter.filename = { $regex: escapeRegex(q), $options: 'i' };

    const [documents, total] = await Promise.all([
      Document.find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .lean(),
      Document.countDocuments(filter),
    ]);

    return res.json({ documents, page, limit, total });
  } catch (err) {
    return next(err);
  }
});

// List documents shared with current user (JSON, active grants only)
router.get('/documents/shared-with-me', requireAuth, async (req, res, next) => {
  try {
    const now = new Date();
    const grants = await Grant.find({
      userId: req.user.id,
      revokedAt: null,
      $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
    })
      .populate('documentId')
      .populate('grantedBy', 'name email')
      .sort({ createdAt: -1 })
      .lean();

    const shares = grants.filter((g) => g.documentId !== null);
    return res.json({ shares });
  } catch (err) {
    return next(err);
  }
});

// Upload document (JSON API)
router.post(
  '/documents/upload',
  requireAuth,
  handleApiUpload,
  verifyCsrfToken,
  async (req, res, next) => {
    try {
      if (!req.file) {
        return res.status(400).json({ error: 'File is required.' });
      }
      if (!validateFileSignature(req.file.buffer, req.file.mimetype)) {
        return res.status(400).json({ error: 'File content does not match declared MIME type.' });
      }

      const safeName = sanitizeFilename(req.file.originalname);
      const bucket = getGridFSBucket();

      const gridFsId = await new Promise((resolve, reject) => {
        const uploadStream = bucket.openUploadStream(safeName, {
          contentType: req.file.mimetype,
          metadata: { ownerId: req.user.id },
        });
        uploadStream.on('error', reject);
        uploadStream.on('finish', () => resolve(uploadStream.id));
        uploadStream.end(req.file.buffer);
      });

      const doc = await Document.create({
        ownerId: req.user.id,
        filename: safeName,
        mime: req.file.mimetype,
        size: req.file.size,
        gridFsId,
      });

      await logAudit({
        actorId: req.user.id,
        action: 'upload',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      return res.status(201).json({ document: doc });
    } catch (err) {
      return next(err);
    }
  }
);

// Stream inline preview
router.get(
  '/documents/:id/preview',
  requireAuth,
  requireDocumentAccess('view'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const recheck = await authorize(req.user.id, doc._id.toString(), 'view');
      if (!recheck.allowed) {
        return res.status(recheck.status).json({ error: 'Access denied' });
      }

      setNoCacheHeaders(res);
      res.setHeader('Content-Type', doc.mime);
      res.setHeader('Content-Disposition', `inline; filename="${sanitizeFilename(doc.filename)}"`);

      await logAudit({
        actorId: req.user.id,
        action: 'view',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      const stream = getGridFSBucket().openDownloadStream(doc.gridFsId);
      stream.on('error', (err) => next(err));
      return stream.pipe(res);
    } catch (err) {
      return next(err);
    }
  }
);

// Stream attachment download
router.get(
  '/documents/:id/download',
  requireAuth,
  requireDocumentAccess('download'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const recheck = await authorize(req.user.id, doc._id.toString(), 'download');
      if (!recheck.allowed) {
        return res.status(recheck.status).json({ error: 'Access denied' });
      }

      setNoCacheHeaders(res);
      res.setHeader('Content-Type', doc.mime);
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="${sanitizeFilename(doc.filename)}"`
      );

      await logAudit({
        actorId: req.user.id,
        action: 'download',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      const stream = getGridFSBucket().openDownloadStream(doc.gridFsId);
      stream.on('error', (err) => next(err));
      return stream.pipe(res);
    } catch (err) {
      return next(err);
    }
  }
);

// Share document (JSON API)
router.post(
  '/documents/:id/share',
  requireAuth,
  requireDocumentAccess('owner'),
  [
    body('email').isEmail().normalizeEmail(),
    body('level').customSanitizer((v) => String(v || '').toLowerCase()).isIn(['view', 'download']),
    body('expiresAt').optional({ values: 'falsy' }).isISO8601(),
  ],
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({ error: errors.array()[0].msg });
      }

      const targetUser = await User.findOne({ email: req.body.email }).select('_id email').lean();
      if (!targetUser) {
        return res.status(404).json({ error: 'Recipient user not found.' });
      }
      if (targetUser._id.toString() === doc.ownerId.toString()) {
        return res.status(400).json({ error: 'Cannot share document with its owner.' });
      }

      const expiresAt = req.body.expiresAt ? new Date(req.body.expiresAt) : null;
      const share = await Grant.findOneAndUpdate(
        { documentId: doc._id, userId: targetUser._id },
        {
          $set: {
            level: req.body.level,
            grantedBy: req.user.id,
            expiresAt,
            revokedAt: null,
          },
          $setOnInsert: { createdAt: new Date() },
        },
        { upsert: true, new: true }
      );

      await logAudit({
        actorId: req.user.id,
        action: 'share',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      return res.status(201).json({ share });
    } catch (err) {
      return next(err);
    }
  }
);

// Update existing share permission (PATCH /api/documents/:id/share/:shareId)
router.patch(
  '/documents/:id/share/:shareId',
  requireAuth,
  requireDocumentAccess('owner'),
  [body('level').customSanitizer((v) => String(v || '').toLowerCase()).isIn(['view', 'download'])],
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      if (!mongoose.Types.ObjectId.isValid(req.params.shareId)) {
        return res.status(404).json({ error: 'Share not found.' });
      }
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({ error: errors.array()[0].msg });
      }

      const updated = await Grant.findOneAndUpdate(
        { _id: req.params.shareId, documentId: doc._id, revokedAt: null },
        { $set: { level: req.body.level } },
        { new: true }
      );
      if (!updated) {
        return res.status(404).json({ error: 'Active share not found.' });
      }

      await logAudit({
        actorId: req.user.id,
        action: 'share',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      return res.json({ share: updated });
    } catch (err) {
      return next(err);
    }
  }
);

// Immediately revoke share (DELETE /api/documents/:id/share/:shareId)
router.delete(
  '/documents/:id/share/:shareId',
  requireAuth,
  requireDocumentAccess('owner'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      if (!mongoose.Types.ObjectId.isValid(req.params.shareId)) {
        return res.status(404).json({ error: 'Share not found.' });
      }

      const revoked = await Grant.findOneAndUpdate(
        { _id: req.params.shareId, documentId: doc._id, revokedAt: null },
        { $set: { revokedAt: new Date() } },
        { new: true }
      );
      if (!revoked) {
        return res.status(404).json({ error: 'Active share not found.' });
      }

      await logAudit({
        actorId: req.user.id,
        action: 'revoke',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      return res.json({ revoked: true, shareId: revoked._id });
    } catch (err) {
      return next(err);
    }
  }
);

// Delete document (DELETE /api/documents/:id)
router.delete(
  '/documents/:id',
  requireAuth,
  requireDocumentAccess('owner'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      await getGridFSBucket().delete(doc.gridFsId);
      await Grant.deleteMany({ documentId: doc._id });
      await Document.deleteOne({ _id: doc._id });

      await logAudit({
        actorId: req.user.id,
        action: 'delete',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      return res.json({ deleted: true, documentId: doc._id });
    } catch (err) {
      return next(err);
    }
  }
);

// Document audit logs (owner or admin only)
router.get(
  '/documents/:id/audit',
  requireAuth,
  requireDocumentAccess('owner'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const AuditLog = getAuditLogModel();
      const logs = await AuditLog.find({ documentId: doc._id }).sort({ seq: -1 }).lean();
      return res.json({ logs });
    } catch (err) {
      return next(err);
    }
  }
);

// System-wide audit logs (ADMIN only)
router.get('/admin/audit', requireAuth, async (req, res, next) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Administrator privileges required.' });
    }

    const AuditLog = getAuditLogModel();
    const [logs, chainStatus] = await Promise.all([
      AuditLog.find({}).sort({ seq: -1 }).limit(100).lean(),
      verifyChain(),
    ]);

    return res.json({ logs, chainStatus });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
