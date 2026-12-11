const path = require('path');
const express = require('express');
const multer = require('multer');
const { body, validationResult } = require('express-validator');
const Document = require('../models/Document');
const Grant = require('../models/Grant');
const User = require('../models/User');
const { getAuditLogModel } = require('../models/AuditLog');
const { getGridFSBucket } = require('../config/db');
const { requireAuth } = require('../middleware/auth');
const { authorize, requireDocumentAccess } = require('../middleware/authorize');
const { verifyCsrfToken } = require('../middleware/csrf');
const { logAudit } = require('../services/auditLogger');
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
      const err = new Error('Unsupported file type. Allowed: PDF, DOC, DOCX, TXT, PNG, JPG, JPEG, WEBP.');
      err.status = 400;
      return cb(err);
    }
    return cb(null, true);
  },
});

function sanitizeFilename(rawName) {
  const base = path.basename(rawName || 'document');
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_');
  return cleaned || 'document';
}

function setNoCacheHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

/**
 * Wrapper to handle multer errors cleanly with HTTP 400.
 */
function handleUpload(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (err) {
      const status = err.code === 'LIMIT_FILE_SIZE' ? 400 : err.status || 400;
      return res.status(status).render('error', {
        title: 'Upload Error',
        status,
        message: err.message || 'File upload failed.',
      });
    }
    return next();
  });
}

// Dedicated Upload Document page
router.get('/upload', requireAuth, (req, res) => {
  return res.render('upload', {
    title: 'Upload Document',
    error: null,
  });
});

// List documents owned by current user + search + sharing status + denied attempts counter
router.get('/owned', requireAuth, async (req, res, next) => {
  try {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    let docs = await Document.find({ ownerId: req.user.id })
      .sort({ createdAt: -1 })
      .lean();

    if (q) {
      docs = docs.filter((d) => d.filename.toLowerCase().includes(q));
    }

    const docIds = docs.map((d) => d._id);
    const now = new Date();
    const AuditLog = getAuditLogModel();
    const [deniedCount, activeGrants] = await Promise.all([
      docIds.length
        ? AuditLog.countDocuments({
            documentId: { $in: docIds },
            action: 'access_denied',
            outcome: 'denied',
          })
        : 0,
      docIds.length
        ? Grant.find({
            documentId: { $in: docIds },
            revokedAt: null,
            $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
          })
            .select('documentId')
            .lean()
        : [],
    ]);

    const sharedDocSet = new Set(activeGrants.map((g) => String(g.documentId)));
    const docsWithStatus = docs.map((d) => ({
      ...d,
      isShared: sharedDocSet.has(String(d._id)),
    }));

    return res.render('my-documents', {
      title: 'My Documents',
      docs: docsWithStatus,
      deniedCount,
      searchQuery: q,
      error: null,
    });
  } catch (err) {
    return next(err);
  }
});

// List documents shared with current user (active grants only + search)
router.get('/shared', requireAuth, async (req, res, next) => {
  try {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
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

    let activeShares = grants.filter((g) => g.documentId !== null);
    if (q) {
      activeShares = activeShares.filter((g) =>
        g.documentId.filename.toLowerCase().includes(q)
      );
    }

    return res.render('shared-with-me', {
      title: 'Shared With Me',
      shares: activeShares,
      searchQuery: q,
    });
  } catch (err) {
    return next(err);
  }
});

// Upload a new private document into GridFS
// Note: handleUpload runs before verifyCsrfToken so multer parses req.body._csrf
router.post('/upload', requireAuth, handleUpload, verifyCsrfToken, async (req, res, next) => {
  try {
    if (!req.file) {
      return res.status(400).render('error', {
        title: 'Upload Error',
        status: 400,
        message: 'Please select a file to upload.',
      });
    }

    if (!validateFileSignature(req.file.buffer, req.file.mimetype)) {
      return res.status(400).render('error', {
        title: 'Upload Error',
        status: 400,
        message: 'File content does not match its declared file type.',
      });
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

    // Security: ownerId always comes from authenticated session, never req.body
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

    return res.redirect('/documents/owned');
  } catch (err) {
    return next(err);
  }
});

// Document Preview UI page (embeds /documents/:id/view safely)
router.get('/:id/preview', requireAuth, requireDocumentAccess('view'), (req, res) => {
  const { doc, grant, accessType } = req.authz;
  const canDownload =
    accessType === 'owner' ||
    accessType === 'admin' ||
    (grant && grant.level === 'download');

  return res.render('preview', {
    title: `Preview: ${doc.filename}`,
    doc,
    canDownload,
    accessLevel: accessType === 'grant' ? grant.level : accessType,
  });
});

// View document inline (requires 'view' or 'download' grant, or owner/admin)
router.get('/:id/view', requireAuth, requireDocumentAccess('view'), async (req, res, next) => {
  try {
    const { doc } = req.authz;

    // G2: Re-check grant right before streaming
    const recheck = await authorize(req.user.id, doc._id.toString(), 'view');
    if (!recheck.allowed) {
      return res.status(recheck.status).send('Access denied');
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

    const downloadStream = getGridFSBucket().openDownloadStream(doc.gridFsId);
    downloadStream.on('error', (err) => next(err));
    return downloadStream.pipe(res);
  } catch (err) {
    return next(err);
  }
});

// Download document as attachment (requires 'download' grant, or owner/admin)
router.get(
  '/:id/download',
  requireAuth,
  requireDocumentAccess('download'),
  async (req, res, next) => {
    try {
      const { doc } = req.authz;

      // G2: Re-check grant right before streaming
      const recheck = await authorize(req.user.id, doc._id.toString(), 'download');
      if (!recheck.allowed) {
        return res.status(recheck.status).send('Access denied');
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

      const downloadStream = getGridFSBucket().openDownloadStream(doc.gridFsId);
      downloadStream.on('error', (err) => next(err));
      return downloadStream.pipe(res);
    } catch (err) {
      return next(err);
    }
  }
);

// Manage shares page (owner or admin only)
router.get('/:id/share', requireAuth, requireDocumentAccess('owner'), async (req, res, next) => {
  try {
    const { doc } = req.authz;
    const grants = await Grant.find({ documentId: doc._id })
      .populate('userId', 'email')
      .sort({ createdAt: -1 })
      .lean();

    return res.render('manage-share', {
      title: `Share: ${doc.filename}`,
      doc,
      grants,
      error: null,
    });
  } catch (err) {
    return next(err);
  }
});

// Grant or update share access (owner or admin only)
router.post(
  '/:id/share',
  requireAuth,
  requireDocumentAccess('owner'),
  [
    body('email').isEmail().withMessage('Valid recipient email is required.').normalizeEmail(),
    body('level').isIn(['view', 'download']).withMessage('Level must be view or download.'),
    body('expiresAt')
      .optional({ values: 'falsy' })
      .isISO8601()
      .withMessage('Expiry must be a valid date.'),
  ],
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        const grants = await Grant.find({ documentId: doc._id }).populate('userId', 'email').lean();
        return res.status(400).render('manage-share', {
          title: `Share: ${doc.filename}`,
          doc,
          grants,
          error: errors.array()[0].msg,
        });
      }

      const targetUser = await User.findOne({ email: req.body.email }).select('_id email').lean();
      if (!targetUser) {
        const grants = await Grant.find({ documentId: doc._id }).populate('userId', 'email').lean();
        return res.status(400).render('manage-share', {
          title: `Share: ${doc.filename}`,
          doc,
          grants,
          error: 'No user found with that email.',
        });
      }

      if (targetUser._id.toString() === doc.ownerId.toString()) {
        const grants = await Grant.find({ documentId: doc._id }).populate('userId', 'email').lean();
        return res.status(400).render('manage-share', {
          title: `Share: ${doc.filename}`,
          doc,
          grants,
          error: 'Document owner already has full access.',
        });
      }

      const expiresAt = req.body.expiresAt ? new Date(req.body.expiresAt) : null;

      await Grant.findOneAndUpdate(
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

      return res.redirect(`/documents/${doc._id}/share`);
    } catch (err) {
      return next(err);
    }
  }
);

// Revoke a user's grant immediately (owner or admin only)
router.post(
  '/:id/revoke',
  requireAuth,
  requireDocumentAccess('owner'),
  [body('userId').isMongoId().withMessage('Valid userId is required.')],
  async (req, res, next) => {
    try {
      const { doc } = req.authz;
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).render('error', {
          title: 'Invalid Request',
          status: 400,
          message: errors.array()[0].msg,
        });
      }

      await Grant.findOneAndUpdate(
        { documentId: doc._id, userId: req.body.userId, revokedAt: null },
        { $set: { revokedAt: new Date() } }
      );

      await logAudit({
        actorId: req.user.id,
        action: 'revoke',
        documentId: doc._id,
        outcome: 'success',
        ip: req.ip,
      });

      return res.redirect(`/documents/${doc._id}/share`);
    } catch (err) {
      return next(err);
    }
  }
);

// Delete a document and its GridFS binary + grants (owner or admin only)
router.post('/:id/delete', requireAuth, requireDocumentAccess('owner'), async (req, res, next) => {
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

    return res.redirect('/documents/owned');
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
