const mongoose = require('mongoose');
const { getAuditConnection } = require('../config/db');

const auditLogSchema = new mongoose.Schema(
  {
    seq: {
      type: Number,
      required: true,
      unique: true,
    },
    actorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    action: {
      type: String,
      required: true,
      enum: [
        'upload',
        'share',
        'revoke',
        'view',
        'download',
        'login',
        'login_failed',
        'logout',
        'access_denied',
        'delete',
      ],
    },
    documentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Document',
      default: null,
      index: true,
    },
    outcome: {
      type: String,
      required: true,
      enum: ['success', 'denied', 'failure'],
    },
    ip: {
      type: String,
      required: true,
    },
    ts: {
      type: Date,
      required: true,
      default: Date.now,
    },
    prevHash: {
      type: String,
      required: true,
    },
    hash: {
      type: String,
      required: true,
    },
  },
  {
    // Disable automatic versionKey so canonical JSON hashing stays clean
    versionKey: false,
  }
);

// Defense-in-depth: block mutating Mongoose operations on the append-only audit log
const blockMutation = function () {
  throw new Error('AuditLog is append-only: updates and deletes are forbidden.');
};
auditLogSchema.pre('updateOne', blockMutation);
auditLogSchema.pre('updateMany', blockMutation);
auditLogSchema.pre('findOneAndUpdate', blockMutation);
auditLogSchema.pre('deleteOne', blockMutation);
auditLogSchema.pre('deleteMany', blockMutation);
auditLogSchema.pre('findOneAndDelete', blockMutation);

/**
 * Returns the AuditLog model bound to the dedicated audit DB connection
 * (if AUDIT_MONGODB_URI is configured) or the default Mongoose connection.
 */
function getAuditLogModel() {
  const conn = getAuditConnection();
  return conn.models.AuditLog || conn.model('AuditLog', auditLogSchema);
}

module.exports = {
  auditLogSchema,
  getAuditLogModel,
};
