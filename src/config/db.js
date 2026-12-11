const mongoose = require('mongoose');

let gridFsBucket = null;
let auditConnection = null;

/**
 * Connect to primary MongoDB (and optional dedicated audit-only MongoDB user).
 * Initializes the GridFSBucket for storing uploaded document binaries in Atlas.
 */
async function connectDB(mongoUri, auditMongoUri) {
  if (!mongoUri) {
    throw new Error('MONGODB_URI is required');
  }

  await mongoose.connect(mongoUri);
  gridFsBucket = new mongoose.mongo.GridFSBucket(mongoose.connection.db, {
    bucketName: 'documents',
  });

  if (auditMongoUri && auditMongoUri.trim() !== '') {
    auditConnection = await mongoose.createConnection(auditMongoUri).asPromise();
  } else {
    auditConnection = mongoose.connection;
  }

  return { primary: mongoose.connection, audit: auditConnection };
}

/**
 * Gracefully close primary and audit MongoDB connections.
 */
async function disconnectDB() {
  if (auditConnection && auditConnection !== mongoose.connection) {
    await auditConnection.close();
  }
  auditConnection = null;
  gridFsBucket = null;
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
}

function getGridFSBucket() {
  if (!gridFsBucket) {
    throw new Error('GridFSBucket is not initialized. Call connectDB first.');
  }
  return gridFsBucket;
}

function getAuditConnection() {
  return auditConnection || mongoose.connection;
}

module.exports = {
  connectDB,
  disconnectDB,
  getGridFSBucket,
  getAuditConnection,
};
