require('dotenv').config();
const { connectDB } = require('../backend/config/db');
const { createApp } = require('../backend/app');

let appInstance = null;
let initPromise = null;

async function getApp() {
  if (appInstance) return appInstance;

  if (!initPromise) {
    initPromise = (async () => {
      const mongoUri = process.env.MONGODB_URI;
      const auditUri = process.env.AUDIT_MONGODB_URI;
      const sessionSecret = process.env.SESSION_SECRET;

      if (!mongoUri || !sessionSecret) {
        throw new Error('Missing required env vars: MONGODB_URI and SESSION_SECRET');
      }

      await connectDB(mongoUri, auditUri);
      appInstance = createApp({ mongoUri, sessionSecret });
      return appInstance;
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }

  return initPromise;
}

module.exports = async (req, res) => {
  const app = await getApp();
  return app(req, res);
};
