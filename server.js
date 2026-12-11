require('dotenv').config();
const { connectDB, disconnectDB } = require('./backend/config/db');
const { createApp } = require('./backend/app');

const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;
const AUDIT_MONGODB_URI = process.env.AUDIT_MONGODB_URI;
const SESSION_SECRET = process.env.SESSION_SECRET;

async function start() {
  if (!MONGODB_URI || !SESSION_SECRET) {
    console.error('Missing required env vars: MONGODB_URI and SESSION_SECRET');
    process.exit(1);
  }

  await connectDB(MONGODB_URI, AUDIT_MONGODB_URI);
  const app = createApp({ mongoUri: MONGODB_URI, sessionSecret: SESSION_SECRET });

  const server = app.listen(PORT, () => {
    console.log(`LedgerLock listening on http://localhost:${PORT}`);
  });

  const shutdown = async () => {
    server.close(async () => {
      await disconnectDB();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start().catch((err) => {
  console.error('Failed to start LedgerLock:', err);
  process.exit(1);
});
