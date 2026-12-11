require('dotenv').config();
const bcrypt = require('bcrypt');
const { connectDB, disconnectDB } = require('../backend/config/db');
const User = require('../backend/models/User');

async function main() {
  const [, , emailArg, passwordArg, nameArg] = process.argv;
  if (!emailArg || !passwordArg) {
    console.error('Usage: node scripts/create-admin.js <email> <password> [name]');
    process.exit(1);
  }

  const email = emailArg.trim().toLowerCase();
  const name = nameArg ? nameArg.trim() : email.split('@')[0];

  await connectDB(process.env.MONGODB_URI);

  const existing = await User.findOne({ email });
  if (existing) {
    existing.role = 'admin';
    await existing.save();
    console.log(`Promoted existing user ${email} to admin.`);
  } else {
    const passwordHash = await bcrypt.hash(passwordArg, 12);
    await User.create({ name, email, passwordHash, role: 'admin' });
    console.log(`Created new admin user ${email}.`);
  }

  await disconnectDB();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
