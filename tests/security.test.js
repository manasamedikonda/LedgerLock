const request = require('supertest');
const mongoose = require('mongoose');
const { MongoMemoryServer } = require('mongodb-memory-server');

jest.setTimeout(15000);

const { connectDB, disconnectDB } = require('../backend/config/db');
const { createApp } = require('../backend/app');
const User = require('../backend/models/User');
const Document = require('../backend/models/Document');
const Grant = require('../backend/models/Grant');
const { getAuditLogModel } = require('../backend/models/AuditLog');

let mongoServer;
let app;

function extractCsrf(html) {
  const match = html.match(/name="_csrf"\s+value="([^"]+)"/);
  return match ? match[1] : null;
}

async function signupAndLogin(agent, email, password = 'Password123!') {
  const getRes = await agent.get('/signup');
  const csrf = extractCsrf(getRes.text);
  const res = await agent
    .post('/signup')
    .type('form')
    .send({ _csrf: csrf, email, password });
  expect(res.status).toBe(302);
  return agent;
}

async function getAgentCsrf(agent, path = '/documents/owned') {
  const res = await agent.get(path);
  return extractCsrf(res.text);
}

beforeAll(async () => {
  process.env.NODE_ENV = 'test';
  mongoServer = await MongoMemoryServer.create();
  const uri = mongoServer.getUri();
  await connectDB(uri);
  app = createApp({
    mongoUri: uri,
    sessionSecret: 'test-session-secret-that-is-long-enough-12345',
  });
});

afterAll(async () => {
  await disconnectDB();
  if (mongoServer) {
    await mongoServer.stop();
  }
});

beforeEach(async () => {
  const collections = mongoose.connection.collections;
  for (const key of Object.keys(collections)) {
    await collections[key].deleteMany({});
  }
});

describe('LedgerLock Security Guarantees', () => {
  test('G1: user B guessing user A doc id gets 404 on view, download, share, revoke, and audit', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'alice@example.com');
    await signupAndLogin(agentB, 'bob@example.com');

    const csrfA = await getAgentCsrf(agentA);
    const uploadRes = await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('top secret'), {
        filename: 'secret.txt',
        contentType: 'text/plain',
      });
    expect(uploadRes.status).toBe(302);

    const doc = await Document.findOne({ filename: 'secret.txt' }).lean();
    expect(doc).toBeTruthy();

    const csrfB = await getAgentCsrf(agentB);

    expect((await agentB.get(`/documents/${doc._id}/view`)).status).toBe(404);
    expect((await agentB.get(`/documents/${doc._id}/download`)).status).toBe(404);
    expect((await agentB.get(`/documents/${doc._id}/share`)).status).toBe(404);
    expect((await agentB.get(`/documents/${doc._id}/audit`)).status).toBe(404);
    expect((await agentB.get(`/documents/${doc._id}/report`)).status).toBe(404);

    const shareAttempt = await agentB
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({ _csrf: csrfB, email: 'bob@example.com', level: 'download' });
    expect(shareAttempt.status).toBe(404);

    const revokeAttempt = await agentB
      .post(`/documents/${doc._id}/revoke`)
      .type('form')
      .send({ _csrf: csrfB, userId: new mongoose.Types.ObjectId().toString() });
    expect(revokeAttempt.status).toBe(404);
  });

  test('G3: view-only user gets 200 inline on view and 403 on download', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'owner@example.com');
    await signupAndLogin(agentB, 'viewer@example.com');

    const csrfA = await getAgentCsrf(agentA);
    await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('hello world'), {
        filename: 'readme.txt',
        contentType: 'text/plain',
      });

    const doc = await Document.findOne({ filename: 'readme.txt' }).lean();
    const shareCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    const shareRes = await agentA
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({ _csrf: shareCsrf, email: 'viewer@example.com', level: 'view' });
    expect(shareRes.status).toBe(302);

    const viewRes = await agentB.get(`/documents/${doc._id}/view`);
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers['cache-control']).toContain('no-store');
    expect(viewRes.headers['content-disposition']).toMatch(/^inline/);

    const downloadRes = await agentB.get(`/documents/${doc._id}/download`);
    expect(downloadRes.status).toBe(403);
  });

  test('G2: revoked user is refused immediately on every path, including previously valid download URL', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'owner2@example.com');
    await signupAndLogin(agentB, 'downloader@example.com');

    const userB = await User.findOne({ email: 'downloader@example.com' }).lean();
    const csrfA = await getAgentCsrf(agentA);
    await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('quarterly numbers'), {
        filename: 'q1.txt',
        contentType: 'text/plain',
      });

    const doc = await Document.findOne({ filename: 'q1.txt' }).lean();
    const shareCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    await agentA
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({ _csrf: shareCsrf, email: 'downloader@example.com', level: 'download' });

    const downloadUrl = `/documents/${doc._id}/download`;
    const firstDownload = await agentB.get(downloadUrl);
    expect(firstDownload.status).toBe(200);
    expect(firstDownload.headers['content-disposition']).toMatch(/^attachment/);

    const revokeCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    const revokeRes = await agentA
      .post(`/documents/${doc._id}/revoke`)
      .type('form')
      .send({ _csrf: revokeCsrf, userId: userB._id.toString() });
    expect(revokeRes.status).toBe(302);

    // Immediately refused on the exact same download URL and view URL
    expect((await agentB.get(downloadUrl)).status).toBe(404);
    expect((await agentB.get(`/documents/${doc._id}/view`)).status).toBe(404);
  });

  test('G2 bonus: expired share grant is automatically denied', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'owner3@example.com');
    await signupAndLogin(agentB, 'expired@example.com');

    const csrfA = await getAgentCsrf(agentA);
    await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('time-limited'), {
        filename: 'temp.txt',
        contentType: 'text/plain',
      });

    const doc = await Document.findOne({ filename: 'temp.txt' }).lean();
    const shareCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    const pastDate = new Date(Date.now() - 60 * 1000).toISOString();

    await agentA
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({
        _csrf: shareCsrf,
        email: 'expired@example.com',
        level: 'download',
        expiresAt: pastDate,
      });

    expect((await agentB.get(`/documents/${doc._id}/view`)).status).toBe(404);
    expect((await agentB.get(`/documents/${doc._id}/download`)).status).toBe(404);
  });

  test('G4: non-owner with a grant cannot share, revoke, audit, or delete', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'owner4@example.com');
    await signupAndLogin(agentB, 'grantee@example.com');

    const userB = await User.findOne({ email: 'grantee@example.com' }).lean();
    const csrfA = await getAgentCsrf(agentA);
    await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('owned'), {
        filename: 'owned.txt',
        contentType: 'text/plain',
      });

    const doc = await Document.findOne({ filename: 'owned.txt' }).lean();
    const shareCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    await agentA
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({ _csrf: shareCsrf, email: 'grantee@example.com', level: 'download' });

    const csrfB = await getAgentCsrf(agentB, '/documents/shared');

    const shareRes = await agentB
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({ _csrf: csrfB, email: 'owner4@example.com', level: 'view' });
    expect(shareRes.status).toBe(403);

    const revokeRes = await agentB
      .post(`/documents/${doc._id}/revoke`)
      .type('form')
      .send({ _csrf: csrfB, userId: userB._id.toString() });
    expect(revokeRes.status).toBe(403);

    const deleteRes = await agentB
      .post(`/documents/${doc._id}/delete`)
      .type('form')
      .send({ _csrf: csrfB });
    expect(deleteRes.status).toBe(403);

    const auditRes = await agentB.get(`/documents/${doc._id}/audit`);
    expect(auditRes.status).toBe(403);
  });

  test('G5: audit writes exactly one entry per action, verifies hash chain, and detects tampering', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'auditor@example.com');
    await signupAndLogin(agentB, 'guest@example.com');

    const userB = await User.findOne({ email: 'guest@example.com' }).lean();
    const csrfA = await getAgentCsrf(agentA);

    await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('audit data'), {
        filename: 'audit.txt',
        contentType: 'text/plain',
      });

    const doc = await Document.findOne({ filename: 'audit.txt' }).lean();
    const shareCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    await agentA
      .post(`/documents/${doc._id}/share`)
      .type('form')
      .send({ _csrf: shareCsrf, email: 'guest@example.com', level: 'download' });

    await agentB.get(`/documents/${doc._id}/view`);
    await agentB.get(`/documents/${doc._id}/download`);

    const revokeCsrf = await getAgentCsrf(agentA, `/documents/${doc._id}/share`);
    await agentA
      .post(`/documents/${doc._id}/revoke`)
      .type('form')
      .send({ _csrf: revokeCsrf, userId: userB._id.toString() });

    // Trigger one denied attempt
    await agentB.get(`/documents/${doc._id}/view`);

    const AuditLog = getAuditLogModel();
    const docLogs = await AuditLog.find({ documentId: doc._id }).sort({ seq: 1 }).lean();
    const actions = docLogs.map((l) => l.action);
    expect(actions).toEqual(['upload', 'share', 'view', 'download', 'revoke', 'access_denied']);

    const verifyOk = await agentA.get('/audit/verify');
    expect(verifyOk.status).toBe(200);
    expect(verifyOk.body.valid).toBe(true);
    expect(verifyOk.body.totalEntries).toBe(6);

    // Simulate direct DB tampering bypassing Mongoose hooks
    const targetSeq = docLogs[2].seq;
    await AuditLog.collection.updateOne(
      { seq: targetSeq },
      { $set: { action: 'delete' } }
    );

    const verifyTampered = await agentA.get('/audit/verify');
    expect(verifyTampered.status).toBe(409);
    expect(verifyTampered.body.valid).toBe(false);
    expect(verifyTampered.body.brokenAtSeq).toBe(targetSeq);
  });

  test('Security controls: mass assignment, CSRF, NoSQL injection, file-type abuse, session fixation', async () => {
    const agent = request.agent(app);

    // 1. Mass assignment: attempting to signup with role=admin is ignored
    const signupPage = await agent.get('/signup');
    const signupCsrf = extractCsrf(signupPage.text);
    await agent
      .post('/signup')
      .type('form')
      .send({
        _csrf: signupCsrf,
        email: 'attacker@example.com',
        password: 'Password123!',
        role: 'admin',
      });
    const createdUser = await User.findOne({ email: 'attacker@example.com' }).lean();
    expect(createdUser.role).toBe('user');

    // 2. CSRF: POST without _csrf token is rejected with 403
    const noCsrfRes = await agent
      .post('/logout')
      .type('form')
      .send({});
    expect(noCsrfRes.status).toBe(403);

    // 3. NoSQL injection: object-valued query param is rejected with 400
    const nosqlQueryRes = await agent.get('/documents/owned?email[$ne]=x');
    expect(nosqlQueryRes.status).toBe(400);

    // 4. File-type abuse: disallowed MIME type is rejected with 400
    const uploadCsrf = await getAgentCsrf(agent);
    const badFileRes = await agent
      .post('/documents/upload')
      .field('_csrf', uploadCsrf)
      .attach('file', Buffer.from('MZ...'), {
        filename: 'malware.exe',
        contentType: 'application/x-msdownload',
      });
    expect(badFileRes.status).toBe(400);

    // 5. Session fixation: session cookie rotates on login
    const logoutCsrf = await getAgentCsrf(agent);
    await agent.post('/logout').type('form').send({ _csrf: logoutCsrf });

    const preLoginPage = await agent.get('/login');
    const preCookies = preLoginPage.headers['set-cookie'] || [];
    const loginCsrf = extractCsrf(preLoginPage.text);
    const loginRes = await agent
      .post('/login')
      .type('form')
      .send({ _csrf: loginCsrf, email: 'attacker@example.com', password: 'Password123!' });
    const postCookies = loginRes.headers['set-cookie'] || [];
    expect(postCookies.length).toBeGreaterThan(0);
    if (preCookies.length > 0) {
      expect(postCookies[0]).not.toEqual(preCookies[0]);
    }
  });

  test('UI routes: landing page, HTML audit verify, document preview, and admin role gate', async () => {
    const landingRes = await request(app).get('/');
    expect(landingRes.status).toBe(200);
    expect(landingRes.text).toContain('Your Documents. Your Control. Your Trust.');

    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'ui-owner@example.com');
    await signupAndLogin(agentB, 'ui-other@example.com');

    // Normal user cannot access /admin
    const adminRes = await agentA.get('/admin');
    expect(adminRes.status).toBe(403);

    // HTML Accept header on /audit/verify renders HTML UI instead of raw JSON
    const verifyHtml = await agentA.get('/audit/verify').set('Accept', 'text/html');
    expect(verifyHtml.status).toBe(200);
    expect(verifyHtml.text).toContain('Audit Chain Integrity Verification');

    // Upload a doc and check /preview gating
    const csrfA = await getAgentCsrf(agentA);
    await agentA
      .post('/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('preview body'), {
        filename: 'preview.txt',
        contentType: 'text/plain',
      });

    const doc = await Document.findOne({ filename: 'preview.txt' }).lean();
    expect((await agentA.get(`/documents/${doc._id}/preview`)).status).toBe(200);
    expect((await agentB.get(`/documents/${doc._id}/preview`)).status).toBe(404);
  });

  test('REST API, magic-byte validation, append-only Mongoose hooks, expired session, and concurrent revocation', async () => {
    const agentA = request.agent(app);
    const agentB = request.agent(app);
    await signupAndLogin(agentA, 'api-owner@example.com');
    await signupAndLogin(agentB, 'api-user@example.com');

    const csrfA = await getAgentCsrf(agentA);
    const csrfB = await getAgentCsrf(agentB);

    // 1. Magic-byte spoofing: fake PDF bytes with application/pdf MIME is rejected
    const spoofedPdf = await agentA
      .post('/api/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('MZ_NOT_A_REAL_PDF'), {
        filename: 'fake.pdf',
        contentType: 'application/pdf',
      });
    expect(spoofedPdf.status).toBe(400);

    // 2. Valid API upload (real PDF magic header)
    const uploadRes = await agentA
      .post('/api/documents/upload')
      .field('_csrf', csrfA)
      .attach('file', Buffer.from('%PDF-1.4\n%test'), {
        filename: 'contract.pdf',
        contentType: 'application/pdf',
      });
    expect(uploadRes.status).toBe(201);
    const docId = uploadRes.body.document._id;

    // 3. User search API finds User B without leaking passwordHash
    const searchRes = await agentA.get('/api/users/search?email=api-user');
    expect(searchRes.status).toBe(200);
    expect(searchRes.body.users.length).toBe(1);
    expect(searchRes.body.users[0].passwordHash).toBeUndefined();

    // 4. Share via API at VIEW, then PATCH to DOWNLOAD, then DELETE share
    const shareRes = await agentA
      .post(`/api/documents/${docId}/share`)
      .set('x-csrf-token', csrfA)
      .send({ email: 'api-user@example.com', level: 'VIEW' });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.share._id;

    expect((await agentB.get(`/api/documents/${docId}/preview`)).status).toBe(200);
    expect((await agentB.get(`/api/documents/${docId}/download`)).status).toBe(403);

    const patchRes = await agentA
      .patch(`/api/documents/${docId}/share/${shareId}`)
      .set('x-csrf-token', csrfA)
      .send({ level: 'DOWNLOAD' });
    expect(patchRes.status).toBe(200);
    expect((await agentB.get(`/api/documents/${docId}/download`)).status).toBe(200);

    // 5. Revoke via DELETE /api/documents/:id/share/:shareId and verify concurrent requests all fail
    const delShareRes = await agentA
      .delete(`/api/documents/${docId}/share/${shareId}`)
      .set('x-csrf-token', csrfA);
    expect(delShareRes.status).toBe(200);

    const concurrent = await Promise.all([
      agentB.get(`/api/documents/${docId}/preview`),
      agentB.get(`/api/documents/${docId}/download`),
      agentB.get(`/documents/${docId}/view`),
    ]);
    concurrent.forEach((r) => expect(r.status).toBe(404));

    // 6. Ordinary user cannot access /api/admin/audit
    expect((await agentB.get('/api/admin/audit')).status).toBe(403);

    // 7. AuditLog blocks updateOne / deleteOne at Mongoose level
    const AuditLog = getAuditLogModel();
    await expect(AuditLog.updateOne({}, { $set: { action: 'delete' } })).rejects.toThrow(/append-only/i);
    await expect(AuditLog.deleteOne({})).rejects.toThrow(/append-only/i);

    // 8. Logged-out / expired session gets 401 on protected API
    await agentB.post('/logout').set('x-csrf-token', csrfB);
    expect((await agentB.get('/api/documents')).status).toBe(401);
  });
});
