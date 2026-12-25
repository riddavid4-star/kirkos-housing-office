import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';

const app = express();
const PORT = process.env.PORT || 10000;
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const CHAT_ID = process.env.TELEGRAM_CHAT_ID;
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'https://kirkos-housing-office.onrender.com';

app.use(helmet());
app.use(cors({ origin: FRONTEND_ORIGIN, methods: ['GET', 'POST'] }));
app.use(express.json({ limit: '100kb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));

const allowedMime = new Set(['application/pdf', 'image/jpeg', 'image/png', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document']);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 5 },
  fileFilter: (_req, file, cb) => cb(null, allowedMime.has(file.mimetype))
});

app.get('/health', (_req, res) => res.json({ ok: true, service: 'Kirkos Housing Complaints API' }));

app.post('/api/complaints', upload.array('evidenceFiles', 5), async (req, res) => {
  if (!BOT_TOKEN || !CHAT_ID) return res.status(503).json({ error: 'The complaint service is not fully configured yet.' });
  const fields = ['complaintDate','citizenName','subCity','woreda','houseNumber','citizenPhone','complaintSummary','incidentDate','incidentPlace','previousActions','evidenceList','desiredAction'];
  for (const key of ['complaintDate','citizenName','subCity','woreda','citizenPhone','complaintSummary','incidentDate','incidentPlace','desiredAction']) {
    if (!String(req.body[key] || '').trim()) return res.status(400).json({ error: `Missing required field: ${key}` });
  }
  if (req.body.truthDeclaration !== 'true') return res.status(400).json({ error: 'Please confirm the declaration.' });
  const clean = (v) => String(v || 'Not provided').trim().slice(0, 2500);
  const ref = `CMP-${new Date().getFullYear()}-${crypto.randomInt(100000, 999999)}`;
  const labels = {
    complaintDate: 'Submission date', citizenName: 'Applicant full name', subCity: 'Sub-city', woreda: 'Woreda',
    houseNumber: 'House number', citizenPhone: 'Phone number', complaintSummary: 'Main complaint',
    incidentDate: 'Incident date', incidentPlace: 'Incident place', previousActions: 'Previous offices and responses',
    evidenceList: 'Evidence list', desiredAction: 'Requested action'
  };
  const message = [`NEW HOUSING COMPLAINT — ${ref}`, ...fields.map(k => `${labels[k]}: ${clean(req.body[k])}`)].join('\n');
  try {
    const tg = (method) => `https://api.telegram.org/bot${BOT_TOKEN}/${method}`;
    const sendText = await fetch(tg('sendMessage'), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: CHAT_ID, text: message }) });
    const textResult = await sendText.json();
    if (!textResult.ok) throw new Error(textResult.description || 'Telegram message failed');
    for (const file of (req.files || [])) {
      const form = new FormData();
      form.append('chat_id', CHAT_ID);
      form.append('caption', `${ref} — supporting evidence`);
      form.append('document', new Blob([file.buffer], { type: file.mimetype }), file.originalname.replace(/[\r\n]/g, '_'));
      const sent = await fetch(tg('sendDocument'), { method: 'POST', body: form });
      const result = await sent.json();
      if (!result.ok) throw new Error(result.description || 'Telegram attachment upload failed');
    }
    return res.json({ ok: true, reference: ref, message: 'Complaint delivered to the office Telegram group.' });
  } catch (err) {
    console.error('Telegram delivery error:', err.message);
    return res.status(502).json({ error: 'The complaint could not be delivered. Please try again later or contact the office.' });
  }
});

app.listen(PORT, () => console.log(`Kirkos complaints API listening on ${PORT}`));
