
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';
import { createClient } from '@supabase/supabase-js';

const app = express();
const PORT = process.env.PORT || 10000;
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const CHAT_ID = process.env.TELEGRAM_CHAT_ID;
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'https://kirkos-housing-office.onrender.com';
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const SUPABASE_PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;

app.use(helmet());
app.use(cors({
  origin: FRONTEND_ORIGIN,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '100kb' }));
app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
}));

// Server-only Supabase administrator client.
const supabase = SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { autoRefreshToken: false, persistSession: false }
    })
  : null;

// Separate public-key client for staff password sign-in.
const supabaseAuth = SUPABASE_URL && SUPABASE_PUBLISHABLE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
      auth: { autoRefreshToken: false, persistSession: false }
    })
  : null;

const requireSupabase = (_req, res, next) => {
  if (!supabase || !supabaseAuth) {
    return res.status(503).json({ error: 'Staff authentication is not configured.' });
  }
  next();
};

const requireStaff = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : '';

    if (!token) {
      return res.status(401).json({ error: 'Please sign in.' });
    }

    const { data: authData, error: authError } =
      await supabase.auth.getUser(token);

    if (authError || !authData?.user) {
      return res.status(401).json({
        error: 'Your session is invalid or expired. Please sign in again.'
      });
    }

    const { data: profile, error: profileError } = await supabase
      .from('staff_profiles')
      .select('id, username, full_name, role, is_active')
      .eq('id', authData.user.id)
      .maybeSingle();

    if (profileError) throw profileError;

    if (!profile || profile.is_active !== true) {
      return res.status(403).json({
        error: 'Your staff account is inactive or not authorized.'
      });
    }

    req.staff = profile;
    next();
  } catch (error) {
    console.error('Staff authorization error:', error.message);
    return res.status(500).json({
      error: 'Unable to verify staff access.'
    });
  }
};

const requireSuperAdmin = (req, res, next) => {
  if (req.staff?.role !== 'super_admin') {
    return res.status(403).json({
      error: 'Only the Super Admin can perform this action.'
    });
  }
  next();
};

app.get('/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'Kirkos Housing Complaints API'
  });
});

// Staff login: username and password only.
app.post('/api/staff/login', requireSupabase, async (req, res) => {
  try {
    const username = String(req.body?.username || '')
      .trim()
      .toLowerCase();
    const password = String(req.body?.password || '');

    if (!username || !password) {
      return res.status(400).json({
        error: 'Enter your username and password.'
      });
    }

    const { data: profile, error: profileError } = await supabase
      .from('staff_profiles')
      .select('id, username, full_name, role, is_active')
      .eq('username', username)
      .maybeSingle();

    if (profileError) throw profileError;

    if (!profile || profile.is_active !== true) {
      return res.status(401).json({
        error: 'Incorrect username or password.'
      });
    }

    const { data: authUserData, error: authUserError } =
      await supabase.auth.admin.getUserById(profile.id);

    if (authUserError || !authUserData?.user?.email) {
      return res.status(401).json({
        error: 'Incorrect username or password.'
      });
    }

    const { data: sessionData, error: signInError } =
      await supabaseAuth.auth.signInWithPassword({
        email: authUserData.user.email,
        password
      });

    if (signInError || !sessionData?.session) {
      return res.status(401).json({
        error: 'Incorrect username or password.'
      });
    }

    return res.json({
      ok: true,
      access_token: sessionData.session.access_token,
      refresh_token: sessionData.session.refresh_token,
      expires_at: sessionData.session.expires_at,
      staff: {
        id: profile.id,
        username: profile.username,
        full_name: profile.full_name,
        role: profile.role
      }
    });
  } catch (error) {
    console.error('Staff login error:', error.message);
    return res.status(500).json({
      error: 'Unable to sign in right now. Please try again.'
    });
  }
});

// Verify the currently signed-in staff member.
app.get('/api/staff/me', requireSupabase, requireStaff, (req, res) => {
  res.json({
    ok: true,
    staff: req.staff
  });
});

// Only the Super Admin can create staff accounts.
app.post(
  '/api/staff/users',
  requireSupabase,
  requireStaff,
  requireSuperAdmin,
  async (req, res) => {
    let createdUserId = null;

    try {
      const username = String(req.body?.username || '')
        .trim()
        .toLowerCase();
      const email = String(req.body?.email || '')
        .trim()
        .toLowerCase();
      const fullName = String(req.body?.full_name || '').trim();
      const password = String(req.body?.password || '');
      const role = String(req.body?.role || 'staff')
        .trim()
        .toLowerCase();

      if (!username || !/^[a-z0-9._-]{3,40}$/.test(username)) {
        return res.status(400).json({
          error: 'Username must be 3–40 characters and use only letters, numbers, dots, underscores, or hyphens.'
        });
      }

      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({
          error: 'Enter a valid staff email address.'
        });
      }

      if (!fullName) {
        return res.status(400).json({
          error: 'Enter the staff member’s full name.'
        });
      }

      if (password.length < 12) {
        return res.status(400).json({
          error: 'Set a temporary password with at least 12 characters.'
        });
      }

      if (!['staff', 'super_admin'].includes(role)) {
        return res.status(400).json({
          error: 'Invalid staff role.'
        });
      }

      const { data: existing, error: existingError } = await supabase
        .from('staff_profiles')
        .select('id')
        .eq('username', username)
        .maybeSingle();

      if (existingError) throw existingError;

      if (existing) {
        return res.status(409).json({
          error: 'That username is already in use.'
        });
      }

      const { data: created, error: createError } =
        await supabase.auth.admin.createUser({
          email,
          password,
          email_confirm: true,
          user_metadata: { full_name: fullName }
        });

      if (createError) throw createError;

      createdUserId = created.user.id;

      const { error: profileInsertError } = await supabase
        .from('staff_profiles')
        .insert({
          id: createdUserId,
          username,
          full_name: fullName,
          role,
          is_active: true
        });

      if (profileInsertError) {
        await supabase.auth.admin.deleteUser(createdUserId);
        createdUserId = null;
        throw profileInsertError;
      }

      return res.status(201).json({
        ok: true,
        staff: {
          id: createdUserId,
          username,
          email,
          full_name: fullName,
          role,
          is_active: true
        }
      });
    } catch (error) {
      console.error('Staff account creation error:', error.message);
      return res.status(500).json({
        error: 'The staff account could not be created. Check the details and try again.'
      });
    }
  }
);

// Complaint attachments.
const allowedMime = new Set([
  'application/pdf',
  'image/jpeg',
  'image/png',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 5 },
  fileFilter: (_req, file, cb) => cb(null, allowedMime.has(file.mimetype))
});

// Existing public Telegram complaint submission.
app.post('/api/complaints', upload.array('evidenceFiles', 5), async (req, res) => {
  if (!BOT_TOKEN || !CHAT_ID) {
    return res.status(503).json({
      error: 'The complaint service is not fully configured yet.'
    });
  }

  const fields = [
    'complaintDate',
    'citizenName',
    'subCity',
    'woreda',
    'houseNumber',
    'citizenPhone',
    'complaintSummary',
    'incidentDate',
    'incidentPlace',
    'previousActions',
    'evidenceList',
    'desiredAction'
  ];

  for (const key of [
    'complaintDate',
    'citizenName',
    'subCity',
    'woreda',
    'citizenPhone',
    'complaintSummary',
    'incidentDate',
    'incidentPlace',
    'desiredAction'
  ]) {
    if (!String(req.body[key] || '').trim()) {
      return res.status(400).json({
        error: `Missing required field: ${key}`
      });
    }
  }

  if (req.body.truthDeclaration !== 'true') {
    return res.status(400).json({
      error: 'Please confirm the declaration.'
    });
  }

  const clean = (v) => String(v || 'Not provided')
    .trim()
    .slice(0, 2500);

  const ref = `CMP-${new Date().getFullYear()}-${crypto.randomInt(100000, 999999)}`;

  const labels = {
    complaintDate: 'Submission date',
    citizenName: 'Applicant full name',
    subCity: 'Sub-city',
    woreda: 'Woreda',
    houseNumber: 'House number',
    citizenPhone: 'Phone number',
    complaintSummary: 'Main complaint',
    incidentDate: 'Incident date',
    incidentPlace: 'Incident place',
    previousActions: 'Previous offices and responses',
    evidenceList: 'Evidence list',
    desiredAction: 'Requested action'
  };

  const message = [
    `NEW HOUSING COMPLAINT — ${ref}`,
    ...fields.map(k => `${labels[k]}: ${clean(req.body[k])}`)
  ].join('\n');

  try {
    const tg = (method) =>
      `https://api.telegram.org/bot${BOT_TOKEN}/${method}`;

    const sendText = await fetch(tg('sendMessage'), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        chat_id: CHAT_ID,
        text: message
      })
    });

    const textResult = await sendText.json();

    if (!textResult.ok) {
      throw new Error(textResult.description || 'Telegram message failed');
    }

    for (const file of (req.files || [])) {
      const form = new FormData();
      form.append('chat_id', CHAT_ID);
      form.append('caption', `${ref} — supporting evidence`);
      form.append(
        'document',
        new Blob([file.buffer], { type: file.mimetype }),
        file.originalname.replace(/[\r\n]/g, '_')
      );

      const sent = await fetch(tg('sendDocument'), {
        method: 'POST',
        body: form
      });

      const result = await sent.json();

      if (!result.ok) {
        throw new Error(result.description || 'Telegram attachment upload failed');
      }
    }

    return res.json({
      ok: true,
      reference: ref,
      message: 'Complaint delivered to the office Telegram group.'
    });
  } catch (err) {
    console.error('Telegram delivery error:', err.message);
    return res.status(502).json({
      error: 'The complaint could not be delivered. Please try again later or contact the office.'
    });
  }
});

app.listen(PORT, () => {
  console.log(`Kirkos complaints API listening on ${PORT}`);
});
