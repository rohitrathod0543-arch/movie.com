import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import {
  MOVIES_DIR,
  POSTERS_DIR,
  createUniqueCategorySlug,
  isMovieAvailableNow,
  readDb,
  sanitizePublicSettings,
  sanitizeUserForAdmin,
  writeDb,
} from './server/db.ts';
import {
  createMediaTicket,
  createSessionToken,
  hashPassword,
  resolveSafeFilePath,
  safeEqualStrings,
  verifyMediaTicket,
  verifyPassword,
  verifySessionToken,
} from './server/security.ts';
import type { SessionPayload } from './server/security.ts';
import type { AccessPass, Movie } from './server/types.ts';

interface AuthRequest extends Request {
  auth?: SessionPayload | null;
}

const PORT = Number(process.env.PORT || 3000);
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'rohit').trim() || 'rohit';

const ALLOWED_VIDEO_EXTS = new Set(['.mp4', '.webm', '.mkv', '.mov']);
const ALLOWED_VIDEO_MIMES = new Set([
  'video/mp4',
  'video/webm',
  'video/x-matroska',
  'video/quicktime',
  'application/octet-stream',
]);
const ALLOWED_IMAGE_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp']);
const ALLOWED_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);

function getAdminEnvPassword(): string {
  return (process.env.ADMIN_PASSWORD || '').trim();
}

function parseAuth(req: AuthRequest, _res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    const token = header.slice('Bearer '.length).trim();
    req.auth = verifySessionToken(token);
  } else {
    req.auth = null;
  }
  next();
}

function requireAdmin(req: AuthRequest, res: Response, next: NextFunction): void {
  if (!req.auth || req.auth.role !== 'admin') {
    res.status(403).json({ error: 'Administrator authorization required.' });
    return;
  }
  next();
}

function resolveViewerSubject(req: AuthRequest): { subjectId: string; label: string; isGuest: boolean } | null {
  if (req.auth) {
    return {
      subjectId: req.auth.role === 'admin' ? 'admin:rohit' : `user:${req.auth.sub}`,
      label: req.auth.role === 'admin' ? `${req.auth.username} (Admin)` : req.auth.username,
      isGuest: false,
    };
  }
  const rawViewer = req.headers['x-viewer-id'];
  if (typeof rawViewer === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(rawViewer.trim())) {
    const clean = rawViewer.trim();
    return {
      subjectId: `guest:${clean}`,
      label: `Guest (${clean.slice(0, 8)})`,
      isGuest: true,
    };
  }
  return null;
}

function formatPublicMovie(movie: Movie, categoriesMap: Map<string, { name: string; slug: string }>) {
  const cat = categoriesMap.get(movie.categoryId);
  const avail = isMovieAvailableNow(movie);
  return {
    id: movie.id,
    title: movie.title,
    description: movie.description,
    categoryId: movie.categoryId,
    categoryName: cat?.name || 'Uncategorized',
    categorySlug: cat?.slug || 'uncategorized',
    releaseYear: movie.releaseYear,
    language: movie.language,
    duration: movie.duration,
    quality: movie.quality,
    posterUrl: movie.posterUrl,
    fileSizeBytes: movie.fileSizeBytes,
    accessDurationMinutes: movie.accessDurationMinutes,
    availableFrom: movie.availableFrom,
    availableUntil: movie.availableUntil,
    published: movie.published,
    featured: movie.featured,
    downloadsCount: movie.downloadsCount,
    viewsCount: movie.viewsCount,
    createdAt: movie.createdAt,
    updatedAt: movie.updatedAt,
    isAvailable: avail.available,
    availabilityReason: avail.reason || null,
  };
}

function deleteStoredFileIfOwned(dir: string, filename: string): void {
  if (!filename || filename.startsWith('seed-')) return;
  const resolved = resolveSafeFilePath(dir, filename);
  if (resolved && fs.existsSync(resolved)) {
    try {
      fs.unlinkSync(resolved);
    } catch {
      // ignore cleanup errors
    }
  }
}

function deletePosterIfUploaded(posterUrl: string): void {
  const prefix = '/api/posters/';
  if (!posterUrl.startsWith(prefix)) return;
  const filename = posterUrl.slice(prefix.length);
  const resolved = resolveSafeFilePath(POSTERS_DIR, filename);
  if (resolved && fs.existsSync(resolved)) {
    try {
      fs.unlinkSync(resolved);
    } catch {
      // ignore cleanup errors
    }
  }
}

const uploadStorage = multer.diskStorage({
  destination: (_req, file, cb) => {
    if (file.fieldname === 'video') {
      fs.mkdirSync(MOVIES_DIR, { recursive: true });
      cb(null, MOVIES_DIR);
    } else if (file.fieldname === 'poster') {
      fs.mkdirSync(POSTERS_DIR, { recursive: true });
      cb(null, POSTERS_DIR);
    } else {
      cb(new Error('Unexpected upload field'), '');
    }
  },
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${crypto.randomUUID()}${ext}`);
  },
});

function createUploadMiddleware() {
  const db = readDb();
  const maxVideoBytes = Math.max(50, db.settings.maxUploadMb || 2048) * 1024 * 1024;
  return multer({
    storage: uploadStorage,
    limits: {
      fileSize: maxVideoBytes,
      files: 2,
    },
    fileFilter: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      if (file.fieldname === 'video') {
        if (!ALLOWED_VIDEO_EXTS.has(ext) || !ALLOWED_VIDEO_MIMES.has(file.mimetype)) {
          cb(new Error('Invalid video format. Allowed: MP4, WebM, MKV, MOV.'));
          return;
        }
        cb(null, true);
        return;
      }
      if (file.fieldname === 'poster') {
        if (!ALLOWED_IMAGE_EXTS.has(ext) || !ALLOWED_IMAGE_MIMES.has(file.mimetype)) {
          cb(new Error('Invalid poster image. Allowed: JPG, PNG, WebP.'));
          return;
        }
        cb(null, true);
        return;
      }
      cb(new Error('Unsupported file field.'));
    },
  });
}

function cleanupUploadedFiles(files: Record<string, Express.Multer.File[]> | undefined): void {
  if (!files) return;
  for (const list of Object.values(files)) {
    for (const f of list) {
      if (f.path && fs.existsSync(f.path)) {
        try {
          fs.unlinkSync(f.path);
        } catch {
          // ignore
        }
      }
    }
  }
}

async function startServer() {
  // Ensure database initializes cleanly on startup
  readDb();

  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '2mb' }));
  app.use(parseAuth);

  // =========================================================================
  // AUTHENTICATION ROUTES
  // =========================================================================

  app.get('/api/auth/admin/status', (_req, res) => {
    const db = readDb();
    const envPass = getAdminEnvPassword();
    if (envPass.length > 0) {
      res.json({ username: ADMIN_USERNAME, configured: true, source: 'env' });
      return;
    }
    if (db.adminCredential) {
      res.json({ username: db.adminCredential.username, configured: true, source: 'claimed' });
      return;
    }
    res.json({ username: ADMIN_USERNAME, configured: false, source: 'unconfigured' });
  });

  app.post('/api/auth/admin/claim', (req, res) => {
    const db = readDb();
    if (getAdminEnvPassword().length > 0 || db.adminCredential !== null) {
      res.status(409).json({ error: 'Administrator password is already configured.' });
      return;
    }
    const { username, password } = req.body as { username?: string; password?: string };
    const cleanUser = (username || ADMIN_USERNAME).trim().toLowerCase();
    if (cleanUser !== ADMIN_USERNAME.toLowerCase()) {
      res.status(400).json({ error: `Administrator username must be "${ADMIN_USERNAME}".` });
      return;
    }
    if (typeof password !== 'string' || password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters long.' });
      return;
    }
    db.adminCredential = {
      username: ADMIN_USERNAME,
      passwordHash: hashPassword(password),
      claimedAt: new Date().toISOString(),
    };
    writeDb(db);

    const token = createSessionToken({
      sub: 'admin',
      username: ADMIN_USERNAME,
      role: 'admin',
    });
    res.status(201).json({
      token,
      user: { id: 'admin', username: ADMIN_USERNAME, role: 'admin' },
    });
  });

  app.post('/api/auth/admin/login', (req, res) => {
    const db = readDb();
    const { username, password } = req.body as { username?: string; password?: string };
    if (typeof username !== 'string' || typeof password !== 'string' || !password) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }
    const cleanUser = username.trim().toLowerCase();
    if (cleanUser !== ADMIN_USERNAME.toLowerCase()) {
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }

    const envPass = getAdminEnvPassword();
    let valid = false;
    if (envPass.length > 0) {
      valid = safeEqualStrings(password, envPass);
    } else if (db.adminCredential) {
      valid = verifyPassword(password, db.adminCredential.passwordHash);
    } else {
      res.status(400).json({ error: 'Admin password has not been configured yet.' });
      return;
    }

    if (!valid) {
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }

    const token = createSessionToken({
      sub: 'admin',
      username: ADMIN_USERNAME,
      role: 'admin',
    });
    res.json({
      token,
      user: { id: 'admin', username: ADMIN_USERNAME, role: 'admin' },
    });
  });

  app.post('/api/auth/register', (req, res) => {
    const db = readDb();
    const { username, email, password } = req.body as {
      username?: string;
      email?: string;
      password?: string;
    };
    const cleanUsername = (username || '').trim();
    const cleanEmail = (email || '').trim().toLowerCase();
    if (cleanUsername.length < 2 || cleanUsername.length > 40) {
      res.status(400).json({ error: 'Username must be between 2 and 40 characters.' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }
    if (typeof password !== 'string' || password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters long.' });
      return;
    }
    if (cleanUsername.toLowerCase() === ADMIN_USERNAME.toLowerCase()) {
      res.status(400).json({ error: 'That username is reserved.' });
      return;
    }
    if (db.users.some((u) => u.email === cleanEmail || u.username.toLowerCase() === cleanUsername.toLowerCase())) {
      res.status(409).json({ error: 'An account with this email or username already exists.' });
      return;
    }

    const newUser = {
      id: crypto.randomUUID(),
      username: cleanUsername,
      email: cleanEmail,
      passwordHash: hashPassword(password),
      status: 'active' as const,
      createdAt: new Date().toISOString(),
    };
    db.users.push(newUser);
    writeDb(db);

    const token = createSessionToken({
      sub: newUser.id,
      username: newUser.username,
      role: 'user',
    });
    res.status(201).json({
      token,
      user: { id: newUser.id, username: newUser.username, email: newUser.email, role: 'user' },
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const db = readDb();
    const { identifier, password } = req.body as { identifier?: string; password?: string };
    if (typeof identifier !== 'string' || typeof password !== 'string' || !identifier.trim() || !password) {
      res.status(400).json({ error: 'Email/username and password are required.' });
      return;
    }
    const lookup = identifier.trim().toLowerCase();
    const user = db.users.find((u) => u.email === lookup || u.username.toLowerCase() === lookup);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      res.status(401).json({ error: 'Invalid login credentials.' });
      return;
    }
    if (user.status === 'suspended') {
      res.status(403).json({ error: 'Your account has been suspended by the administrator.' });
      return;
    }
    const token = createSessionToken({
      sub: user.id,
      username: user.username,
      role: 'user',
    });
    res.json({
      token,
      user: { id: user.id, username: user.username, email: user.email, role: 'user' },
    });
  });

  app.get('/api/auth/me', (req: AuthRequest, res) => {
    const db = readDb();
    if (!req.auth) {
      res.json({ user: null, serverNow: Date.now() });
      return;
    }
    if (req.auth.role === 'admin') {
      res.json({
        user: { id: 'admin', username: req.auth.username, role: 'admin' },
        serverNow: Date.now(),
      });
      return;
    }
    const account = db.users.find((u) => u.id === req.auth?.sub);
    if (!account || account.status === 'suspended') {
      res.status(401).json({ user: null, error: 'Account inactive or suspended.', serverNow: Date.now() });
      return;
    }
    res.json({
      user: { id: account.id, username: account.username, email: account.email, role: 'user' },
      serverNow: Date.now(),
    });
  });

  // =========================================================================
  // PUBLIC CATALOG, SETTINGS, POSTERS & CONTACT ROUTES
  // =========================================================================

  app.get('/api/settings/public', (_req, res) => {
    const db = readDb();
    res.json({
      settings: sanitizePublicSettings(db.settings),
      serverNow: Date.now(),
    });
  });

  app.get('/api/categories', (_req, res) => {
    const db = readDb();
    const counts = new Map<string, number>();
    for (const m of db.movies) {
      if (isMovieAvailableNow(m).available) {
        counts.set(m.categoryId, (counts.get(m.categoryId) || 0) + 1);
      }
    }
    const categories = db.categories.map((c) => ({
      ...c,
      movieCount: counts.get(c.id) || 0,
    }));
    res.json({ categories, serverNow: Date.now() });
  });

  app.get('/api/movies', (req, res) => {
    const db = readDb();
    const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const categoryFilter = typeof req.query.category === 'string' ? req.query.category.trim().toLowerCase() : '';
    const languageFilter = typeof req.query.language === 'string' ? req.query.language.trim().toLowerCase() : '';
    const qualityFilter = typeof req.query.quality === 'string' ? req.query.quality.trim().toLowerCase() : '';
    const sort = typeof req.query.sort === 'string' ? req.query.sort : 'latest';

    let list = db.movies.filter((m) => isMovieAvailableNow(m).available);

    if (categoryFilter && categoryFilter !== 'all') {
      list = list.filter((m) => {
        const cat = categoriesMap.get(m.categoryId);
        return m.categoryId === categoryFilter || cat?.slug === categoryFilter;
      });
    }
    if (languageFilter && languageFilter !== 'all') {
      list = list.filter((m) => m.language.toLowerCase().includes(languageFilter));
    }
    if (qualityFilter && qualityFilter !== 'all') {
      list = list.filter((m) => m.quality.toLowerCase().includes(qualityFilter));
    }
    if (q) {
      list = list.filter((m) => {
        const catName = categoriesMap.get(m.categoryId)?.name.toLowerCase() || '';
        return (
          m.title.toLowerCase().includes(q) ||
          m.description.toLowerCase().includes(q) ||
          m.language.toLowerCase().includes(q) ||
          catName.includes(q) ||
          String(m.releaseYear).includes(q)
        );
      });
    }

    if (sort === 'downloads') {
      list.sort((a, b) => b.downloadsCount - a.downloadsCount);
    } else if (sort === 'year') {
      list.sort((a, b) => b.releaseYear - a.releaseYear);
    } else {
      list.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
    }

    res.json({
      movies: list.map((m) => formatPublicMovie(m, categoriesMap)),
      serverNow: Date.now(),
    });
  });

  app.get('/api/movies/:id', (req: AuthRequest, res) => {
    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }
    const isAdmin = req.auth?.role === 'admin';
    const avail = isMovieAvailableNow(movie);
    if (!isAdmin && !avail.available) {
      res.status(404).json({ error: avail.reason || 'Movie is not currently available.' });
      return;
    }
    const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
    res.json({
      movie: formatPublicMovie(movie, categoriesMap),
      serverNow: Date.now(),
    });
  });

  app.get('/api/posters/:filename', (req, res) => {
    const resolved = resolveSafeFilePath(POSTERS_DIR, req.params.filename);
    if (!resolved || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Poster not found.' });
      return;
    }
    res.sendFile(resolved);
  });

  app.post('/api/contact', (req, res) => {
    const { name, email, subject, message } = req.body as {
      name?: string;
      email?: string;
      subject?: string;
      message?: string;
    };
    if (
      typeof name !== 'string' ||
      typeof email !== 'string' ||
      typeof subject !== 'string' ||
      typeof message !== 'string' ||
      !name.trim() ||
      !email.trim() ||
      !message.trim()
    ) {
      res.status(400).json({ error: 'Name, email, and message are required.' });
      return;
    }
    const db = readDb();
    const entry = {
      id: crypto.randomUUID(),
      name: name.trim().slice(0, 120),
      email: email.trim().slice(0, 160),
      subject: (subject.trim() || 'General Inquiry').slice(0, 200),
      message: message.trim().slice(0, 3000),
      read: false,
      createdAt: new Date().toISOString(),
    };
    db.contactMessages.unshift(entry);
    writeDb(db);
    res.status(201).json({ success: true, id: entry.id });
  });

  // =========================================================================
  // THREE-HOUR ACCESS SYSTEM, STREAMING & SECURE DOWNLOADS
  // =========================================================================

  function findActiveOrLatestPass(db: ReturnType<typeof readDb>, movieId: string, subjectId: string): AccessPass | undefined {
    return db.accessPasses.find((p) => p.movieId === movieId && p.subjectId === subjectId);
  }

  function serializePassStatus(pass: AccessPass | undefined, serverNow: number) {
    if (!pass) {
      return {
        hasPass: false,
        status: 'none' as const,
        grantedAt: null,
        expiresAt: null,
        remainingSeconds: 0,
        lastPlaybackSeconds: 0,
      };
    }
    if (pass.revoked) {
      return {
        hasPass: true,
        status: 'revoked' as const,
        passId: pass.id,
        grantedAt: pass.grantedAt,
        expiresAt: pass.expiresAt,
        remainingSeconds: 0,
        lastPlaybackSeconds: pass.lastPlaybackSeconds,
      };
    }
    if (serverNow >= pass.expiresAt) {
      return {
        hasPass: true,
        status: 'expired' as const,
        passId: pass.id,
        grantedAt: pass.grantedAt,
        expiresAt: pass.expiresAt,
        remainingSeconds: 0,
        lastPlaybackSeconds: pass.lastPlaybackSeconds,
      };
    }
    return {
      hasPass: true,
      status: 'active' as const,
      passId: pass.id,
      grantedAt: pass.grantedAt,
      expiresAt: pass.expiresAt,
      remainingSeconds: Math.max(0, Math.floor((pass.expiresAt - serverNow) / 1000)),
      lastPlaybackSeconds: pass.lastPlaybackSeconds,
    };
  }

  app.get('/api/movies/:id/access-status', (req: AuthRequest, res) => {
    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }
    const serverNow = Date.now();
    const subject = resolveViewerSubject(req);
    if (!subject) {
      res.json({
        access: serializePassStatus(undefined, serverNow),
        requireLogin: db.settings.requireLoginForAccess,
        serverNow,
      });
      return;
    }
    const pass = findActiveOrLatestPass(db, movie.id, subject.subjectId);
    res.json({
      access: serializePassStatus(pass, serverNow),
      requireLogin: db.settings.requireLoginForAccess,
      serverNow,
    });
  });

  app.post('/api/movies/:id/request-access', (req: AuthRequest, res) => {
    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }

    const isAdmin = req.auth?.role === 'admin';
    const avail = isMovieAvailableNow(movie);
    if (!isAdmin && !avail.available) {
      res.status(403).json({ error: avail.reason || 'This movie is currently unavailable.' });
      return;
    }

    if (db.settings.requireLoginForAccess && !req.auth) {
      res.status(401).json({ error: 'Please sign in to activate temporary access for this movie.' });
      return;
    }

    if (req.auth && req.auth.role === 'user') {
      const account = db.users.find((u) => u.id === req.auth?.sub);
      if (!account || account.status === 'suspended') {
        res.status(403).json({ error: 'Your user account is suspended or unavailable.' });
        return;
      }
    }

    const subject = resolveViewerSubject(req);
    if (!subject) {
      res.status(400).json({ error: 'Missing viewer session identifier.' });
      return;
    }

    const serverNow = Date.now();
    const existing = findActiveOrLatestPass(db, movie.id, subject.subjectId);
    const durationMins = movie.accessDurationMinutes || db.settings.defaultAccessMinutes || 180;
    const durationMs = durationMins * 60 * 1000;

    if (existing) {
      if (existing.revoked && !isAdmin) {
        res.status(403).json({
          error: 'Access to this movie has been revoked by the administrator.',
          access: serializePassStatus(existing, serverNow),
          serverNow,
        });
        return;
      }
      if (!existing.revoked && serverNow < existing.expiresAt) {
        res.json({
          access: serializePassStatus(existing, serverNow),
          serverNow,
        });
        return;
      }
      if (!isAdmin && !db.settings.allowSelfRenewalAfterExpiry) {
        res.status(403).json({
          error: 'Your temporary access window has expired. Contact the administrator to renew access.',
          access: serializePassStatus(existing, serverNow),
          serverNow,
        });
        return;
      }
      // Renew pass (admin or self-renewal enabled)
      existing.grantedAt = serverNow;
      existing.expiresAt = serverNow + durationMs;
      existing.revoked = false;
      existing.revokedAt = null;
      existing.updatedAt = serverNow;
      writeDb(db);
      res.json({
        access: serializePassStatus(existing, serverNow),
        serverNow,
      });
      return;
    }

    const newPass: AccessPass = {
      id: crypto.randomUUID(),
      movieId: movie.id,
      subjectId: subject.subjectId,
      subjectLabel: subject.label,
      grantedAt: serverNow,
      expiresAt: serverNow + durationMs,
      revoked: false,
      revokedAt: null,
      lastPlaybackSeconds: 0,
      updatedAt: serverNow,
    };
    db.accessPasses.unshift(newPass);
    writeDb(db);

    res.status(201).json({
      access: serializePassStatus(newPass, serverNow),
      serverNow,
    });
  });

  app.post('/api/movies/:id/playback-progress', (req: AuthRequest, res) => {
    const db = readDb();
    const subject = resolveViewerSubject(req);
    if (!subject) {
      res.status(400).json({ error: 'Missing viewer identifier.' });
      return;
    }
    const pass = findActiveOrLatestPass(db, req.params.id, subject.subjectId);
    const serverNow = Date.now();
    if (!pass || pass.revoked || serverNow >= pass.expiresAt) {
      res.status(403).json({ error: 'No active access pass.', serverNow });
      return;
    }
    const seconds = Number((req.body as { seconds?: number })?.seconds);
    if (!Number.isFinite(seconds) || seconds < 0) {
      res.status(400).json({ error: 'Invalid playback position.' });
      return;
    }
    pass.lastPlaybackSeconds = Math.floor(seconds * 10) / 10;
    pass.updatedAt = serverNow;
    writeDb(db);
    res.json({ ok: true, lastPlaybackSeconds: pass.lastPlaybackSeconds, serverNow });
  });

  app.post('/api/movies/:id/authorize-stream', (req: AuthRequest, res) => {
    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }
    const isAdmin = req.auth?.role === 'admin';
    const avail = isMovieAvailableNow(movie);
    if (!isAdmin && !avail.available) {
      res.status(403).json({ error: avail.reason || 'Movie unavailable.' });
      return;
    }
    const subject = resolveViewerSubject(req);
    if (!subject) {
      res.status(401).json({ error: 'Viewer session required.' });
      return;
    }
    const serverNow = Date.now();
    const pass = findActiveOrLatestPass(db, movie.id, subject.subjectId);
    if (!pass || pass.revoked || serverNow >= pass.expiresAt) {
      res.status(403).json({
        error: pass?.revoked
          ? 'Access was revoked by the administrator.'
          : 'Temporary access has expired or has not been activated.',
        access: serializePassStatus(pass, serverNow),
        serverNow,
      });
      return;
    }

    movie.viewsCount += 1;
    writeDb(db);

    const ticketExp = Math.min(pass.expiresAt, serverNow + 15 * 60 * 1000);
    const ticket = createMediaTicket({
      movieId: movie.id,
      passId: pass.id,
      subjectId: subject.subjectId,
      purpose: 'stream',
      exp: ticketExp,
    });

    res.json({
      streamUrl: `/api/stream/${movie.id}?ticket=${encodeURIComponent(ticket)}`,
      lastPlaybackSeconds: pass.lastPlaybackSeconds,
      access: serializePassStatus(pass, serverNow),
      serverNow,
    });
  });

  app.get('/api/stream/:id', (req, res) => {
    const ticketStr = typeof req.query.ticket === 'string' ? req.query.ticket : '';
    const payload = verifyMediaTicket(ticketStr);
    if (!payload || payload.purpose !== 'stream' || payload.movieId !== req.params.id) {
      res.status(403).json({ error: 'Invalid or expired streaming ticket.' });
      return;
    }

    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }

    const serverNow = Date.now();
    const pass = db.accessPasses.find((p) => p.id === payload.passId && p.movieId === movie.id);
    if (!pass || pass.revoked || serverNow >= pass.expiresAt) {
      res.status(403).json({ error: 'Movie access window has expired or been revoked.' });
      return;
    }

    const filePath = resolveSafeFilePath(MOVIES_DIR, movie.videoFilename);
    if (!filePath || !fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Movie media file not found on storage.' });
      return;
    }

    const stat = fs.statSync(filePath);
    const fileSize = stat.size;
    const range = req.headers.range;
    const contentType = movie.videoMimeType || 'video/mp4';

    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'no-store');

    if (range) {
      const match = /^bytes=(\d+)-(\d*)$/.exec(range.trim());
      if (!match) {
        res.status(416).setHeader('Content-Range', `bytes */${fileSize}`).end();
        return;
      }
      const start = Number.parseInt(match[1], 10);
      const requestedEnd = match[2] ? Number.parseInt(match[2], 10) : Math.min(start + 2 * 1024 * 1024 - 1, fileSize - 1);
      const end = Math.min(requestedEnd, fileSize - 1);

      if (start >= fileSize || start > end || Number.isNaN(start) || Number.isNaN(end)) {
        res.status(416).setHeader('Content-Range', `bytes */${fileSize}`).end();
        return;
      }

      const chunkSize = end - start + 1;
      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${fileSize}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': chunkSize,
        'Content-Type': contentType,
      });
      fs.createReadStream(filePath, { start, end }).pipe(res);
      return;
    }

    res.writeHead(200, {
      'Content-Length': fileSize,
      'Content-Type': contentType,
      'Accept-Ranges': 'bytes',
    });
    fs.createReadStream(filePath).pipe(res);
  });

  app.post('/api/movies/:id/authorize-download', (req: AuthRequest, res) => {
    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }
    const isAdmin = req.auth?.role === 'admin';
    const avail = isMovieAvailableNow(movie);
    if (!isAdmin && !avail.available) {
      res.status(403).json({ error: avail.reason || 'Movie unavailable for download.' });
      return;
    }
    const subject = resolveViewerSubject(req);
    if (!subject) {
      res.status(401).json({ error: 'Viewer session required.' });
      return;
    }
    const serverNow = Date.now();
    const pass = findActiveOrLatestPass(db, movie.id, subject.subjectId);
    if (!pass || pass.revoked || serverNow >= pass.expiresAt) {
      res.status(403).json({
        error: pass?.revoked
          ? 'Download access was revoked by the administrator.'
          : 'Temporary access has expired or has not been activated.',
        access: serializePassStatus(pass, serverNow),
        serverNow,
      });
      return;
    }

    const filePath = resolveSafeFilePath(MOVIES_DIR, movie.videoFilename);
    if (!filePath || !fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Media file not found on server storage.' });
      return;
    }
    const stat = fs.statSync(filePath);
    const ext = path.extname(movie.videoFilename) || '.mp4';
    const safeTitle = movie.title.replace(/[^a-zA-Z0-9._-]+/g, '_');

    const ticketExp = Math.min(pass.expiresAt, serverNow + 30 * 60 * 1000);
    const ticket = createMediaTicket({
      movieId: movie.id,
      passId: pass.id,
      subjectId: subject.subjectId,
      purpose: 'download',
      exp: ticketExp,
    });

    res.json({
      downloadUrl: `/api/download/${movie.id}?ticket=${encodeURIComponent(ticket)}`,
      filename: `${safeTitle}_${movie.quality.replace(/\s+/g, '_')}${ext}`,
      fileSizeBytes: stat.size,
      access: serializePassStatus(pass, serverNow),
      serverNow,
    });
  });

  app.get('/api/download/:id', (req, res) => {
    const ticketStr = typeof req.query.ticket === 'string' ? req.query.ticket : '';
    const payload = verifyMediaTicket(ticketStr);
    if (!payload || payload.purpose !== 'download' || payload.movieId !== req.params.id) {
      res.status(403).json({ error: 'Invalid or expired download authorization ticket.' });
      return;
    }

    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }

    const serverNow = Date.now();
    const pass = db.accessPasses.find((p) => p.id === payload.passId && p.movieId === movie.id);
    if (!pass || pass.revoked || serverNow >= pass.expiresAt) {
      res.status(403).json({ error: 'Access pass expired or revoked.' });
      return;
    }

    const filePath = resolveSafeFilePath(MOVIES_DIR, movie.videoFilename);
    if (!filePath || !fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Media file missing.' });
      return;
    }

    const stat = fs.statSync(filePath);
    const fileSize = stat.size;
    const ext = path.extname(movie.videoFilename) || '.mp4';
    const safeTitle = movie.title.replace(/[^a-zA-Z0-9._-]+/g, '_');
    const filename = `${safeTitle}${ext}`;

    const range = req.headers.range;
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);

    if (range) {
      const match = /^bytes=(\d+)-(\d*)$/.exec(range.trim());
      if (!match) {
        res.status(416).setHeader('Content-Range', `bytes */${fileSize}`).end();
        return;
      }
      const start = Number.parseInt(match[1], 10);
      const end = match[2] ? Math.min(Number.parseInt(match[2], 10), fileSize - 1) : fileSize - 1;
      if (start >= fileSize || start > end) {
        res.status(416).setHeader('Content-Range', `bytes */${fileSize}`).end();
        return;
      }
      if (start === 0) {
        movie.downloadsCount += 1;
        writeDb(db);
      }
      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${fileSize}`,
        'Content-Length': end - start + 1,
        'Content-Type': movie.videoMimeType || 'video/mp4',
      });
      fs.createReadStream(filePath, { start, end }).pipe(res);
      return;
    }

    movie.downloadsCount += 1;
    writeDb(db);

    res.writeHead(200, {
      'Content-Length': fileSize,
      'Content-Type': movie.videoMimeType || 'video/mp4',
    });
    fs.createReadStream(filePath).pipe(res);
  });

  // =========================================================================
  // PRIVATE ADMIN ROUTES (strictly protected by requireAdmin)
  // =========================================================================

  app.get('/api/admin/stats', requireAdmin, (_req, res) => {
    const db = readDb();
    const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
    const totalStorageBytes = db.movies.reduce((acc, m) => acc + (m.fileSizeBytes || 0), 0);
    const totalDownloads = db.movies.reduce((acc, m) => acc + (m.downloadsCount || 0), 0);
    const now = Date.now();
    const activePassesCount = db.accessPasses.filter((p) => !p.revoked && p.expiresAt > now).length;

    const mostDownloaded = [...db.movies]
      .sort((a, b) => b.downloadsCount - a.downloadsCount)
      .slice(0, 5)
      .map((m) => formatPublicMovie(m, categoriesMap));

    const recentMovies = [...db.movies]
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
      .slice(0, 5)
      .map((m) => formatPublicMovie(m, categoriesMap));

    res.json({
      stats: {
        totalMovies: db.movies.length,
        publishedMovies: db.movies.filter((m) => m.published).length,
        totalStorageBytes,
        totalUsers: db.users.length,
        totalDownloads,
        activePassesCount,
        unreadMessages: db.contactMessages.filter((m) => !m.read).length,
      },
      mostDownloaded,
      recentMovies,
      serverNow: now,
    });
  });

  app.get('/api/admin/movies', requireAdmin, (_req, res) => {
    const db = readDb();
    const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
    const movies = [...db.movies]
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
      .map((m) => formatPublicMovie(m, categoriesMap));
    res.json({ movies, serverNow: Date.now() });
  });

  app.post('/api/admin/movies', requireAdmin, (req, res) => {
    const upload = createUploadMiddleware().fields([
      { name: 'video', maxCount: 1 },
      { name: 'poster', maxCount: 1 },
    ]);

    upload(req, res, (err) => {
      const files = req.files as Record<string, Express.Multer.File[]> | undefined;
      if (err) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: err.message || 'Upload failed.' });
        return;
      }

      const videoFile = files?.video?.[0];
      const posterFile = files?.poster?.[0];

      if (!videoFile) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: 'A movie video file is required.' });
        return;
      }

      const db = readDb();
      const body = req.body as Record<string, string | undefined>;
      const title = (body.title || '').trim();
      const description = (body.description || '').trim();
      const categoryId = (body.categoryId || '').trim();
      const releaseYear = Number.parseInt(body.releaseYear || '', 10);
      const language = (body.language || '').trim();
      const duration = (body.duration || '').trim();
      const quality = (body.quality || '1080p Full HD').trim();
      const accessDurationMinutes = Number.parseInt(body.accessDurationMinutes || '', 10) || db.settings.defaultAccessMinutes || 180;
      const availableFrom = body.availableFrom && body.availableFrom.trim() ? new Date(body.availableFrom).toISOString() : null;
      const availableUntil = body.availableUntil && body.availableUntil.trim() ? new Date(body.availableUntil).toISOString() : null;
      const published = body.published !== 'false';
      const featured = body.featured === 'true';

      if (!title || !description || !language || !duration || Number.isNaN(releaseYear)) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: 'Title, description, release year, language, and duration are required.' });
        return;
      }

      if (!db.categories.some((c) => c.id === categoryId)) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: 'Selected category does not exist.' });
        return;
      }

      if (!posterFile) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: 'A movie poster image is required.' });
        return;
      }

      if (featured) {
        for (const existing of db.movies) {
          existing.featured = false;
        }
      }

      const nowIso = new Date().toISOString();
      const newMovie: Movie = {
        id: `mov-${crypto.randomUUID().slice(0, 8)}`,
        title,
        description,
        categoryId,
        releaseYear,
        language,
        duration,
        quality,
        posterUrl: `/api/posters/${posterFile.filename}`,
        videoFilename: videoFile.filename,
        videoMimeType: videoFile.mimetype === 'application/octet-stream' ? 'video/mp4' : videoFile.mimetype,
        fileSizeBytes: videoFile.size,
        accessDurationMinutes: Math.max(1, accessDurationMinutes),
        availableFrom,
        availableUntil,
        published,
        featured,
        downloadsCount: 0,
        viewsCount: 0,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      db.movies.unshift(newMovie);
      writeDb(db);

      const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
      res.status(201).json({ movie: formatPublicMovie(newMovie, categoriesMap) });
    });
  });

  app.put('/api/admin/movies/:id', requireAdmin, (req, res) => {
    const upload = createUploadMiddleware().fields([
      { name: 'video', maxCount: 1 },
      { name: 'poster', maxCount: 1 },
    ]);

    upload(req, res, (err) => {
      const files = req.files as Record<string, Express.Multer.File[]> | undefined;
      if (err) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: err.message || 'File update failed.' });
        return;
      }

      const db = readDb();
      const movie = db.movies.find((m) => m.id === req.params.id);
      if (!movie) {
        cleanupUploadedFiles(files);
        res.status(404).json({ error: 'Movie not found.' });
        return;
      }

      const body = req.body as Record<string, string | undefined>;
      if (body.categoryId && !db.categories.some((c) => c.id === body.categoryId)) {
        cleanupUploadedFiles(files);
        res.status(400).json({ error: 'Invalid category.' });
        return;
      }

      if (body.title !== undefined && body.title.trim()) movie.title = body.title.trim();
      if (body.description !== undefined && body.description.trim()) movie.description = body.description.trim();
      if (body.categoryId !== undefined && body.categoryId.trim()) movie.categoryId = body.categoryId.trim();
      if (body.releaseYear !== undefined && !Number.isNaN(Number.parseInt(body.releaseYear, 10))) {
        movie.releaseYear = Number.parseInt(body.releaseYear, 10);
      }
      if (body.language !== undefined && body.language.trim()) movie.language = body.language.trim();
      if (body.duration !== undefined && body.duration.trim()) movie.duration = body.duration.trim();
      if (body.quality !== undefined && body.quality.trim()) movie.quality = body.quality.trim();
      if (body.accessDurationMinutes !== undefined) {
        const mins = Number.parseInt(body.accessDurationMinutes, 10);
        if (!Number.isNaN(mins) && mins >= 1) {
          movie.accessDurationMinutes = mins;
        }
      }
      if (body.availableFrom !== undefined) {
        movie.availableFrom = body.availableFrom.trim() ? new Date(body.availableFrom).toISOString() : null;
      }
      if (body.availableUntil !== undefined) {
        movie.availableUntil = body.availableUntil.trim() ? new Date(body.availableUntil).toISOString() : null;
      }
      if (body.published !== undefined) {
        movie.published = body.published === 'true';
      }
      if (body.featured !== undefined) {
        const isFeat = body.featured === 'true';
        if (isFeat) {
          for (const other of db.movies) other.featured = false;
        }
        movie.featured = isFeat;
      }

      const newPoster = files?.poster?.[0];
      if (newPoster) {
        deletePosterIfUploaded(movie.posterUrl);
        movie.posterUrl = `/api/posters/${newPoster.filename}`;
      }

      const newVideo = files?.video?.[0];
      if (newVideo) {
        deleteStoredFileIfOwned(MOVIES_DIR, movie.videoFilename);
        movie.videoFilename = newVideo.filename;
        movie.videoMimeType = newVideo.mimetype === 'application/octet-stream' ? 'video/mp4' : newVideo.mimetype;
        movie.fileSizeBytes = newVideo.size;
      }

      movie.updatedAt = new Date().toISOString();
      writeDb(db);

      const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
      res.json({ movie: formatPublicMovie(movie, categoriesMap) });
    });
  });

  app.patch('/api/admin/movies/:id/publish', requireAdmin, (req, res) => {
    const db = readDb();
    const movie = db.movies.find((m) => m.id === req.params.id);
    if (!movie) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }
    const published = (req.body as { published?: boolean })?.published;
    movie.published = typeof published === 'boolean' ? published : !movie.published;
    movie.updatedAt = new Date().toISOString();
    writeDb(db);
    const categoriesMap = new Map(db.categories.map((c) => [c.id, { name: c.name, slug: c.slug }]));
    res.json({ movie: formatPublicMovie(movie, categoriesMap) });
  });

  app.delete('/api/admin/movies/:id', requireAdmin, (req, res) => {
    const db = readDb();
    const idx = db.movies.findIndex((m) => m.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Movie not found.' });
      return;
    }
    const [removed] = db.movies.splice(idx, 1);
    deleteStoredFileIfOwned(MOVIES_DIR, removed.videoFilename);
    deletePosterIfUploaded(removed.posterUrl);
    db.accessPasses = db.accessPasses.filter((p) => p.movieId !== removed.id);
    writeDb(db);
    res.json({ success: true, id: removed.id });
  });

  // Categories CRUD
  app.get('/api/admin/categories', requireAdmin, (_req, res) => {
    const db = readDb();
    const counts = new Map<string, number>();
    for (const m of db.movies) {
      counts.set(m.categoryId, (counts.get(m.categoryId) || 0) + 1);
    }
    res.json({
      categories: db.categories.map((c) => ({ ...c, movieCount: counts.get(c.id) || 0 })),
    });
  });

  app.post('/api/admin/categories', requireAdmin, (req, res) => {
    const name = ((req.body as { name?: string })?.name || '').trim();
    if (name.length < 2 || name.length > 50) {
      res.status(400).json({ error: 'Category name must be between 2 and 50 characters.' });
      return;
    }
    const db = readDb();
    if (db.categories.some((c) => c.name.toLowerCase() === name.toLowerCase())) {
      res.status(409).json({ error: 'Category already exists.' });
      return;
    }
    const category = {
      id: `cat-${crypto.randomUUID().slice(0, 8)}`,
      name,
      slug: createUniqueCategorySlug(name, db.categories),
      createdAt: new Date().toISOString(),
    };
    db.categories.push(category);
    writeDb(db);
    res.status(201).json({ category: { ...category, movieCount: 0 } });
  });

  app.put('/api/admin/categories/:id', requireAdmin, (req, res) => {
    const name = ((req.body as { name?: string })?.name || '').trim();
    if (name.length < 2 || name.length > 50) {
      res.status(400).json({ error: 'Category name must be between 2 and 50 characters.' });
      return;
    }
    const db = readDb();
    const category = db.categories.find((c) => c.id === req.params.id);
    if (!category) {
      res.status(404).json({ error: 'Category not found.' });
      return;
    }
    if (db.categories.some((c) => c.name.toLowerCase() === name.toLowerCase() && c.id !== category.id)) {
      res.status(409).json({ error: 'Another category already has that name.' });
      return;
    }
    category.name = name;
    category.slug = createUniqueCategorySlug(name, db.categories, category.id);
    writeDb(db);
    res.json({ category });
  });

  app.delete('/api/admin/categories/:id', requireAdmin, (req, res) => {
    const db = readDb();
    const idx = db.categories.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Category not found.' });
      return;
    }
    const assignedMovies = db.movies.filter((m) => m.categoryId === req.params.id);
    if (assignedMovies.length > 0) {
      res.status(400).json({
        error: `Cannot delete category while ${assignedMovies.length} movie(s) belong to it. Reassign those movies first.`,
      });
      return;
    }
    db.categories.splice(idx, 1);
    writeDb(db);
    res.json({ success: true });
  });

  // Users & Access Pass Management
  app.get('/api/admin/users', requireAdmin, (_req, res) => {
    const db = readDb();
    const moviesMap = new Map(db.movies.map((m) => [m.id, m.title]));
    const serverNow = Date.now();
    res.json({
      users: db.users.map(sanitizeUserForAdmin),
      passes: db.accessPasses.map((p) => ({
        ...p,
        movieTitle: moviesMap.get(p.movieId) || 'Deleted Movie',
        status: p.revoked ? 'revoked' : serverNow >= p.expiresAt ? 'expired' : 'active',
        remainingSeconds: p.revoked ? 0 : Math.max(0, Math.floor((p.expiresAt - serverNow) / 1000)),
      })),
      serverNow,
    });
  });

  app.patch('/api/admin/users/:id/status', requireAdmin, (req, res) => {
    const db = readDb();
    const user = db.users.find((u) => u.id === req.params.id);
    if (!user) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    const status = (req.body as { status?: string })?.status;
    if (status !== 'active' && status !== 'suspended') {
      res.status(400).json({ error: 'Status must be active or suspended.' });
      return;
    }
    user.status = status;
    writeDb(db);
    res.json({ user: sanitizeUserForAdmin(user) });
  });

  app.post('/api/admin/access-passes/:id/revoke', requireAdmin, (req, res) => {
    const db = readDb();
    const pass = db.accessPasses.find((p) => p.id === req.params.id);
    if (!pass) {
      res.status(404).json({ error: 'Access pass not found.' });
      return;
    }
    const serverNow = Date.now();
    pass.revoked = true;
    pass.revokedAt = serverNow;
    pass.updatedAt = serverNow;
    writeDb(db);
    res.json({ pass, serverNow });
  });

  app.post('/api/admin/access-passes/:id/grant', requireAdmin, (req, res) => {
    const db = readDb();
    const pass = db.accessPasses.find((p) => p.id === req.params.id);
    if (!pass) {
      res.status(404).json({ error: 'Access pass not found.' });
      return;
    }
    const movie = db.movies.find((m) => m.id === pass.movieId);
    const customMinutes = Number.parseInt(String((req.body as { durationMinutes?: number })?.durationMinutes || ''), 10);
    const durationMinutes =
      !Number.isNaN(customMinutes) && customMinutes >= 1
        ? customMinutes
        : movie?.accessDurationMinutes || db.settings.defaultAccessMinutes || 180;

    const serverNow = Date.now();
    pass.revoked = false;
    pass.revokedAt = null;
    pass.grantedAt = serverNow;
    pass.expiresAt = serverNow + durationMinutes * 60 * 1000;
    pass.updatedAt = serverNow;
    writeDb(db);
    res.json({ pass, serverNow });
  });

  app.delete('/api/admin/access-passes/:id', requireAdmin, (req, res) => {
    const db = readDb();
    const idx = db.accessPasses.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Access pass not found.' });
      return;
    }
    db.accessPasses.splice(idx, 1);
    writeDb(db);
    res.json({ success: true });
  });

  // Website Settings & Contact Inbox
  app.get('/api/admin/settings', requireAdmin, (_req, res) => {
    const db = readDb();
    res.json({ settings: db.settings });
  });

  app.put('/api/admin/settings', requireAdmin, (req, res) => {
    const db = readDb();
    const body = req.body as Partial<typeof db.settings>;

    if (typeof body.siteName === 'string' && body.siteName.trim()) {
      db.settings.siteName = body.siteName.trim().slice(0, 80);
    }
    if (typeof body.tagline === 'string') {
      db.settings.tagline = body.tagline.trim().slice(0, 200);
    }
    if (typeof body.contactEmail === 'string' && body.contactEmail.trim()) {
      db.settings.contactEmail = body.contactEmail.trim().slice(0, 160);
    }
    if (typeof body.defaultAccessMinutes === 'number' && body.defaultAccessMinutes >= 1) {
      db.settings.defaultAccessMinutes = Math.floor(body.defaultAccessMinutes);
    }
    if (typeof body.requireLoginForAccess === 'boolean') {
      db.settings.requireLoginForAccess = body.requireLoginForAccess;
    }
    if (typeof body.allowSelfRenewalAfterExpiry === 'boolean') {
      db.settings.allowSelfRenewalAfterExpiry = body.allowSelfRenewalAfterExpiry;
    }
    if (typeof body.maxUploadMb === 'number' && body.maxUploadMb >= 50) {
      db.settings.maxUploadMb = Math.floor(body.maxUploadMb);
    }
    if (typeof body.adsenseEnabled === 'boolean') {
      db.settings.adsenseEnabled = body.adsenseEnabled;
    }
    if (typeof body.adsensePublisherId === 'string') {
      db.settings.adsensePublisherId = body.adsensePublisherId.trim().slice(0, 64);
    }
    if (typeof body.adsenseHomeSlotId === 'string') {
      db.settings.adsenseHomeSlotId = body.adsenseHomeSlotId.trim().slice(0, 64);
    }
    if (typeof body.adsenseFeedSlotId === 'string') {
      db.settings.adsenseFeedSlotId = body.adsenseFeedSlotId.trim().slice(0, 64);
    }
    if (typeof body.adsenseDetailSlotId === 'string') {
      db.settings.adsenseDetailSlotId = body.adsenseDetailSlotId.trim().slice(0, 64);
    }
    db.settings.updatedAt = new Date().toISOString();
    writeDb(db);
    res.json({ settings: db.settings });
  });

  app.get('/api/admin/messages', requireAdmin, (_req, res) => {
    const db = readDb();
    res.json({ messages: db.contactMessages });
  });

  app.patch('/api/admin/messages/:id/read', requireAdmin, (req, res) => {
    const db = readDb();
    const msg = db.contactMessages.find((m) => m.id === req.params.id);
    if (!msg) {
      res.status(404).json({ error: 'Message not found.' });
      return;
    }
    msg.read = true;
    writeDb(db);
    res.json({ message: msg });
  });

  // =========================================================================
  // VITE / STATIC FRONTEND SERVING
  // =========================================================================

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ROHIT MOVIES server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ROHIT MOVIES server:', err);
  process.exit(1);
});
