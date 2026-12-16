import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const WP_BASE_URL = 'https://www.shivapaswan.com.np/wp-json/wp/v2';
const ALLOWED_WP_HOST = 'www.shivapaswan.com.np';
const PORT = Number(process.env.PORT || 3000);
const CACHE_TTL_MS = 120 * 1000;
const MAX_MEDIA_BYTES = 5 * 1024 * 1024;
const MAX_SESSION_AGE_SEC = 7 * 24 * 60 * 60; // 7 days max auth_time before re-authentication
const ALLOWED_TOPICS = new Set(['new_posts', 'vacancies', 'see_neb_results', 'exam_routines']);

// Load projectId and public web apiKey from firebase-applet-config.json (no IAM required)
let firebaseProjectId = process.env.FIREBASE_PROJECT_ID || '';
let firebaseWebApiKey = process.env.FIREBASE_WEB_API_KEY || '';
try {
  const cfgPath = path.resolve(__dirname, 'firebase-applet-config.json');
  if (fs.existsSync(cfgPath)) {
    const parsedCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf-8')) as {
      projectId?: string;
      apiKey?: string;
    };
    if (parsedCfg.projectId && parsedCfg.projectId !== 'remixed-project-id') {
      firebaseProjectId = parsedCfg.projectId;
    }
    if (parsedCfg.apiKey && parsedCfg.apiKey.trim()) {
      firebaseWebApiKey = parsedCfg.apiKey.trim();
    }
  }
} catch {
  // Handled gracefully if config absent
}

const adminApp = firebaseProjectId
  ? getApps().length > 0
    ? getApp()
    : initializeApp({ projectId: firebaseProjectId })
  : null;
const adminAuth = adminApp ? getAuth(adminApp) : null;

interface CacheEntry<T> {
  data: T;
  expiresAt: number;
}

interface DeviceRegistration {
  tokenHash: string;
  platform: 'android' | 'ios' | 'web';
  topics: string[];
  updatedAt: string;
}

interface AuthenticatedRequest extends Request {
  authUid?: string;
  authSid?: string;
  authIat?: number;
  authEmail?: string;
  authEmailVerified?: boolean;
  authPicture?: string;
}

type WpRoleSlug =
  | 'administrator'
  | 'content_writer_manager'
  | 'editor'
  | 'author'
  | 'content_writer'
  | 'contributor'
  | 'subscriber';

interface WpCapabilities {
  canApplyWriter: boolean;
  canEditPosts: boolean;
  canUploadFiles: boolean;
  canPublishPosts: boolean;
  canEditOthersPosts: boolean;
  canPublishOthersPosts: boolean;
  canDeletePublishedPosts: boolean;
  canManageOptions: boolean;
  canManageWriters: boolean;
  canPublish: boolean;
  canEditOthers: boolean;
  canDeleteOthers: boolean;
  canManageTax: boolean;
}

interface WpSessionCreds {
  authHeader: string;
  wpUserId: number;
  wpUsername?: string;
  wpDisplayName: string;
  firstName?: string;
  lastName?: string;
  bio?: string;
  wpPhotoUrl?: string;
  wpEmail?: string;
  wpRole: WpRoleSlug;
  wpRoleRaw: string;
  wpRoleLabel: string;
  wpRoles: string[];
  capabilities: WpCapabilities;
  cwmWriterStatus: string;
  cwmUserStatus: string;
  cwmRejectionType?: string | null;
  cwmRejectionDays?: number | null;
  cwmRejectionExpires?: number | null;
  cwmRejectionReason?: string | null;
  cwmApprovalNote?: string | null;
  seoPluginDetected: 'rank_math' | 'standard';
  customPluginActive: boolean;
  connectedAt: string;
  currentSid?: string;
  activeDevicesCount?: number;
  twoFactorEnabled?: boolean;
  twoFactorMethod?: 'totp' | 'email';
  hasLocalPassword?: boolean;
}

const CMS_UPLOAD_ROOT = path.resolve(__dirname, 'uploads', 'cms');
if (!fs.existsSync(CMS_UPLOAD_ROOT)) {
  fs.mkdirSync(CMS_UPLOAD_ROOT, { recursive: true });
}
const AVATAR_UPLOAD_ROOT = path.resolve(__dirname, 'uploads', 'avatars');
if (!fs.existsSync(AVATAR_UPLOAD_ROOT)) {
  fs.mkdirSync(AVATAR_UPLOAD_ROOT, { recursive: true });
}

const apiCache = new Map<string, CacheEntry<unknown>>();
const rateLimitStore = new Map<string, { count: number; resetAt: number }>();
const dispatchRateLimitStore = new Map<string, { count: number; resetAt: number }>();
const authActionRateLimitStore = new Map<string, { count: number; resetAt: number }>();
const wpLoginFailStore = new Map<string, { count: number; lockedUntil: number }>();
const wpSessionsByUid = new Map<string, WpSessionCreds>();
const wpSessionsBySid = new Map<string, WpSessionCreds>();
const revokedAppSids = new Set<string>();

function storeWpSession(uidKey: string, session: WpSessionCreds): void {
  wpSessionsByUid.set(uidKey, session);
  if (session.wpUserId > 0) {
    wpSessionsByUid.set(`wp:${session.wpUserId}`, session);
  }
  if (session.currentSid) {
    wpSessionsBySid.set(session.currentSid, session);
  }
}

function summarizeDeviceFromUserAgent(ua: string): { deviceName: string; platform: string } {
  const lower = ua.toLowerCase();
  let browser = 'Browser';
  if (lower.includes('shivablogflutter') || lower.includes('dart/')) browser = 'Shiva Blog App';
  else if (lower.includes('edg/')) browser = 'Edge';
  else if (lower.includes('chrome/') && !lower.includes('edg/')) browser = 'Chrome';
  else if (lower.includes('firefox/')) browser = 'Firefox';
  else if (lower.includes('safari/') && !lower.includes('chrome/')) browser = 'Safari';

  let os = 'Web';
  let platform = 'web';
  if (lower.includes('android')) {
    os = 'Android';
    platform = 'android';
  } else if (lower.includes('iphone') || lower.includes('ipad') || lower.includes('ios')) {
    os = 'iOS';
    platform = 'ios';
  } else if (lower.includes('windows')) {
    os = 'Windows';
  } else if (lower.includes('macintosh') || lower.includes('mac os')) {
    os = 'macOS';
  } else if (lower.includes('linux')) {
    os = 'Linux';
  }
  return {
    deviceName: browser === 'Shiva Blog App' ? `Shiva Blog (${os})` : `${browser} on ${os}`,
    platform,
  };
}

function extractClientDeviceHeaders(req: Request): Record<string, string> {
  const ua = String(req.headers['user-agent'] || '').slice(0, 240);
  const inferred = summarizeDeviceFromUserAgent(ua);
  const rawName = String(req.headers['x-device-name'] || '')
    .replace(/[\r\n<>]/g, ' ')
    .trim()
    .slice(0, 90);
  const rawPlat = String(req.headers['x-device-platform'] || '')
    .trim()
    .toLowerCase();
  const safePlatform = ['android', 'ios', 'web'].includes(rawPlat) ? rawPlat : inferred.platform;
  const clientIp = (req.ip || req.socket.remoteAddress || '').slice(0, 64);

  return {
    'X-Device-Name': rawName || inferred.deviceName,
    'X-Device-Platform': safePlatform,
    ...(clientIp ? { 'X-Forwarded-For': clientIp } : {}),
  };
}
const serverAuditTrail: Array<{
  id: string;
  actorUidHash: string;
  action: string;
  target: string;
  summary: string;
  at: string;
}> = [];
const revokedBeforeByUid = new Map<string, number>();
const deviceRegistryByUid = new Map<string, Map<string, DeviceRegistration>>();
const userNotificationPrefs = new Map<string, Record<string, boolean>>();

function privacyHash(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex').slice(0, 12);
}

function rateLimitMiddleware(req: Request, res: Response, next: NextFunction): void {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = 60 * 1000;
  const maxRequests = 90;

  const existing = rateLimitStore.get(clientIp);
  if (!existing || now > existing.resetAt) {
    rateLimitStore.set(clientIp, { count: 1, resetAt: now + windowMs });
    next();
    return;
  }

  if (existing.count >= maxRequests) {
    const retryAfterSec = Math.ceil((existing.resetAt - now) / 1000);
    res.setHeader('Retry-After', String(retryAfterSec));
    res.status(429).json({
      error: 'Too many requests. Please wait a moment before refreshing.',
      retryAfterSeconds: retryAfterSec,
    });
    return;
  }

  existing.count += 1;
  next();
}

function strictDispatchRateLimit(req: Request, res: Response, next: NextFunction): void {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = 60 * 1000;
  const maxRequests = 12;

  const existing = dispatchRateLimitStore.get(clientIp);
  if (!existing || now > existing.resetAt) {
    dispatchRateLimitStore.set(clientIp, { count: 1, resetAt: now + windowMs });
    next();
    return;
  }

  if (existing.count >= maxRequests) {
    const retryAfterSec = Math.ceil((existing.resetAt - now) / 1000);
    res.setHeader('Retry-After', String(retryAfterSec));
    res.status(429).json({
      error: 'Notification dispatch rate limit exceeded.',
      retryAfterSeconds: retryAfterSec,
    });
    return;
  }

  existing.count += 1;
  next();
}

function strictActionRateLimit(scope: string, maxRequests: number, label: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const key = `${scope}:${clientIp}`;
    const now = Date.now();
    const windowMs = 60 * 1000;

    const existing = authActionRateLimitStore.get(key);
    if (!existing || now > existing.resetAt) {
      authActionRateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }

    if (existing.count >= maxRequests) {
      const retryAfterSec = Math.ceil((existing.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: `Too many ${label} attempts. Please wait ${retryAfterSec}s before trying again.`,
        retryAfterSeconds: retryAfterSec,
      });
      return;
    }

    existing.count += 1;
    next();
  };
}

const APP_SESSION_SECRET = process.env.APP_SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const WP_CRED_AES_KEY = crypto.createHash('sha256').update(APP_SESSION_SECRET).digest();

function sealWpAuthHeader(rawHeader: string): string {
  if (!rawHeader || rawHeader.startsWith('encv1.')) return rawHeader;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', WP_CRED_AES_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(rawHeader, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `encv1.${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

function openWpAuthHeader(storedHeader: string): string {
  if (!storedHeader || !storedHeader.startsWith('encv1.')) return storedHeader;
  const parts = storedHeader.split('.');
  if (parts.length !== 4) return '';
  try {
    const iv = Buffer.from(parts[1], 'base64url');
    const tag = Buffer.from(parts[2], 'base64url');
    const ciphertext = Buffer.from(parts[3], 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', WP_CRED_AES_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

function issueAppWpBearerToken(session: WpSessionCreds): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payloadObj = {
    sub: `wp:${session.wpUserId}`,
    wpUserId: session.wpUserId,
    sid: session.currentSid || '',
    email: session.wpEmail || '',
    displayName: session.wpDisplayName,
    iat: nowSec,
    exp: nowSec + MAX_SESSION_AGE_SEC,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', APP_SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `appwp1.${payloadB64}.${sigB64}`;
}

function verifyAppWpBearerToken(token: string): {
  uid: string;
  sid: string;
  iat: number;
  email: string;
  expired?: boolean;
  revoked?: boolean;
} | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'appwp1') return null;
  const expectedSig = crypto
    .createHmac('sha256', APP_SESSION_SECRET)
    .update(parts[1])
    .digest('base64url');
  const expectedBuf = Buffer.from(expectedSig);
  const actualBuf = Buffer.from(parts[2]);
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return null;
  }
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as {
      sub?: string;
      sid?: string;
      iat?: number;
      exp?: number;
      email?: string;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const sid = typeof claims.sid === 'string' ? claims.sid : '';
    if (!claims.sub || !claims.sub.startsWith('wp:') || typeof claims.exp !== 'number') {
      return null;
    }
    if (claims.exp < nowSec) {
      return { uid: claims.sub, sid, iat: Number(claims.iat || 0), email: String(claims.email || ''), expired: true };
    }
    if (sid && revokedAppSids.has(sid)) {
      return { uid: claims.sub, sid, iat: Number(claims.iat || 0), email: String(claims.email || ''), revoked: true };
    }
    const revokedBefore = revokedBeforeByUid.get(claims.sub);
    if (revokedBefore && typeof claims.iat === 'number' && claims.iat <= revokedBefore) {
      return { uid: claims.sub, sid, iat: claims.iat, email: String(claims.email || ''), revoked: true };
    }
    const hasActiveSession = sid ? wpSessionsBySid.has(sid) || wpSessionsByUid.has(claims.sub) : wpSessionsByUid.has(claims.sub);
    if (!hasActiveSession) {
      return { uid: claims.sub, sid, iat: Number(claims.iat || 0), email: String(claims.email || ''), revoked: true };
    }
    return {
      uid: claims.sub,
      sid,
      iat: Number(claims.iat || nowSec),
      email: String(claims.email || ''),
    };
  } catch {
    return null;
  }
}

function buildAppUserProfileFromWpSession(session: WpSessionCreds) {
  return {
    uid: `wp:${session.wpUserId}`,
    displayName: session.wpDisplayName,
    firstName: session.firstName || '',
    lastName: session.lastName || '',
    bio: session.bio || '',
    photoURL: session.wpPhotoUrl || undefined,
    email: session.wpEmail || '',
    wpUserId: session.wpUserId,
    wpUsername: session.wpUsername || '',
    wpRole: session.wpRole,
    wpRoleLabel: session.wpRoleLabel,
    cwmWriterStatus: session.cwmWriterStatus,
    cwmUserStatus: session.cwmUserStatus,
    currentSid: session.currentSid || undefined,
    activeDevicesCount: session.activeDevicesCount ?? 1,
    twoFactorEnabled: Boolean(session.twoFactorEnabled),
    twoFactorMethod: session.twoFactorMethod || 'totp',
    hasLocalPassword: session.hasLocalPassword ?? true,
    themePreference: 'system' as const,
    notifyNewPosts: true,
    notifyVacancies: true,
    notifyResults: true,
    notifyExamRoutines: true,
  };
}

async function verifyBearerToken(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing Bearer authentication token', code: 'UNAUTHORIZED' });
    return;
  }

  const idToken = authHeader.slice(7).trim();
  if (!idToken || idToken.length > 4096) {
    res.status(401).json({ error: 'Malformed Bearer token', code: 'TOKEN_INVALID' });
    return;
  }

  if (idToken.startsWith('appwp1.')) {
    const wpClaims = verifyAppWpBearerToken(idToken);
    if (!wpClaims) {
      res.status(401).json({ error: 'Invalid session token.', code: 'TOKEN_INVALID' });
      return;
    }
    if (wpClaims.expired) {
      res.status(401).json({ error: 'Session expired. Please sign in again.', code: 'SESSION_EXPIRED' });
      return;
    }
    if (wpClaims.revoked) {
      res.status(401).json({ error: 'Session has been signed out. Please sign in again.', code: 'TOKEN_REVOKED' });
      return;
    }
    req.authUid = wpClaims.uid;
    req.authSid = wpClaims.sid || undefined;
    req.authIat = wpClaims.iat;
    req.authEmail = wpClaims.email;
    req.authEmailVerified = true;
    next();
    return;
  }

  if (!adminAuth) {
    res.status(503).json({ error: 'Authentication verifier not configured' });
    return;
  }

  try {
    const decoded = await adminAuth.verifyIdToken(idToken);
    const nowSec = Math.floor(Date.now() / 1000);

    // Enforce secure session expiration based on auth_time
    if (typeof decoded.auth_time === 'number' && nowSec - decoded.auth_time > MAX_SESSION_AGE_SEC) {
      res.status(401).json({
        error: 'Session has exceeded maximum age. Please sign in again.',
        code: 'SESSION_EXPIRED',
      });
      return;
    }

    // Enforce explicit server-side revocation watermark
    const revokedBefore = revokedBeforeByUid.get(decoded.uid);
    if (revokedBefore && typeof decoded.iat === 'number' && decoded.iat <= revokedBefore) {
      res.status(401).json({
        error: 'Session has been revoked. Please sign in again.',
        code: 'TOKEN_REVOKED',
      });
      return;
    }

    req.authUid = decoded.uid;
    req.authIat = decoded.iat;
    req.authEmail = typeof decoded.email === 'string' ? decoded.email : '';
    req.authEmailVerified = Boolean(decoded.email_verified);
    req.authPicture =
      typeof decoded.picture === 'string' && decoded.picture.startsWith('https://')
        ? decoded.picture.slice(0, 500)
        : '';
    next();
  } catch (error) {
    const errCode = (error as { code?: string })?.code || '';
    if (errCode === 'auth/id-token-expired') {
      res.status(401).json({ error: 'Authentication token expired.', code: 'TOKEN_EXPIRED' });
      return;
    }
    res.status(401).json({ error: 'Invalid authentication token.', code: 'TOKEN_INVALID' });
  }
}

function decodeHtmlEntities(input: string): string {
  const named: Record<string, string> = {
    '&amp;': '&',
    '&lt;': '<',
    '&gt;': '>',
    '&quot;': '"',
    '&#039;': "'",
    '&#8211;': '–',
    '&#8212;': '—',
    '&#8216;': '‘',
    '&#8217;': '’',
    '&#8220;': '“',
    '&#8221;': '”',
    '&#8230;': '…',
    '&nbsp;': ' ',
  };

  let result = input.replace(
    /&(amp|lt|gt|quot|#039|#8211|#8212|#8216|#8217|#8220|#8221|#8230|nbsp);/g,
    (m) => named[m] ?? m
  );

  result = result.replace(/&#(\d+);/g, (_m, dec: string) => {
    const code = Number(dec);
    return Number.isFinite(code) && code > 0 && code < 0x10ffff
      ? String.fromCodePoint(code)
      : '';
  });

  return result;
}

function stripHtmlTags(html: string): string {
  let clean = html;
  let previous = '';
  while (clean !== previous) {
    previous = clean;
    clean = clean
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<[^>]+>/g, ' ');
  }
  return decodeHtmlEntities(clean.replace(/\s+/g, ' ').trim());
}

function sanitizeArticleHtml(html: string): string {
  let clean = html;
  let previous = '';

  // Iterative sanitization prevents nested tag bypasses (e.g. <sc<script>ript>)
  while (clean !== previous) {
    previous = clean;
    clean = clean
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<iframe[\s\S]*?<\/iframe>/gi, '')
      .replace(/<svg[\s\S]*?<\/svg>/gi, '')
      .replace(/<math[\s\S]*?<\/math>/gi, '')
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<object[\s\S]*?<\/object>/gi, '')
      .replace(/<embed[\s\S]*?>/gi, '')
      .replace(/<form[\s\S]*?<\/form>/gi, '')
      .replace(/<\/?(meta|link|base|script|iframe|svg|object|embed|form)\b[^>]*>/gi, '');
  }

  clean = clean
    .replace(/\son[a-z]+\s*=\s*"[^"]*"/gi, '')
    .replace(/\son[a-z]+\s*=\s*'[^']*'/gi, '')
    .replace(/\son[a-z]+\s*=\s*[^\s>]+/gi, '')
    .replace(/http:\/\/(www\.)?shivapaswan\.com\.np/gi, 'https://www.shivapaswan.com.np');

  // Rewrite <img> tags: promote lazy data-src, route wp-content URLs via /api/media-proxy (bypasses hotlink 403), and strip srcset
  clean = clean.replace(/<img\s+([^>]*?)>/gi, (_m, attrs: string) => {
    const lazyMatch = attrs.match(
      /\bdata-(?:lazy-src|src|orig-file|large-file)\s*=\s*(["'])([^"']+)\1/i
    );
    const srcMatch = attrs.match(/\bsrc\s*=\s*(["'])([^"']+)\1/i);
    let imgUrl = (
      lazyMatch?.[2] && !lazyMatch[2].trim().startsWith('data:')
        ? lazyMatch[2]
        : srcMatch?.[2] || ''
    )
      .trim()
      .replace(/&amp;/g, '&');

    if (imgUrl.startsWith('/wp-content/')) {
      imgUrl = `https://www.shivapaswan.com.np${imgUrl}`;
    } else if (/^http:\/\/(www\.)?shivapaswan\.com\.np\/wp-content\//i.test(imgUrl)) {
      imgUrl = imgUrl.replace(/^http:\/\//i, 'https://');
    }

    if (/^(javascript|vbscript|data):/i.test(imgUrl)) {
      imgUrl = '';
    }

    let finalSrc = imgUrl;
    if (/^https:\/\/(www\.)?shivapaswan\.com\.np\/wp-content\//i.test(imgUrl)) {
      finalSrc = `/api/media-proxy?url=${encodeURIComponent(imgUrl)}`;
    }

    const cleanedAttrs = attrs
      .replace(/\bsrc\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\bsrcset\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\bsizes\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\bdata-(?:lazy-)?src(?:set)?\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\breferrerpolicy\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\s*\/\s*$/, '')
      .trim();

    if (!finalSrc) return '';
    return `<img src="${finalSrc}" referrerpolicy="no-referrer" ${cleanedAttrs} />`;
  });

  clean = clean.replace(
    /\b(href|src)\s*=\s*(["'])\s*(javascript|vbscript|data):[^"']*\2/gi,
    '$1=$2#blocked$2'
  );

  clean = clean.replace(/<a\s+([^>]*href=["'][^"']+["'][^>]*)>/gi, (_m, attrs: string) => {
    const hasTarget = /\btarget=/i.test(attrs);
    const hasRel = /\brel=/i.test(attrs);
    let updated = attrs;
    if (!hasTarget) updated += ' target="_blank"';
    if (!hasRel) updated += ' rel="noopener noreferrer"';
    return `<a ${updated}>`;
  });

  return clean;
}

function extractSafeLinks(html: string): { label: string; url: string }[] {
  const links: { label: string; url: string }[] = [];
  const seen = new Set<string>();
  const regex = /<a[^>]+href=["'](https:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null = regex.exec(html);

  while (match !== null) {
    const url = match[1].trim();
    const label = stripHtmlTags(match[2]).slice(0, 80);
    if (
      url.startsWith('https://') &&
      label.length > 2 &&
      !seen.has(url) &&
      !url.includes('facebook.com/sharer') &&
      !url.includes('twitter.com/intent')
    ) {
      seen.add(url);
      links.push({ label, url });
    }
    match = regex.exec(html);
  }
  return links.slice(0, 6);
}

function inferOrganization(title: string, plainText: string): string {
  const orgMatch = plainText.match(
    /(?:Organization|Authority|Institution|Employer|Bank|Commission|Board)\s*[:\-–]\s*([^\n.;,]{3,75})/i
  );
  if (orgMatch) return orgMatch[1].trim();

  const titleClean = title
    .replace(/\b(vacancy|recruitment|job|notice|208[0-9]|202[0-9]|posts?|openings?)\b.*$/i, '')
    .trim();
  return titleClean.length >= 4 ? titleClean : 'Public & Institutional Vacancy';
}

function inferDeadline(plainText: string): string {
  const deadlineMatch = plainText.match(
    /(?:Deadline|Last\s*Date|Apply\s*Before|Application\s*Deadline|Closing\s*Date)\s*[:\-–]?\s*([A-Za-z0-9,\s/\-]{4,45})/i
  );
  if (deadlineMatch) return deadlineMatch[1].trim();

  const bsDateMatch = plainText.match(/\b(208[0-9][-/.]\d{1,2}[-/.]\d{1,2})\b/);
  if (bsDateMatch) return `${bsDateMatch[1]} B.S.`;

  return 'See official notice';
}

function inferQualification(plainText: string): string {
  const qualMatch = plainText.match(
    /(?:Qualification|Eligibility|Education|Academic\s*Requirement)\s*[:\-–]\s*([^\n.;]{4,90})/i
  );
  if (qualMatch) return qualMatch[1].trim();

  if (/bachelor|graduate|masters|bba|bbs|b\.sc|engineering/i.test(plainText)) {
    return 'Bachelor’s Degree / Relevant Field';
  }
  if (/10\+2|intermediate|neb|\+2|see|slc/i.test(plainText)) {
    return 'SEE / +2 (NEB) or Equivalent';
  }
  return 'As per official advertisement';
}

function inferPostsCount(title: string, plainText: string): string | undefined {
  const titleNum = title.match(/(\d+)\s*(?:Posts?|Vacanc|Seats?)/i);
  if (titleNum) return `${titleNum[1]} Posts`;
  const textNum = plainText.match(/(?:Total\s*(?:Vacancy|Posts?|Seats?))\s*[:\-–]?\s*(\d+)/i);
  if (textNum) return `${textNum[1]} Posts`;
  return undefined;
}

function buildResultInfo(
  title: string,
  plainText: string,
  categorySlugs: string[],
  links: { label: string; url: string }[]
) {
  const lower = `${title} ${categorySlugs.join(' ')}`.toLowerCase();
  const isResultOrExam =
    categorySlugs.includes('result') ||
    categorySlugs.includes('see') ||
    categorySlugs.includes('neb') ||
    categorySlugs.includes('exam') ||
    /\b(see|neb|result|grade\s*sheet|marksheet|routine)\b/i.test(title);

  if (!isResultOrExam) return undefined;

  let board: 'SEE' | 'NEB' | 'Lok Sewa' | 'General' = 'General';
  if (lower.includes('see') || lower.includes('class 10')) board = 'SEE';
  else if (lower.includes('neb') || lower.includes('class 12') || lower.includes('class 11')) board = 'NEB';
  else if (lower.includes('lok sewa') || lower.includes('psc')) board = 'Lok Sewa';

  const officialPortals = [...links];
  if (board === 'SEE' && !officialPortals.some((l) => l.url.includes('see.gov.np'))) {
    officialPortals.push(
      { label: 'Office of the Controller of Examinations (SEE)', url: 'https://see.gov.np' },
      { label: 'Nepal Telecom SEE Portal', url: 'https://see.ntc.net.np' }
    );
  } else if (board === 'NEB' && !officialPortals.some((l) => l.url.includes('neb.gov.np'))) {
    officialPortals.push(
      { label: 'National Examinations Board (NEB)', url: 'https://www.neb.gov.np' },
      { label: 'Nepal Telecom NEB Portal', url: 'https://neb.ntc.net.np' }
    );
  }

  const instructions = [
    'Keep your official Symbol Number and Date of Birth (B.S. / A.D.) ready.',
    'Open the official board portal or Nepal Telecom result mirror over HTTPS.',
    'Enter your symbol number without spaces or extra hyphens to check grades.',
  ];
  if (board === 'SEE') {
    instructions.push('SMS Option: Type SEE <space> Symbol_Number and send to 1600.');
  } else if (board === 'NEB') {
    instructions.push('SMS Option: Type NEB <space> Symbol_Number and send to 1600.');
  }

  return {
    board,
    supportsSymbolLookup: board === 'SEE' || board === 'NEB',
    officialPortals: officialPortals.slice(0, 4),
    instructions,
  };
}

interface RawWpPost {
  id: number;
  date: string;
  modified: string;
  slug: string;
  link: string;
  title?: { rendered?: string };
  excerpt?: { rendered?: string };
  content?: { rendered?: string };
  categories?: number[];
  _embedded?: {
    'wp:featuredmedia'?: Array<{ source_url?: string }>;
    author?: Array<{ name?: string }>;
    'wp:term'?: Array<Array<{ id: number; name: string; slug: string }>>;
  };
}

function normalizeWpPost(raw: RawWpPost) {
  if (typeof raw?.id !== 'number' || typeof raw?.link !== 'string') {
    throw new Error('Invalid article payload');
  }

  const safeLink = raw.link.startsWith('http://')
    ? raw.link.replace('http://', 'https://')
    : raw.link;

  if (!safeLink.startsWith('https://')) {
    throw new Error('Rejected non-HTTPS post URL');
  }

  const title = stripHtmlTags(raw.title?.rendered || 'Untitled Notice');
  const excerpt = stripHtmlTags(raw.excerpt?.rendered || '').slice(0, 260);
  const contentHtml = sanitizeArticleHtml(raw.content?.rendered || '');
  const plainText = stripHtmlTags(contentHtml);
  const wordCount = plainText.split(/\s+/).filter(Boolean).length;
  const readingTimeMinutes = Math.max(1, Math.round(wordCount / 190));

  const rawImg = raw._embedded?.['wp:featuredmedia']?.[0]?.source_url || '';
  const featuredImage = rawImg.startsWith('https://')
    ? rawImg
    : rawImg.startsWith('http://')
      ? rawImg.replace('http://', 'https://')
      : '';

  const authorName = raw._embedded?.author?.[0]?.name || 'Shiva Paswan';
  const rawTerms = raw._embedded?.['wp:term']?.[0] || [];
  const categories = rawTerms.map((t) => ({
    id: Number(t.id),
    name: decodeHtmlEntities(String(t.name)),
    slug: String(t.slug),
  }));

  const categorySlugs = categories.map((c) => c.slug);
  const safeLinks = extractSafeLinks(contentHtml);

  const vacancyKeywords =
    /\b(vacancy|vacancies|recruitment|openings?|hiring|career\s+opportunity|job\s+(?:notice|opening|announcement)|application\s*deadline|apply\s*(?:before|online|now)|last\s*date\s*(?:to\s*apply|for\s*application)|posts?\s*count|advertisement\s*no\.?|wanted)\b|(बिज्ञापन|भर्ना|दरखास्त|खुला\s*प्रतियोगिता|पदपूर्ति|रिक्त\s*पद|रोजगारी)/i;
  const nonVacancyKeywords =
    /\b(syllabus|old\s*questions?|model\s*questions?|study\s*(?:guide|notes|material)|notes|preparation|mcqs?|exam\s*(?:center|centre|routine|schedule)|result|merit\s*list|interview\s*(?:result|schedule)|recommended\s*candidates)\b|(पाठ्यक्रम|नमुना\s*प्रश्न|नतिजा|परीक्षा\s*केन्द्र|परीक्षा\s*तालिका|तयारी|सिलेबस)/i;

  const hasVacancySlug = categorySlugs.includes('vacancy');
  const isCareerCat =
    categorySlugs.includes('lok-sewa') ||
    categorySlugs.includes('bank-job') ||
    categorySlugs.includes('ngo-job') ||
    categorySlugs.includes('baideshik-rojgar');

  const detectedDeadline = inferDeadline(plainText);
  const detectedPostsCount = inferPostsCount(title, plainText);
  const hasExplicitDeadline =
    detectedDeadline !== 'See official notice' &&
    /(?:Deadline|Last\s*Date|Apply\s*Before|Application\s*Deadline|Closing\s*Date|म्याद|अन्तिम\s*मिति)/i.test(
      plainText
    );

  const hasVacancySignal =
    vacancyKeywords.test(title) ||
    vacancyKeywords.test(plainText) ||
    Boolean(detectedPostsCount) ||
    hasExplicitDeadline;

  const isLikelyNonVacancyPost =
    nonVacancyKeywords.test(title) && !vacancyKeywords.test(title) && !detectedPostsCount;

  const isJob =
    (hasVacancySlug && !isLikelyNonVacancyPost) ||
    ((isCareerCat || vacancyKeywords.test(title)) && hasVacancySignal && !isLikelyNonVacancyPost);

  const vacancy = isJob
    ? {
        organization: inferOrganization(title, plainText),
        deadline: detectedDeadline,
        qualification: inferQualification(plainText),
        postsCount: detectedPostsCount,
        officialLinks:
          safeLinks.length > 0
            ? safeLinks
            : [{ label: 'View Official Application Notice', url: safeLink }],
      }
    : undefined;

  const resultInfo = buildResultInfo(title, plainText, categorySlugs, safeLinks);

  return {
    id: raw.id,
    date: raw.date,
    modified: raw.modified || raw.date,
    slug: raw.slug,
    link: safeLink,
    title,
    excerpt,
    contentHtml,
    plainText: plainText.slice(0, 2000),
    featuredImage,
    authorName: decodeHtmlEntities(authorName),
    readingTimeMinutes,
    categories,
    isFeatured: categorySlugs.includes('trending') || categorySlugs.includes('notice-update'),
    isTrending: categorySlugs.includes('trending'),
    vacancy,
    resultInfo,
  };
}

async function fetchWpJson<T>(
  url: string,
  cacheKey: string,
  bypassCache = false
): Promise<{ data: T; headers: Headers; source: 'live' | 'cache' }> {
  const now = Date.now();
  if (!bypassCache) {
    const cached = apiCache.get(cacheKey) as
      | CacheEntry<{ data: T; headersObj: Record<string, string> }>
      | undefined;
    if (cached && cached.expiresAt > now) {
      return {
        data: cached.data.data,
        headers: new Headers(cached.data.headersObj),
        source: 'cache',
      };
    }
  }

  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' || parsed.hostname !== ALLOWED_WP_HOST) {
    throw new Error('Blocked unsafe upstream host');
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch(parsed.toString(), {
      signal: controller.signal,
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ShivaBlogMobile/1.0 (+https://www.shivapaswan.com.np)',
      },
    });
    if (!response.ok) {
      throw new Error(`Content API error: HTTP ${response.status}`);
    }
    const json = (await response.json()) as T;
    const headersObj: Record<string, string> = {};
    const wpTotal = response.headers.get('x-wp-total');
    const wpTotalPages = response.headers.get('x-wp-totalpages');
    if (wpTotal) headersObj['x-wp-total'] = wpTotal;
    if (wpTotalPages) headersObj['x-wp-totalpages'] = wpTotalPages;

    apiCache.set(cacheKey, {
      data: { data: json, headersObj },
      expiresAt: now + CACHE_TTL_MS,
    });

    return {
      data: json,
      headers: new Headers(headersObj),
      source: 'live',
    };
  } finally {
    clearTimeout(timeout);
  }
}

function collectDeliverables(
  dir: string,
  rootDir: string,
  out: Array<{ path: string; content: string; category: string }>
): void {
  if (!fs.existsSync(dir)) return;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectDeliverables(fullPath, rootDir, out);
    } else if (entry.isFile()) {
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      const content = fs.readFileSync(fullPath, 'utf-8');
      let category = 'config';
      if (relPath.endsWith('.dart')) category = 'dart';
      else if (relPath.startsWith('docs/')) category = 'docs';
      else if (relPath.startsWith('android/')) category = 'android';
      else if (relPath.startsWith('ios/')) category = 'ios';
      else if (relPath.startsWith('server_notification_service/')) category = 'server';
      else if (relPath.startsWith('wordpress_plugin/')) category = 'wordpress';
      out.push({ path: relPath, content, category });
    }
  }
}

const ALLOWED_CMS_TAGS = new Set([
  'h1', 'h2', 'h3', 'p', 'br', 'strong', 'b', 'em', 'i', 'u', 's', 'del',
  'blockquote', 'ul', 'ol', 'li', 'a', 'figure', 'figcaption', 'img',
  'table', 'thead', 'tbody', 'tr', 'th', 'td', 'hr',
]);

function unwrapMediaProxyUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/&amp;/g, '&');
  if (/^\/api\/media-proxy\?/i.test(trimmed)) {
    try {
      const parsed = new URL(`https://local.invalid${trimmed}`);
      const target = parsed.searchParams.get('url');
      if (target) {
        return target.replace(/^http:\/\/(www\.)?shivapaswan\.com\.np/i, 'https://www.shivapaswan.com.np');
      }
    } catch {
      // fall through
    }
  }
  return trimmed.replace(/^http:\/\/(www\.)?shivapaswan\.com\.np/i, 'https://www.shivapaswan.com.np');
}

function sanitizeCmsRichHtml(html: string): string {
  let clean = String(html || '').slice(0, 200000);
  let previous = '';
  while (clean !== previous) {
    previous = clean;
    clean = clean
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<iframe[\s\S]*?<\/iframe>/gi, '')
      .replace(/<svg[\s\S]*?<\/svg>/gi, '')
      .replace(/<math[\s\S]*?<\/math>/gi, '')
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<object[\s\S]*?<\/object>/gi, '')
      .replace(/<embed[\s\S]*?>/gi, '')
      .replace(/<form[\s\S]*?<\/form>/gi, '')
      .replace(/<\/?(meta|link|base|script|iframe|svg|object|embed|form)\b[^>]*>/gi, '');
  }

  clean = clean
    .replace(/<!--\s*\/?wp:[\s\S]*?-->/g, '')
    .replace(/\son[a-z]+\s*=\s*"[^"]*"/gi, '')
    .replace(/\son[a-z]+\s*=\s*'[^']*'/gi, '')
    .replace(/\son[a-z]+\s*=\s*[^\s>]+/gi, '')
    .replace(/http:\/\/(www\.)?shivapaswan\.com\.np/gi, 'https://www.shivapaswan.com.np');

  clean = clean.replace(/<\/?([a-zA-Z0-9-]+)([^>]*)>/g, (full, rawTag: string, attrs: string) => {
    const tag = rawTag.toLowerCase();
    if (!ALLOWED_CMS_TAGS.has(tag)) return '';
    if (full.startsWith('</')) return `</${tag}>`;

    const keptAttrs: string[] = [];
    const alignMatch = attrs.match(/\bstyle\s*=\s*(["'])[^"']*text-align\s*:\s*(left|center|right|justify)[^"']*\1/i);
    if (alignMatch) {
      keptAttrs.push(`style="text-align: ${alignMatch[2].toLowerCase()}"`);
    }

    if (tag === 'a') {
      const hrefMatch = attrs.match(/\bhref\s*=\s*(["'])(https:\/\/[^"']+|mailto:[^"']+)\1/i);
      if (!hrefMatch) return '';
      keptAttrs.push(`href="${hrefMatch[2].replace(/"/g, '&quot;')}"`, 'target="_blank"', 'rel="noopener noreferrer"');
    } else if (tag === 'img') {
      const lazyMatch = attrs.match(/\bdata-(?:lazy-src|src|orig-file|large-file)\s*=\s*(["'])([^"']+)\1/i);
      const srcMatch = attrs.match(/\bsrc\s*=\s*(["'])([^"']+)\1/i);
      const rawSrc = lazyMatch?.[2] && !lazyMatch[2].trim().startsWith('data:') ? lazyMatch[2] : srcMatch?.[2] || '';
      const resolvedSrc = unwrapMediaProxyUrl(rawSrc);
      if (!/^(https:\/\/|\/api\/cms\/media\/file\/)/i.test(resolvedSrc)) return '';
      keptAttrs.push(`src="${resolvedSrc.replace(/"/g, '&quot;')}"`);
      const altMatch = attrs.match(/\balt\s*=\s*(["'])([^"']*)\1/i);
      keptAttrs.push(`alt="${(altMatch?.[2] || 'Article image').replace(/"/g, '&quot;')}"`);
      const mediaIdMatch = attrs.match(/\bdata-wp-media-id\s*=\s*(["']?)(\d+)\1/i) || attrs.match(/\bwp-image-(\d+)\b/i);
      if (mediaIdMatch) {
        keptAttrs.push(`data-wp-media-id="${mediaIdMatch[2] || mediaIdMatch[1]}"`);
      }
    } else if (tag === 'th' || tag === 'td') {
      const colspanMatch = attrs.match(/\bcolspan\s*=\s*(["']?)(\d{1,2})\1/i);
      if (colspanMatch) keptAttrs.push(`colspan="${colspanMatch[2]}"`);
    }

    const attrStr = keptAttrs.length ? ` ${keptAttrs.join(' ')}` : '';
    if (tag === 'br' || tag === 'hr' || tag === 'img') return `<${tag}${attrStr} />`;
    return `<${tag}${attrStr}>`;
  });

  // Remove empty figcaptions that break Gutenberg block validation
  clean = clean.replace(/<figcaption[^>]*>\s*<\/figcaption>/gi, '');
  return clean.trim();
}

function buildGutenbergImageBlock(imgTag: string, captionHtml = ''): string {
  const srcMatch = imgTag.match(/\bsrc\s*=\s*(["'])([^"']+)\1/i);
  if (!srcMatch) return '';
  const src = unwrapMediaProxyUrl(srcMatch[2]);
  if (!src.startsWith('https://')) return '';
  const altMatch = imgTag.match(/\balt\s*=\s*(["'])([^"']*)\1/i);
  const alt = (altMatch?.[2] || '').replace(/"/g, '&quot;');
  const idMatch = imgTag.match(/\bdata-wp-media-id\s*=\s*(["']?)(\d+)\1/i) || imgTag.match(/\bwp-image-(\d+)\b/i);
  const mediaId = idMatch ? Number(idMatch[2] || idMatch[1]) : 0;

  const cleanCaption = captionHtml.replace(/<br\s*\/?>/gi, ' ').trim();
  const captionMarkup = cleanCaption ? `<figcaption class="wp-element-caption">${cleanCaption}</figcaption>` : '';
  const blockJson = mediaId > 0
    ? `{"id":${mediaId},"sizeSlug":"large","linkDestination":"none"}`
    : `{"sizeSlug":"large","linkDestination":"none"}`;
  const imgClass = mediaId > 0 ? ` class="wp-image-${mediaId}"` : '';

  return `<!-- wp:image ${blockJson} -->\n<figure class="wp-block-image size-large"><img src="${src.replace(/"/g, '&quot;')}" alt="${alt}"${imgClass}/>${captionMarkup}</figure>\n<!-- /wp:image -->`;
}

function convertHtmlToWpBlocks(cleanHtml: string): string {
  if (!cleanHtml.trim()) return '';
  const blocks: string[] = [];
  const tokenRegex = /(<figure\b[^>]*>[\s\S]*?<\/figure>|<h[1-3]\b[^>]*>[\s\S]*?<\/h[1-3]>|<blockquote\b[^>]*>[\s\S]*?<\/blockquote>|<ul\b[^>]*>[\s\S]*?<\/ul>|<ol\b[^>]*>[\s\S]*?<\/ol>|<table\b[^>]*>[\s\S]*?<\/table>|<p\b[^>]*>[\s\S]*?<\/p>|<hr\b[^>]*\/?>)/gi;

  let lastIdx = 0;
  let match: RegExpExecArray | null;

  const pushTextOrInline = (segment: string) => {
    const trimmed = segment.trim();
    if (!trimmed) return;
    if (/^<img\b/i.test(trimmed)) {
      const blk = buildGutenbergImageBlock(trimmed);
      if (blk) blocks.push(blk);
      return;
    }
    const stripped = trimmed.replace(/^<br\s*\/?>|<br\s*\/?>$/gi, '').trim();
    if (stripped) {
      blocks.push(`<!-- wp:paragraph -->\n<p>${stripped}</p>\n<!-- /wp:paragraph -->`);
    }
  };

  while ((match = tokenRegex.exec(cleanHtml)) !== null) {
    if (match.index > lastIdx) {
      pushTextOrInline(cleanHtml.slice(lastIdx, match.index));
    }
    lastIdx = match.index + match[0].length;
    const chunk = match[0].trim();

    if (/^<figure\b/i.test(chunk)) {
      const imgMatch = chunk.match(/<img\b[^>]*>/i);
      const capMatch = chunk.match(/<figcaption\b[^>]*>([\s\S]*?)<\/figcaption>/i);
      if (imgMatch) {
        const blk = buildGutenbergImageBlock(imgMatch[0], capMatch?.[1] || '');
        if (blk) blocks.push(blk);
      }
    } else if (/^<h([1-3])\b/i.test(chunk)) {
      const hMatch = chunk.match(/^<h([1-3])\b([^>]*)>([\s\S]*?)<\/h[1-3]>$/i);
      if (hMatch) {
        const level = Number(hMatch[1]);
        const inner = hMatch[3].trim();
        if (inner) {
          const attrsJson = level === 2 ? '' : ` {"level":${level}}`;
          blocks.push(`<!-- wp:heading${attrsJson} -->\n<h${level} class="wp-block-heading">${inner}</h${level}>\n<!-- /wp:heading -->`);
        }
      }
    } else if (/^<blockquote\b/i.test(chunk)) {
      const bqMatch = chunk.match(/^<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>$/i);
      const inner = (bqMatch?.[1] || '').trim();
      if (inner) {
        const normalizedInner = /<p\b/i.test(inner)
          ? inner.replace(/<p\b[^>]*>([\s\S]*?)<\/p>/gi, '<!-- wp:paragraph -->\n<p>$1</p>\n<!-- /wp:paragraph -->')
          : `<!-- wp:paragraph -->\n<p>${inner}</p>\n<!-- /wp:paragraph -->`;
        blocks.push(`<!-- wp:quote -->\n<blockquote class="wp-block-quote">${normalizedInner}</blockquote>\n<!-- /wp:quote -->`);
      }
    } else if (/^<(ul|ol)\b/i.test(chunk)) {
      const listMatch = chunk.match(/^<(ul|ol)\b[^>]*>([\s\S]*?)<\/\1>$/i);
      if (listMatch) {
        const tag = listMatch[1].toLowerCase();
        const itemsHtml = listMatch[2].replace(
          /<li\b[^>]*>([\s\S]*?)<\/li>/gi,
          '<!-- wp:list-item -->\n<li>$1</li>\n<!-- /wp:list-item -->'
        );
        const jsonAttr = tag === 'ol' ? ' {"ordered":true}' : '';
        blocks.push(`<!-- wp:list${jsonAttr} -->\n<${tag}>${itemsHtml}</${tag}>\n<!-- /wp:list -->`);
      }
    } else if (/^<table\b/i.test(chunk)) {
      blocks.push(`<!-- wp:table -->\n<figure class="wp-block-table">${chunk}</figure>\n<!-- /wp:table -->`);
    } else if (/^<hr\b/i.test(chunk)) {
      blocks.push('<!-- wp:separator -->\n<hr class="wp-block-separator has-alpha-channel-opacity"/>\n<!-- /wp:separator -->');
    } else if (/^<p\b/i.test(chunk)) {
      const pMatch = chunk.match(/^<p\b([^>]*)>([\s\S]*?)<\/p>$/i);
      if (pMatch) {
        const pAttrs = pMatch[1] || '';
        const pInner = pMatch[2].trim();
        if (!pInner || /^(?:<br\s*\/?>|\s|&nbsp;)+$/i.test(pInner)) continue;
        // Convert image-only paragraph to a proper Gutenberg wp:image block
        if (/^<img\b[^>]*\/?>(?:\s|<br\s*\/?>)*$/i.test(pInner)) {
          const imgOnly = pInner.match(/<img\b[^>]*>/i);
          if (imgOnly) {
            const blk = buildGutenbergImageBlock(imgOnly[0]);
            if (blk) blocks.push(blk);
            continue;
          }
        }
        const alignMatch = pAttrs.match(/text-align\s*:\s*(left|center|right)/i);
        const alignAttr = alignMatch ? ` {"align":"${alignMatch[1].toLowerCase()}"}` : '';
        const alignClass = alignMatch ? ` class="has-text-align-${alignMatch[1].toLowerCase()}"` : '';
        blocks.push(`<!-- wp:paragraph${alignAttr} -->\n<p${alignClass}>${pInner}</p>\n<!-- /wp:paragraph -->`);
      }
    }
  }

  if (lastIdx < cleanHtml.length) {
    pushTextOrInline(cleanHtml.slice(lastIdx));
  }

  return blocks.join('\n\n') || cleanHtml;
}

function detectImageMagicBytes(buf: Buffer): { mime: 'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif'; ext: string } | null {
  if (buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mime: 'image/jpeg', ext: 'jpg' };
  }
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 && buf[4] === 0x0d && buf[5] === 0x0a) {
    return { mime: 'image/png', ext: 'png' };
  }
  if (buf.subarray(0, 6).toString('ascii') === 'GIF87a' || buf.subarray(0, 6).toString('ascii') === 'GIF89a') {
    return { mime: 'image/gif', ext: 'gif' };
  }
  if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') {
    return { mime: 'image/webp', ext: 'webp' };
  }
  return null;
}

function recordServerAudit(uid: string, action: string, target: string, summary: string): void {
  serverAuditTrail.unshift({
    id: crypto.randomUUID(),
    actorUidHash: privacyHash(uid),
    action,
    target,
    summary: summary.slice(0, 240),
    at: new Date().toISOString(),
  });
  if (serverAuditTrail.length > 200) serverAuditTrail.length = 200;
}

function normalizeWpRoleSlug(roles: string[], rawRole?: string): WpRoleSlug {
  const candidates = [...(Array.isArray(roles) ? roles : []), ...(rawRole ? [rawRole] : [])].map((r) =>
    String(r || '')
      .trim()
      .toLowerCase()
      .replace(/[-\s]+/g, '_')
  );
  if (candidates.includes('administrator')) return 'administrator';
  if (
    candidates.some((r) =>
      ['content_writer_manager', 'cwm_manager', 'writer_manager', 'content_manager', 'cwm_admin'].includes(r)
    )
  ) {
    return 'content_writer_manager';
  }
  if (candidates.includes('editor')) return 'editor';
  if (candidates.includes('author')) return 'author';
  if (candidates.some((r) => ['content_writer', 'cwm_writer', 'cwm_content_writer', 'writer'].includes(r))) {
    return 'content_writer';
  }
  if (candidates.includes('contributor')) return 'contributor';
  return 'subscriber';
}

function formatRoleLabelFromSlug(slug: string): string {
  return slug
    .split(/[_-]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

function buildDefaultWpCapabilities(role: WpRoleSlug, isSuspended = false): WpCapabilities {
  if (isSuspended || role === 'subscriber') {
    return {
      canApplyWriter: !isSuspended,
      canEditPosts: false,
      canUploadFiles: false,
      canPublishPosts: false,
      canEditOthersPosts: false,
      canPublishOthersPosts: false,
      canDeletePublishedPosts: false,
      canManageOptions: false,
      canManageWriters: false,
      canPublish: false,
      canEditOthers: false,
      canDeleteOthers: false,
      canManageTax: false,
    };
  }
  const isAdmin = role === 'administrator';
  const isCwmManager = role === 'content_writer_manager';
  const isEditor = role === 'editor';
  const isAuthor = role === 'author';
  const isContentWriter = role === 'content_writer';
  const isReviewer = isAdmin || isCwmManager || isEditor;

  return {
    canApplyWriter: role === 'contributor',
    canEditPosts: true,
    canUploadFiles: isReviewer || isAuthor || isContentWriter,
    canPublishPosts: isReviewer || isAuthor,
    canEditOthersPosts: isReviewer,
    canPublishOthersPosts: isReviewer,
    canDeletePublishedPosts: isReviewer || isAuthor,
    canManageOptions: isAdmin,
    canManageWriters: isAdmin || isCwmManager,
    canPublish: isReviewer || isAuthor,
    canEditOthers: isReviewer,
    canDeleteOthers: isReviewer,
    canManageTax: isReviewer,
  };
}

function serializeWpSession(session: WpSessionCreds) {
  return {
    connected: true,
    wpUserId: session.wpUserId,
    wpUsername: session.wpUsername || '',
    wpDisplayName: session.wpDisplayName,
    firstName: session.firstName || '',
    lastName: session.lastName || '',
    bio: session.bio || '',
    photoURL: session.wpPhotoUrl || '',
    wpEmail: session.wpEmail || '',
    wpRole: session.wpRole,
    wpRoleRaw: session.wpRoleRaw,
    wpRoleLabel: session.wpRoleLabel,
    wpRoles: session.wpRoles,
    capabilities: session.capabilities,
    cwmWriterStatus: session.cwmWriterStatus,
    cwmUserStatus: session.cwmUserStatus,
    cwmRejectionType: session.cwmRejectionType || null,
    cwmRejectionDays: session.cwmRejectionDays || null,
    cwmRejectionExpires: session.cwmRejectionExpires || null,
    cwmRejectionReason: session.cwmRejectionReason || null,
    cwmApprovalNote: session.cwmApprovalNote || null,
    seoPluginDetected: session.seoPluginDetected,
    customPluginActive: session.customPluginActive,
    currentSid: session.currentSid || '',
    activeDevicesCount: session.activeDevicesCount ?? 1,
    twoFactorEnabled: Boolean(session.twoFactorEnabled),
    twoFactorMethod: session.twoFactorMethod || 'totp',
    hasLocalPassword: session.hasLocalPassword ?? true,
    xmlRpcDisabled: true,
  };
}

function isApprovedCmsSession(session: WpSessionCreds): boolean {
  if (session.cwmUserStatus === 'suspended') return false;
  if (session.cwmWriterStatus === 'approved') return true;
  return (
    session.wpRole === 'administrator' ||
    session.wpRole === 'content_writer_manager' ||
    session.wpRole === 'editor' ||
    session.wpRole === 'author' ||
    session.wpRole === 'content_writer'
  );
}

async function hasRealGravatarUrl(avatarUrl: string): Promise<boolean> {
  if (!avatarUrl || !avatarUrl.includes('gravatar.com/avatar/')) return Boolean(avatarUrl);
  try {
    const u = new URL(avatarUrl);
    u.searchParams.set('d', '404');
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 2500);
    try {
      const headRes = await fetch(u.toString(), { method: 'HEAD', signal: controller.signal, redirect: 'error' });
      return headRes.status === 200;
    } finally {
      clearTimeout(t);
    }
  } catch {
    return false;
  }
}

function buildSessionFromPluginPayload(
  authHeader: string,
  me: Record<string, unknown>,
  seoPluginDetected: 'rank_math' | 'standard'
): WpSessionCreds {
  const wpRoles = Array.isArray(me.wpRoles) ? me.wpRoles.map(String) : [];
  const rawSlug = String(me.wpRoleRaw || wpRoles[0] || me.role || 'subscriber');
  const wpRole = normalizeWpRoleSlug(wpRoles, String(me.role || rawSlug));
  const cwmUserStatus = String(me.cwmUserStatus || 'active');
  const isSuspended = cwmUserStatus === 'suspended';
  const defaultCaps = buildDefaultWpCapabilities(wpRole, isSuspended);
  const rawCaps = (me.capabilities && typeof me.capabilities === 'object' ? me.capabilities : {}) as Partial<WpCapabilities>;
  const rawAvatar = String(me.photoURL || me.avatarUrl || '').trim();
  const safeAvatar =
    rawAvatar.startsWith('https://') || rawAvatar.startsWith('/api/profile/avatar/') ? rawAvatar : '';

  return {
    authHeader: sealWpAuthHeader(authHeader),
    wpUserId: Number(me.id || 0),
    wpUsername: me.username ? String(me.username) : '',
    wpDisplayName: decodeHtmlEntities(String(me.displayName || me.name || 'Shiva Blog User')),
    firstName: me.firstName ? decodeHtmlEntities(String(me.firstName)) : '',
    lastName: me.lastName ? decodeHtmlEntities(String(me.lastName)) : '',
    bio: me.bio ? decodeHtmlEntities(String(me.bio)) : '',
    wpPhotoUrl: safeAvatar || undefined,
    wpEmail: me.email ? String(me.email) : '',
    wpRole,
    wpRoleRaw: rawSlug,
    wpRoleLabel: String(me.wpRoleLabel || formatRoleLabelFromSlug(rawSlug)),
    wpRoles: wpRoles.length > 0 ? wpRoles : [rawSlug],
    capabilities: { ...defaultCaps, ...rawCaps },
    cwmWriterStatus: String(me.cwmWriterStatus || 'none'),
    cwmUserStatus,
    cwmRejectionType: me.cwmRejectionType ? String(me.cwmRejectionType) : null,
    cwmRejectionDays: typeof me.cwmRejectionDays === 'number' ? me.cwmRejectionDays : null,
    cwmRejectionExpires: typeof me.cwmRejectionExpires === 'number' ? me.cwmRejectionExpires : null,
    cwmRejectionReason: me.cwmRejectionReason ? String(me.cwmRejectionReason) : null,
    cwmApprovalNote: me.cwmApprovalNote ? String(me.cwmApprovalNote) : null,
    seoPluginDetected: me.seoPlugin === 'rank_math' ? 'rank_math' : seoPluginDetected,
    customPluginActive: true,
    connectedAt: new Date().toISOString(),
    currentSid: typeof me.currentSid === 'string' && me.currentSid ? me.currentSid : undefined,
    activeDevicesCount: typeof me.activeDevicesCount === 'number' ? me.activeDevicesCount : 1,
    twoFactorEnabled: Boolean(me.twoFactorEnabled),
    twoFactorMethod: me.twoFactorMethod === 'email' ? 'email' : 'totp',
    hasLocalPassword: typeof me.hasLocalPassword === 'boolean' ? me.hasLocalPassword : true,
  };
}

async function fetchAuthoritativeWpSession(authHeader: string, signal?: AbortSignal): Promise<{ session?: WpSessionCreds; status: number; error?: string }> {
  const rawAuthHeader = openWpAuthHeader(authHeader);
  if (!rawAuthHeader) {
    return { status: 401, error: 'Session credentials could not be decrypted.' };
  }
  const rootRes = await fetch('https://www.shivapaswan.com.np/wp-json/', {
    signal,
    redirect: 'error',
    headers: { Accept: 'application/json', 'User-Agent': 'ShivaBlogCMS/1.0' },
  }).catch(() => null);
  const rootJson = rootRes?.ok ? ((await rootRes.json()) as { namespaces?: string[] }) : {};
  const namespaces = Array.isArray(rootJson.namespaces) ? rootJson.namespaces : [];
  const seoPluginDetected: 'rank_math' | 'standard' = namespaces.some((n) => n.startsWith('rankmath/'))
    ? 'rank_math'
    : 'standard';
  const customPluginActive = namespaces.includes('shiva-cms/v1');

  // 1. Prefer shiva-cms/v1/me (returns exact CWM role, capabilities, writer status & suspension state)
  const pluginMeRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/me', {
    signal,
    redirect: 'error',
    headers: {
      Accept: 'application/json',
      Authorization: rawAuthHeader,
      'User-Agent': 'ShivaBlogCMS/1.0',
    },
  }).catch(() => null);

  if (pluginMeRes && pluginMeRes.ok) {
    const meJson = (await pluginMeRes.json()) as Record<string, unknown>;
    const session = buildSessionFromPluginPayload(rawAuthHeader, meJson, seoPluginDetected);
    if (session.cwmUserStatus === 'suspended') {
      return {
        status: 403,
        error: 'This account is suspended.',
      };
    }
    return {
      status: 200,
      session,
    };
  }
  if (pluginMeRes && (pluginMeRes.status === 401 || pluginMeRes.status === 403)) {
    const errJson = (await pluginMeRes.json().catch(() => ({}))) as { code?: string; message?: string };
    const msg = String(errJson.message || '');
    if (pluginMeRes.status === 401) {
      return { status: 401, error: msg || 'Session expired or signed out. Please sign in again.' };
    }
    const cleanMsg =
      errJson.code === 'cwm_account_suspended' || msg.toLowerCase().includes('suspend')
        ? msg
        : 'This account is suspended.';
    return { status: 403, error: cleanMsg };
  }

  // 2. Fallback to standard /wp/v2/users/me?context=edit (if plugin is older or absent)
  const wpMeRes = await fetch(`${WP_BASE_URL}/users/me?context=edit`, {
    signal,
    redirect: 'error',
    headers: {
      Accept: 'application/json',
      Authorization: rawAuthHeader,
      'User-Agent': 'ShivaBlogCMS/1.0',
    },
  });

  if (!wpMeRes.ok) {
    const errJson = (await wpMeRes.json().catch(() => ({}))) as { message?: string };
    return {
      status: wpMeRes.status,
      error: errJson.message || `Authentication rejected (HTTP ${wpMeRes.status}).`,
    };
  }

  const me = (await wpMeRes.json()) as {
    id?: number;
    name?: string;
    slug?: string;
    email?: string;
    first_name?: string;
    last_name?: string;
    description?: string;
    avatar_urls?: Record<string, string>;
    roles?: string[];
  };
  const wpRoles = Array.isArray(me.roles) ? me.roles.map(String) : ['subscriber'];
  const wpRoleRaw = wpRoles[0] || 'subscriber';
  const wpRole = normalizeWpRoleSlug(wpRoles, wpRoleRaw);
  const avatarCandidate = me.avatar_urls?.['96'] || me.avatar_urls?.['48'] || '';

  return {
    status: 200,
    session: {
      authHeader: sealWpAuthHeader(rawAuthHeader),
      wpUserId: Number(me.id || 0),
      wpUsername: String(me.slug || ''),
      wpDisplayName: decodeHtmlEntities(String(me.name || 'Shiva Blog User')),
      firstName: me.first_name ? decodeHtmlEntities(String(me.first_name)) : '',
      lastName: me.last_name ? decodeHtmlEntities(String(me.last_name)) : '',
      bio: me.description ? stripHtmlTags(String(me.description)) : '',
      wpPhotoUrl: avatarCandidate.startsWith('https://') ? avatarCandidate : undefined,
      wpEmail: me.email ? String(me.email) : '',
      wpRole,
      wpRoleRaw,
      wpRoleLabel: formatRoleLabelFromSlug(wpRoleRaw),
      wpRoles,
      capabilities: buildDefaultWpCapabilities(wpRole, false),
      cwmWriterStatus: ['administrator', 'content_writer_manager', 'editor', 'author', 'content_writer'].includes(wpRole)
        ? 'approved'
        : 'none',
      cwmUserStatus: 'active',
      seoPluginDetected,
      customPluginActive,
      connectedAt: new Date().toISOString(),
    },
  };
}

async function resolveWpSessionForAuthRequest(
  req: AuthenticatedRequest
): Promise<{ session?: WpSessionCreds; status?: number; error?: string }> {
  const uid = req.authUid;
  if (!uid) return { status: 401, error: 'Authentication required.' };
  const existing = (req.authSid ? wpSessionsBySid.get(req.authSid) : undefined) || wpSessionsByUid.get(uid);
  if (existing) {
    if (existing.cwmUserStatus === 'suspended') {
      return { status: 403, error: 'This account is suspended.' };
    }
    return { session: existing };
  }

  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!idToken || idToken.startsWith('appwp1.')) {
    return { status: 401, error: 'Your session has expired. Please sign in again.' };
  }

  try {
    const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/google', {
      method: 'POST',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'ShivaBlogCMS/1.0',
        ...extractClientDeviceHeaders(req),
      },
      body: JSON.stringify({ idToken }),
    });
    const wpJson = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
    if (!wpRes.ok || typeof wpJson.token !== 'string') {
      return {
        status: wpRes.status || 401,
        error: String(wpJson.message || 'Unable to sync account session.'),
      };
    }
    const hydrated = buildSessionFromPluginPayload(
      `Bearer ${wpJson.token}`,
      wpJson,
      wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
    );
    if (hydrated.cwmUserStatus === 'suspended') {
      return { status: 403, error: 'This account is suspended.' };
    }
    storeWpSession(uid, hydrated);
    return { session: hydrated };
  } catch {
    return { status: 502, error: 'Unable to reach shivapaswan.com.np.' };
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  const defaultJsonParser = express.json({ limit: '128kb' });
  app.use((req, res, next) => {
    if (
      req.path === '/api/cms/media/upload' ||
      req.path === '/api/profile/avatar' ||
      req.path === '/api/cms/sanitize-html' ||
      req.path === '/api/cms/wp/sync-article'
    ) {
      next();
      return;
    }
    defaultJsonParser(req, res, next);
  });

  // Apply security headers and rate limiting to API routes
  app.use('/api', (req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-XSS-Protection', '0');
    const isPublicStaticMedia =
      req.path.startsWith('/cms/media/file/') ||
      req.path.startsWith('/profile/avatar/') ||
      req.path === '/media-proxy';
    if (
      !isPublicStaticMedia &&
      (req.path.startsWith('/auth/') ||
        req.path === '/profile' ||
        req.path.startsWith('/profile/') ||
        req.path.startsWith('/cms/'))
    ) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
    }
    next();
  });

  // CSRF / Origin check on browser state-changing requests
  app.use('/api', (req, res, next) => {
    const method = req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      next();
      return;
    }
    const originHeader = req.get('origin');
    if (originHeader) {
      try {
        const originHost = new URL(originHeader).hostname.toLowerCase();
        const reqHost = (req.get('x-forwarded-host') || req.get('host') || '').split(':')[0].toLowerCase();
        const appUrlHost = (() => {
          try {
            return process.env.APP_URL ? new URL(process.env.APP_URL).hostname.toLowerCase() : '';
          } catch {
            return '';
          }
        })();
        const isAllowed =
          originHost === reqHost ||
          originHost === 'localhost' ||
          originHost === '127.0.0.1' ||
          (appUrlHost !== '' && originHost === appUrlHost);
        if (!isAllowed) {
          res.status(403).json({ error: 'Blocked cross-origin CSRF request.' });
          return;
        }
      } catch {
        res.status(403).json({ error: 'Invalid request Origin header.' });
        return;
      }
    }
    next();
  });
  app.use('/api', rateLimitMiddleware);

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      protocol: 'https-rest-only',
      xmlRpcEnabled: false,
      tokenVerifierReady: Boolean(adminAuth),
    });
  });

  // Explicit server-side session revocation on sign-out
  app.post('/api/auth/revoke', verifyBearerToken, (req: AuthenticatedRequest, res) => {
    if (req.authUid) {
      revokedBeforeByUid.set(req.authUid, Math.floor(Date.now() / 1000));
      console.info(`[auth] Session watermark revoked for user:${privacyHash(req.authUid)}`);
    }
    res.json({ revoked: true });
  });

  // Account Authentication (Login with Email + Password; enforces optional 2FA when enabled)
  app.post('/api/auth/wp/login', async (req, res) => {
    const body = (req.body || {}) as {
      identifier?: unknown;
      username?: unknown;
      email?: unknown;
      password?: unknown;
    };
    const identifier = String(body.email || body.identifier || body.username || '').trim().toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';

    if (!identifier || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (!password) {
      res.status(400).json({ error: 'Password is required.' });
      return;
    }

    const clientKey = `${req.ip || 'ip'}:wp:${identifier}`;
    const now = Date.now();
    const failState = wpLoginFailStore.get(clientKey);
    if (failState && failState.lockedUntil > now) {
      const waitSec = Math.ceil((failState.lockedUntil - now) / 1000);
      res.status(429).json({
        error: `Too many failed login attempts. Try again in ${waitSec}s.`,
      });
      return;
    }

    const deviceHeaders = extractClientDeviceHeaders(req);

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 14000);
      try {
        const sendSuccessSession = (session: WpSessionCreds, note: string) => {
          wpLoginFailStore.delete(clientKey);
          const uidKey = `wp:${session.wpUserId}`;
          storeWpSession(uidKey, session);
          const appToken = issueAppWpBearerToken(session);
          recordServerAudit(uidKey, 'wp_app_login', uidKey, note);
          res.json({
            appToken,
            userProfile: buildAppUserProfileFromWpSession(session),
            wpSession: serializeWpSession(session),
          });
        };

        const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/login', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
            ...deviceHeaders,
          },
          body: JSON.stringify({ email: identifier, username: identifier, password }),
        });
        const wpJson = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
        const wpMsg = String(wpJson.message || '');

        if (wpRes.ok && wpJson.twoFactorRequired === true && typeof wpJson.challengeToken === 'string') {
          wpLoginFailStore.delete(clientKey);
          const challengeMethod = wpJson.method === 'email' ? 'email' : 'totp';
          res.json({
            twoFactorRequired: true,
            challengeToken: wpJson.challengeToken,
            email: String(wpJson.email || identifier),
            emailMasked: typeof wpJson.emailMasked === 'string' ? wpJson.emailMasked : undefined,
            method: challengeMethod,
            message:
              wpMsg ||
              (challengeMethod === 'email'
                ? 'Enter the 6-digit verification code sent to your email.'
                : 'Enter the 6-digit verification code from your authenticator app.'),
          });
          return;
        }

        if (wpRes.ok && typeof wpJson.token === 'string') {
          const session = buildSessionFromPluginPayload(
            `Bearer ${wpJson.token}`,
            wpJson,
            wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
          );
          if (session.cwmUserStatus === 'suspended') {
            res.status(403).json({
              error: 'This account is suspended.',
            });
            return;
          }
          sendSuccessSession(session, `Signed in as ${session.wpRoleLabel}`);
          return;
        }

        if (wpRes.status === 429) {
          res.status(429).json({ error: wpMsg || 'Too many failed login attempts. Try again later.' });
          return;
        }
        if (wpRes.status === 403) {
          res.status(403).json({
            error: wpMsg || 'This account is suspended.',
          });
          return;
        }
        if (wpRes.status === 400) {
          res.status(400).json({ error: wpMsg || 'Please enter a valid email address and password.' });
          return;
        }

        // Fallback 1: REST Basic Auth (only when WP plugin returned non-2FA failure and never bypasses 2FA)
        const basicHeader = `Basic ${Buffer.from(`${identifier}:${password}`).toString('base64')}`;
        const basicAuth = await fetchAuthoritativeWpSession(basicHeader, controller.signal).catch(() => null);
        if (basicAuth && basicAuth.status === 200 && basicAuth.session) {
          if (basicAuth.session.twoFactorEnabled) {
            res.status(403).json({
              error: 'Two-factor authentication is enabled on this account. Please update and verify with 2FA.',
            });
            return;
          }
          sendSuccessSession(basicAuth.session, `Signed in as ${basicAuth.session.wpRoleLabel}`);
          return;
        }
        if (basicAuth && basicAuth.status === 403) {
          res.status(403).json({
            error: basicAuth.error || 'This account is suspended.',
          });
          return;
        }

        // Fallback 2: Firebase Email/Password sign-in -> Verified ID token exchange (blocked if 2FA is enabled)
        if (firebaseWebApiKey) {
          const fbRes = await fetch(
            `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(firebaseWebApiKey)}`,
            {
              method: 'POST',
              signal: controller.signal,
              redirect: 'error',
              headers: {
                Accept: 'application/json',
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                email: identifier,
                password,
                returnSecureToken: true,
              }),
            }
          ).catch(() => null);

          if (fbRes && fbRes.ok) {
            const fbJson = (await fbRes.json().catch(() => ({}))) as { idToken?: unknown };
            if (typeof fbJson.idToken === 'string' && fbJson.idToken.trim()) {
              const gRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/google', {
                method: 'POST',
                signal: controller.signal,
                redirect: 'error',
                headers: {
                  Accept: 'application/json',
                  'Content-Type': 'application/json',
                  'User-Agent': 'ShivaBlogCMS/1.0',
                  ...deviceHeaders,
                },
                body: JSON.stringify({ idToken: fbJson.idToken.trim() }),
              }).catch(() => null);

              if (gRes) {
                const gJson = (await gRes.json().catch(() => ({}))) as Record<string, unknown>;
                if (gRes.ok && typeof gJson.token === 'string') {
                  const session = buildSessionFromPluginPayload(
                    `Bearer ${gJson.token}`,
                    gJson,
                    gJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
                  );
                  if (session.twoFactorEnabled) {
                    res.status(403).json({
                      error: 'Two-factor authentication is enabled on this account. Please sign in with your account password and 6-digit code.',
                    });
                    return;
                  }
                  if (session.cwmUserStatus === 'suspended') {
                    res.status(403).json({
                      error: 'This account is suspended.',
                    });
                    return;
                  }
                  sendSuccessSession(session, `Signed in via verified email sync as ${session.wpRoleLabel}`);
                  return;
                }
                const gMsg = String(gJson.message || '');
                const gLower = gMsg.toLowerCase();
                if (
                  gRes.status === 401 &&
                  (gLower.includes('verified') || gLower.includes('provider') || gLower.includes('google sign-in'))
                ) {
                  res.status(403).json({
                    error: 'Your email address is not verified yet or requires setting a password. Please verify your email or use Forgot password.',
                  });
                  return;
                }
                if (gRes.status === 403) {
                  res.status(403).json({
                    error: gMsg || 'This account is suspended.',
                  });
                  return;
                }
              }
            }
          }
        }

        if (wpRes.status === 404 || wpJson.code === 'rest_no_route') {
          res.status(503).json({
            error: 'Authentication endpoint is not active yet. Upload and activate the updated Shiva Blog CMS Connector plugin on shivapaswan.com.np.',
          });
          return;
        }

        const nextFails = (failState?.count || 0) + 1;
        wpLoginFailStore.set(clientKey, {
          count: nextFails,
          lockedUntil: nextFails >= 6 ? now + 15 * 60 * 1000 : 0,
        });
        res.status(wpRes.status || 401).json({
          error: wpMsg || 'Invalid email address or password.',
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np login service.' });
    }
  });

  // Verify 2FA code (Email OTP or Authenticator TOTP) during Email+Password login
  app.post('/api/auth/wp/2fa/verify-login', strictActionRateLimit('wp_2fa_login', 10, '2FA verification'), async (req, res) => {
    const body = (req.body || {}) as { challengeToken?: unknown; code?: unknown };
    const challengeToken = typeof body.challengeToken === 'string' ? body.challengeToken.trim() : '';
    const code = typeof body.code === 'string' ? body.code.replace(/\s+/g, '') : '';
    if (!challengeToken || !/^\d{6}$/.test(code)) {
      res.status(400).json({ error: 'Enter the 6-digit verification code.' });
      return;
    }

    const deviceHeaders = extractClientDeviceHeaders(req);
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/verify-login', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
            ...deviceHeaders,
          },
          body: JSON.stringify({ challengeToken, code }),
        });
        const wpJson = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!wpRes.ok || typeof wpJson.token !== 'string') {
          res.status(wpRes.status || 401).json({
            error: String(wpJson.message || 'Invalid or expired two-factor verification code.'),
          });
          return;
        }
        const session = buildSessionFromPluginPayload(
          `Bearer ${wpJson.token}`,
          wpJson,
          wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
        );
        if (session.cwmUserStatus === 'suspended') {
          res.status(403).json({ error: 'This account is suspended.' });
          return;
        }
        const uidKey = `wp:${session.wpUserId}`;
        storeWpSession(uidKey, session);
        const appToken = issueAppWpBearerToken(session);
        recordServerAudit(uidKey, 'wp_2fa_login', uidKey, `Verified 2FA sign-in as ${session.wpRoleLabel}`);
        res.json({
          appToken,
          userProfile: buildAppUserProfileFromWpSession(session),
          wpSession: serializeWpSession(session),
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np verification service.' });
    }
  });

  // Resend Email 2FA OTP during Email+Password login challenge
  app.post('/api/auth/wp/2fa/send-login-code', strictActionRateLimit('wp_2fa_resend', 8, '2FA email code'), async (req, res) => {
    const body = (req.body || {}) as { challengeToken?: unknown };
    const challengeToken = typeof body.challengeToken === 'string' ? body.challengeToken.trim() : '';
    if (!challengeToken) {
      res.status(400).json({ error: 'Missing two-factor verification session.' });
      return;
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/send-code', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
          body: JSON.stringify({ challengeToken }),
        });
        const wpJson = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!wpRes.ok) {
          res.status(wpRes.status).json({ error: String(wpJson.message || 'Unable to send email verification code.') });
          return;
        }
        res.json({
          sent: true,
          method: 'email',
          emailMasked: typeof wpJson.emailMasked === 'string' ? wpJson.emailMasked : undefined,
          message: String(wpJson.message || 'A new verification code was sent to your email.'),
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach verification email service.' });
    }
  });

  // App Registration (creates Subscriber account)
  app.post('/api/auth/wp/register', strictActionRateLimit('wp_register', 6, 'registration'), async (req, res) => {
    const body = (req.body || {}) as {
      username?: unknown;
      displayName?: unknown;
      email?: unknown;
      password?: unknown;
    };
    const cleanUser = typeof body.username === 'string' ? body.username.trim() : '';
    const cleanDisplay = typeof body.displayName === 'string' && body.displayName.trim() ? body.displayName.trim() : cleanUser;
    const cleanEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const cleanPass = typeof body.password === 'string' ? body.password : '';

    if (cleanUser.length < 2 || cleanUser.length > 50) {
      res.status(400).json({ error: 'Full name or username must be between 2 and 50 characters.' });
      return;
    }
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (cleanPass.length < 6 || cleanPass.length > 128) {
      res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
      return;
    }

    const deviceHeaders = extractClientDeviceHeaders(req);

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const regRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/register', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
            ...deviceHeaders,
          },
          body: JSON.stringify({
            username: cleanUser,
            displayName: cleanDisplay,
            email: cleanEmail,
            password: cleanPass,
          }),
        });
        const wpJson = (await regRes.json().catch(() => ({}))) as Record<string, unknown>;

        if (regRes.status === 404 || wpJson.code === 'rest_no_route') {
          res.status(503).json({
            error: 'Registration endpoint is not active yet. Upload and activate the updated Shiva Blog CMS Connector plugin.',
          });
          return;
        }
        if (!regRes.ok || typeof wpJson.token !== 'string') {
          res.status(regRes.status || 400).json({
            error: String(wpJson.message || `Registration failed (HTTP ${regRes.status}).`),
          });
          return;
        }

        const session = buildSessionFromPluginPayload(
          `Bearer ${wpJson.token}`,
          wpJson,
          wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
        );
        const uidKey = `wp:${session.wpUserId}`;
        storeWpSession(uidKey, session);
        const appToken = issueAppWpBearerToken(session);

        recordServerAudit(uidKey, 'wp_app_register', uidKey, 'Registered new Subscriber account');
        res.status(201).json({
          appToken,
          userProfile: buildAppUserProfileFromWpSession(session),
          wpSession: serializeWpSession(session),
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np registration service.' });
    }
  });

  // Password Reset (Email address only)
  app.post('/api/auth/wp/forgot-password', strictActionRateLimit('wp_forgot', 5, 'password reset'), async (req, res) => {
    const body = (req.body || {}) as { identifier?: unknown; email?: unknown };
    const cleanEmail = String(body.email || body.identifier || '').trim().toLowerCase();
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/forgot-password', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
          body: JSON.stringify({ email: cleanEmail, identifier: cleanEmail }),
        });
        const data = (await wpRes.json().catch(() => ({}))) as { message?: string; sent?: boolean; code?: string };
        if (wpRes.status === 404 || data.code === 'rest_no_route') {
          res.status(503).json({
            error: 'Password reset endpoint is not active yet. Update the Shiva Blog CMS Connector plugin.',
          });
          return;
        }
        if (!wpRes.ok) {
          res.status(wpRes.status).json({ error: data.message || 'Unable to send password reset email.' });
          return;
        }
        res.json({
          sent: Boolean(data.sent),
          message: data.message || 'If a matching account exists for this email address, a password reset link was sent.',
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np password reset service.' });
    }
  });

  // Google Sign-In -> Login OR Create New Subscriber Account (NEVER enforces 2FA)
  app.post('/api/auth/wp/google', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const authHeader = String(req.headers.authorization || '');
    const bodyToken = typeof (req.body as { idToken?: unknown } | undefined)?.idToken === 'string'
      ? (req.body as { idToken: string }).idToken.trim()
      : '';
    const idToken = bodyToken || (authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '');
    if (!idToken || idToken.startsWith('appwp1.')) {
      res.status(400).json({ error: 'Verified Google ID token is required.' });
      return;
    }

    const deviceHeaders = extractClientDeviceHeaders(req);

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/google', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
            ...deviceHeaders,
          },
          body: JSON.stringify({ idToken }),
        });
        const wpJson = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!wpRes.ok || typeof wpJson.token !== 'string') {
          const prev = wpSessionsByUid.get(uid);
          if (prev?.currentSid) wpSessionsBySid.delete(prev.currentSid);
          if (prev) wpSessionsByUid.delete(`wp:${prev.wpUserId}`);
          wpSessionsByUid.delete(uid);
          res.status(wpRes.status || 400).json({
            error: String(wpJson.message || `Google sign-in failed (HTTP ${wpRes.status}).`),
          });
          return;
        }

        const session = buildSessionFromPluginPayload(
          `Bearer ${wpJson.token}`,
          wpJson,
          wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
        );
        if (session.cwmUserStatus === 'suspended') {
          if (session.currentSid) wpSessionsBySid.delete(session.currentSid);
          wpSessionsByUid.delete(uid);
          wpSessionsByUid.delete(`wp:${session.wpUserId}`);
          res.status(403).json({
            error: 'This account is suspended.',
          });
          return;
        }

        // Sync Google profile picture ONLY for new users or existing users without a custom photo yet.
        const googlePic = req.authPicture || '';
        const hasRealPhoto = session.wpPhotoUrl
          ? session.wpPhotoUrl.includes('gravatar.com/avatar/')
            ? await hasRealGravatarUrl(session.wpPhotoUrl)
            : true
          : false;

        if (!hasRealPhoto && googlePic) {
          session.wpPhotoUrl = googlePic;
          await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/profile', {
            method: 'POST',
            redirect: 'error',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
              Authorization: `Bearer ${wpJson.token}`,
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
            body: JSON.stringify({
              displayName: session.wpDisplayName,
              firstName: session.firstName || '',
              lastName: session.lastName || '',
              bio: session.bio || '',
              photoURL: googlePic,
              avatarSource: 'google',
            }),
          }).catch(() => {});
        } else if (!hasRealPhoto) {
          session.wpPhotoUrl = undefined;
        }

        storeWpSession(uid, session);

        recordServerAudit(
          uid,
          Boolean(wpJson.created) ? 'wp_google_register' : 'wp_google_login',
          `wp_user:${session.wpUserId}`,
          `${Boolean(wpJson.created) ? 'Created account via Google' : 'Signed in via Google'} (${session.wpRoleLabel})`
        );

        res.status(wpRes.status).json({
          ...serializeWpSession(session),
          created: Boolean(wpJson.created),
          userProfile: buildAppUserProfileFromWpSession(session),
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np for Google sign-in.' });
    }
  });

  // Live Session Refresh (supports both appwp1 tokens and Firebase Google tokens)
  app.get('/api/auth/wp/session', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    let existing = (req.authSid ? wpSessionsBySid.get(req.authSid) : undefined) || wpSessionsByUid.get(uid);
    if (!existing) {
      const hydrated = await resolveWpSessionForAuthRequest(req);
      if (hydrated.status === 403) {
        res.status(403).json({
          connected: false,
          cwmUserStatus: 'suspended',
          error: hydrated.error || 'This account is suspended.',
        });
        return;
      }
      if (!hydrated.session) {
        res.json({ connected: false });
        return;
      }
      existing = hydrated.session;
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const resolved = await fetchAuthoritativeWpSession(existing.authHeader, controller.signal);
        if (!resolved.session) {
          if (existing.currentSid) {
            wpSessionsBySid.delete(existing.currentSid);
            revokedAppSids.add(existing.currentSid);
          }
          if (!req.authSid || wpSessionsByUid.get(uid)?.currentSid === existing.currentSid) {
            wpSessionsByUid.delete(uid);
            wpSessionsByUid.delete(`wp:${existing.wpUserId}`);
          }
          res.status(resolved.status || 401).json({
            connected: false,
            cwmUserStatus: resolved.status === 403 ? 'suspended' : undefined,
            error: resolved.error || 'Session expired.',
          });
          return;
        }
        storeWpSession(uid, resolved.session);
        res.json({
          connected: true,
          userProfile: buildAppUserProfileFromWpSession(resolved.session),
          wpSession: serializeWpSession(resolved.session),
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.json({
        connected: true,
        userProfile: buildAppUserProfileFromWpSession(existing),
        wpSession: serializeWpSession(existing),
      });
    }
  });

  app.post('/api/auth/wp/logout', verifyBearerToken, (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const sid = req.authSid || '';
    const all = Boolean((req.body as { all?: unknown } | undefined)?.all);
    const session = (sid ? wpSessionsBySid.get(sid) : undefined) || wpSessionsByUid.get(uid);
    const rawAuth = session ? openWpAuthHeader(session.authHeader) : '';
    if (rawAuth.startsWith('Bearer scms1.')) {
      fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/logout', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: rawAuth,
        },
        body: JSON.stringify({ all }),
      }).catch(() => {});
    }
    if (all && session) {
      for (const [sidKey, sess] of Array.from(wpSessionsBySid.entries())) {
        if (sess.wpUserId === session.wpUserId) {
          wpSessionsBySid.delete(sidKey);
          revokedAppSids.add(sidKey);
        }
      }
      wpSessionsByUid.delete(uid);
      wpSessionsByUid.delete(`wp:${session.wpUserId}`);
      const nowSec = Math.floor(Date.now() / 1000);
      revokedBeforeByUid.set(uid, nowSec);
      revokedBeforeByUid.set(`wp:${session.wpUserId}`, nowSec);
    } else if (sid) {
      wpSessionsBySid.delete(sid);
      revokedAppSids.add(sid);
      if (wpSessionsByUid.get(uid)?.currentSid === sid) {
        wpSessionsByUid.delete(uid);
      }
      if (session && wpSessionsByUid.get(`wp:${session.wpUserId}`)?.currentSid === sid) {
        wpSessionsByUid.delete(`wp:${session.wpUserId}`);
      }
    } else {
      if (session?.currentSid) {
        wpSessionsBySid.delete(session.currentSid);
        revokedAppSids.add(session.currentSid);
      }
      if (session) {
        wpSessionsByUid.delete(`wp:${session.wpUserId}`);
      }
      wpSessionsByUid.delete(uid);
      revokedBeforeByUid.set(uid, Math.floor(Date.now() / 1000));
    }
    res.json({ loggedOut: true, signedOutAll: all });
  });

  function toEpochSeconds(val: unknown): number {
    if (typeof val === 'number' && Number.isFinite(val)) {
      return val > 10_000_000_000 ? Math.floor(val / 1000) : Math.floor(val);
    }
    if (typeof val === 'string' && val.trim()) {
      const asNum = Number(val.trim());
      if (Number.isFinite(asNum) && asNum > 0) {
        return asNum > 10_000_000_000 ? Math.floor(asNum / 1000) : Math.floor(asNum);
      }
      const parsed = Date.parse(val);
      if (!Number.isNaN(parsed)) {
        return Math.floor(parsed / 1000);
      }
    }
    return 0;
  }

  function normalizeDeviceList(
    rawList: Array<Record<string, unknown>>,
    activeSid: string
  ) {
    return rawList.map((d) => ({
      sid: String(d.sid || ''),
      deviceName: String(d.deviceName || 'Shiva Blog Device'),
      platform: String(d.platform || 'web'),
      source: d.source === 'web' ? 'web' : 'app',
      authMethod: String(d.authMethod || 'email_password'),
      ipMasked: String(d.ipMasked || ''),
      createdAt: toEpochSeconds(d.createdAt),
      lastActiveAt: toEpochSeconds(d.lastActiveAt),
      isCurrent: Boolean(d.isCurrent || (activeSid && String(d.sid || '') === activeSid)),
    }));
  }

  // Logged-In Devices & Session Management
  app.get('/api/auth/sessions', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    const rawAuth = openWpAuthHeader(session.authHeader);
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/sessions', {
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          Authorization: rawAuth,
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      const data = (await wpRes.json().catch(() => ({}))) as {
        totalDevices?: number;
        activeCount?: number;
        currentSid?: string;
        devices?: Array<Record<string, unknown>>;
        sessions?: Array<Record<string, unknown>>;
        message?: string;
      };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Unable to load active devices.' });
        return;
      }
      const activeSid = String(data.currentSid || req.authSid || session.currentSid || '');
      const rawList = Array.isArray(data.devices)
        ? data.devices
        : Array.isArray(data.sessions)
          ? data.sessions
          : [];
      const devices = normalizeDeviceList(rawList, activeSid);
      const totalDevices = typeof data.totalDevices === 'number'
        ? data.totalDevices
        : typeof data.activeCount === 'number'
          ? data.activeCount
          : devices.length;
      session.activeDevicesCount = totalDevices;
      storeWpSession(req.authUid!, session);
      res.json({
        totalDevices,
        currentSid: activeSid,
        devices,
      });
    } catch {
      res.status(502).json({ error: 'Unable to reach device session service.' });
    }
  });

  app.post('/api/auth/sessions/revoke', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    const body = (req.body || {}) as { sid?: unknown; allOthers?: unknown; all?: unknown };
    const targetSid = typeof body.sid === 'string' ? body.sid.trim() : '';
    const allOthers = Boolean(body.allOthers);
    const revokeAll = Boolean(body.all);
    if (!revokeAll && !allOthers && !targetSid) {
      res.status(400).json({ error: 'Specify a device sid, allOthers: true, or all: true.' });
      return;
    }

    const rawAuth = openWpAuthHeader(session.authHeader);
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/sessions/revoke', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: rawAuth,
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({ sid: targetSid, allOthers, all: revokeAll }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as {
        revoked?: boolean;
        signedOutAll?: boolean;
        totalDevices?: number;
        activeCount?: number;
        currentSid?: string;
        devices?: Array<Record<string, unknown>>;
        sessions?: Array<Record<string, unknown>>;
        message?: string;
      };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Unable to sign out device.' });
        return;
      }

      if (revokeAll) {
        for (const [sidKey, sess] of Array.from(wpSessionsBySid.entries())) {
          if (sess.wpUserId === session.wpUserId) {
            wpSessionsBySid.delete(sidKey);
            revokedAppSids.add(sidKey);
          }
        }
        wpSessionsByUid.delete(uid);
        wpSessionsByUid.delete(`wp:${session.wpUserId}`);
        const nowSec = Math.floor(Date.now() / 1000);
        revokedBeforeByUid.set(uid, nowSec);
        revokedBeforeByUid.set(`wp:${session.wpUserId}`, nowSec);
        recordServerAudit(uid, 'revoke_all_devices', 'all_devices', 'Signed out all active devices');
        res.json({
          revoked: true,
          signedOutAll: true,
          totalDevices: 0,
          currentSid: '',
          devices: [],
        });
        return;
      }

      const activeSid = String(data.currentSid || req.authSid || session.currentSid || '');
      if (allOthers) {
        for (const [sidKey, sess] of Array.from(wpSessionsBySid.entries())) {
          if (sess.wpUserId === session.wpUserId && sidKey !== activeSid) {
            wpSessionsBySid.delete(sidKey);
            revokedAppSids.add(sidKey);
          }
        }
      } else if (targetSid) {
        wpSessionsBySid.delete(targetSid);
        revokedAppSids.add(targetSid);
      }

      const rawList = Array.isArray(data.devices)
        ? data.devices
        : Array.isArray(data.sessions)
          ? data.sessions
          : [];
      const devices = normalizeDeviceList(rawList, activeSid);
      const totalDevices = typeof data.totalDevices === 'number'
        ? data.totalDevices
        : typeof data.activeCount === 'number'
          ? data.activeCount
          : devices.length;
      session.activeDevicesCount = totalDevices;
      storeWpSession(uid, session);
      recordServerAudit(
        uid,
        'revoke_device_session',
        allOthers ? 'all_other_devices' : targetSid,
        allOthers ? 'Signed out all other devices' : `Signed out device ${targetSid}`
      );
      res.json({
        revoked: true,
        totalDevices,
        currentSid: activeSid,
        devices,
      });
    } catch {
      res.status(502).json({ error: 'Unable to update device sessions.' });
    }
  });

  // Recent Login History (synced across app & website)
  app.get('/api/auth/login-history', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/login-history', {
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      const data = (await wpRes.json().catch(() => ({}))) as { history?: Array<Record<string, unknown>>; total?: number; message?: string };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Unable to load login history.' });
        return;
      }
      const rawHistory = Array.isArray(data.history) ? data.history : [];
      const history = rawHistory.map((item) => ({
        time: String(item.time || ''),
        timeLabel: String(item.timeLabel || ''),
        device: String(item.device || 'Device'),
        platform: String(item.platform || 'unknown'),
        source: item.source === 'web' ? 'web' : 'app',
        authMethod: String(item.authMethod || 'email_password'),
        ipMasked: String(item.ipMasked || 'Unknown'),
        newDevice: Boolean(item.newDevice),
        status: String(item.status || 'success'),
      }));
      res.json({
        history,
        total: typeof data.total === 'number' ? data.total : history.length,
      });
    } catch {
      res.status(502).json({ error: 'Unable to reach login history service.' });
    }
  });

  // Change or Set Password
  app.post('/api/auth/change-password', verifyBearerToken, strictActionRateLimit('change_password', 8, 'password change'), async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }

    const body = (req.body || {}) as {
      currentPassword?: unknown;
      newPassword?: unknown;
      revokeOtherDevices?: unknown;
    };
    const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
    const revokeOtherDevices = Boolean(body.revokeOtherDevices);

    if (newPassword.length < 6 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be between 6 and 128 characters.' });
      return;
    }

    const rawAuth = openWpAuthHeader(session.authHeader);
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/change-password', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: rawAuth,
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({
          currentPassword,
          newPassword,
          revokeOtherDevices,
        }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as {
        updated?: boolean;
        hasLocalPassword?: boolean;
        activeDevicesCount?: number;
        message?: string;
      };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Unable to update password.' });
        return;
      }

      if (adminAuth && !uid.startsWith('wp:')) {
        await adminAuth.updateUser(uid, { password: newPassword }).catch(() => {});
      }

      if (revokeOtherDevices) {
        const keepSid = req.authSid || session.currentSid || '';
        for (const [sidKey, sess] of Array.from(wpSessionsBySid.entries())) {
          if (sess.wpUserId === session.wpUserId && sidKey !== keepSid) {
            wpSessionsBySid.delete(sidKey);
            revokedAppSids.add(sidKey);
          }
        }
      }

      session.hasLocalPassword = true;
      if (typeof data.activeDevicesCount === 'number') {
        session.activeDevicesCount = data.activeDevicesCount;
      }
      storeWpSession(uid, session);
      recordServerAudit(uid, 'change_password', `wp_user:${session.wpUserId}`, 'Updated account password');

      res.json({
        updated: true,
        hasLocalPassword: true,
        activeDevicesCount: session.activeDevicesCount ?? 1,
        message: data.message || 'Password updated successfully.',
        userProfile: buildAppUserProfileFromWpSession(session),
      });
    } catch {
      res.status(502).json({ error: 'Unable to update password right now.' });
    }
  });

  // Two-Factor Authentication (Optional, Email + Password only; supports 'totp' & 'email'; never Google Sign-In)
  app.get('/api/auth/2fa/status', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/status', {
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      const data = (await wpRes.json().catch(() => ({}))) as {
        enabled?: boolean;
        pendingSetup?: boolean;
        hasPendingSetup?: boolean;
        pendingMethod?: string | null;
        method?: string;
        availableMethods?: string[];
        emailMasked?: string;
        hasLocalPassword?: boolean;
        googleSkipsTwoFactor?: boolean;
        message?: string;
      };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Unable to load two-factor status.' });
        return;
      }
      const method: 'totp' | 'email' = data.method === 'email' ? 'email' : 'totp';
      session.twoFactorEnabled = Boolean(data.enabled);
      session.twoFactorMethod = method;
      if (typeof data.hasLocalPassword === 'boolean') {
        session.hasLocalPassword = data.hasLocalPassword;
      }
      storeWpSession(req.authUid!, session);
      res.json({
        enabled: Boolean(data.enabled),
        hasPendingSetup: Boolean(data.pendingSetup ?? data.hasPendingSetup),
        pendingMethod: data.pendingMethod === 'email' || data.pendingMethod === 'totp' ? data.pendingMethod : null,
        method,
        availableMethods: Array.isArray(data.availableMethods) ? data.availableMethods : ['totp', 'email'],
        emailMasked: typeof data.emailMasked === 'string' ? data.emailMasked : undefined,
        hasLocalPassword: typeof data.hasLocalPassword === 'boolean' ? data.hasLocalPassword : session.hasLocalPassword ?? true,
        googleSkipsTwoFactor: true,
      });
    } catch {
      res.status(502).json({ error: 'Unable to reach two-factor authentication service.' });
    }
  });

  app.post('/api/auth/2fa/setup', verifyBearerToken, strictActionRateLimit('2fa_setup', 10, '2FA setup'), async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    const reqMethod = (req.body as { method?: unknown } | undefined)?.method === 'email' ? 'email' : 'totp';
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/setup', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({ method: reqMethod }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: String(data.message || 'Unable to initialize 2FA setup.') });
        return;
      }
      res.json(data);
    } catch {
      res.status(502).json({ error: 'Unable to reach two-factor authentication setup service.' });
    }
  });

  app.post('/api/auth/2fa/send-code', verifyBearerToken, strictActionRateLimit('2fa_send_code', 8, '2FA email code'), async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    const rawPurpose = (req.body as { purpose?: unknown } | undefined)?.purpose;
    const purpose = rawPurpose === 'setup' ? 'setup' : 'disable';
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/send-code', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({ purpose }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: String(data.message || 'Unable to send email verification code.') });
        return;
      }
      res.json(data);
    } catch {
      res.status(502).json({ error: 'Unable to reach email verification service.' });
    }
  });

  app.post('/api/auth/2fa/enable', verifyBearerToken, strictActionRateLimit('2fa_enable', 10, '2FA setup'), async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    const body = (req.body || {}) as { code?: unknown; method?: unknown };
    const code = String(body.code || '').replace(/\s+/g, '');
    const method = body.method === 'email' ? 'email' : body.method === 'totp' ? 'totp' : undefined;
    if (!/^\d{6}$/.test(code)) {
      res.status(400).json({ error: 'Enter a valid 6-digit verification code.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/enable', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({ code, ...(method ? { method } : {}) }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as { enabled?: boolean; method?: string; message?: string };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Invalid verification code.' });
        return;
      }
      const activeMethod: 'totp' | 'email' = data.method === 'email' || method === 'email' ? 'email' : 'totp';
      session.twoFactorEnabled = true;
      session.twoFactorMethod = activeMethod;
      storeWpSession(uid, session);
      recordServerAudit(uid, 'enable_2fa', `wp_user:${session.wpUserId}`, `Enabled optional ${activeMethod} two-factor authentication`);
      res.json({
        enabled: true,
        method: activeMethod,
        message: data.message || 'Two-factor authentication is now enabled for email and password sign-ins.',
        userProfile: buildAppUserProfileFromWpSession(session),
      });
    } catch {
      res.status(502).json({ error: 'Unable to enable two-factor authentication.' });
    }
  });

  app.post('/api/auth/2fa/disable', verifyBearerToken, strictActionRateLimit('2fa_disable', 10, '2FA disable'), async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Authentication required.' });
      return;
    }
    const body = (req.body || {}) as { currentPassword?: unknown; password?: unknown; code?: unknown };
    const passwordValue = typeof body.currentPassword === 'string'
      ? body.currentPassword
      : typeof body.password === 'string'
        ? body.password
        : '';
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/2fa/disable', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({
          password: passwordValue,
          currentPassword: passwordValue,
          code: typeof body.code === 'string' ? body.code.replace(/\s+/g, '') : '',
        }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as { enabled?: boolean; message?: string };
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: data.message || 'Unable to disable two-factor authentication.' });
        return;
      }
      session.twoFactorEnabled = false;
      session.twoFactorMethod = 'totp';
      storeWpSession(uid, session);
      recordServerAudit(uid, 'disable_2fa', `wp_user:${session.wpUserId}`, 'Disabled two-factor authentication');
      res.json({
        enabled: false,
        method: 'totp',
        message: data.message || 'Two-factor authentication has been turned off.',
        userProfile: buildAppUserProfileFromWpSession(session),
      });
    } catch {
      res.status(502).json({ error: 'Unable to disable two-factor authentication.' });
    }
  });

  // Profile View & Update (live-synced with website so profile/2FA/device changes appear immediately)
  app.get('/api/profile', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    if (!resolved.session) {
      res.status(404).json({ error: resolved.error || 'No profile connected yet.' });
      return;
    }
    let liveSession = resolved.session;
    const live = await fetchAuthoritativeWpSession(resolved.session.authHeader).catch(() => null);
    if (live) {
      if (live.status === 200 && live.session) {
        liveSession = live.session;
        storeWpSession(req.authUid!, liveSession);
      } else if (live.status === 401 || live.status === 403) {
        const sidToDrop = req.authSid || resolved.session.currentSid;
        if (sidToDrop) {
          wpSessionsBySid.delete(sidToDrop);
          revokedAppSids.add(sidToDrop);
        }
        wpSessionsByUid.delete(req.authUid!);
        res.status(live.status).json({ error: live.error || 'Session is no longer active.' });
        return;
      }
    }
    res.json({
      userProfile: buildAppUserProfileFromWpSession(liveSession),
      wpSession: serializeWpSession(liveSession),
    });
  });

  app.put('/api/profile', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const body = (req.body || {}) as {
      displayName?: unknown;
      firstName?: unknown;
      lastName?: unknown;
      bio?: unknown;
      photoURL?: unknown;
    };

    const displayName = stripHtmlTags(String(body.displayName || '')).slice(0, 80).trim();
    if (displayName.length < 2) {
      res.status(400).json({ error: 'Display name must be at least 2 characters.' });
      return;
    }
    const firstName = stripHtmlTags(String(body.firstName || '')).slice(0, 60).trim();
    const lastName = stripHtmlTags(String(body.lastName || '')).slice(0, 60).trim();
    const bio = stripHtmlTags(String(body.bio || '')).slice(0, 600).trim();

    let requestedPhoto: string | undefined;
    if (typeof body.photoURL === 'string') {
      const candidate = body.photoURL.trim();
      if (candidate === '') {
        requestedPhoto = '';
      } else if (
        (candidate.startsWith('https://') || candidate.startsWith('/api/profile/avatar/')) &&
        candidate.length <= 500
      ) {
        requestedPhoto = candidate;
      } else {
        res.status(400).json({ error: 'Invalid profile photo URL.' });
        return;
      }
    }

    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }

    const wpSession = resolved.session;
    if (wpSession) {
      const rawAuth = openWpAuthHeader(wpSession.authHeader);
      try {
        const pluginRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/profile', {
          method: 'POST',
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            Authorization: rawAuth,
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
          body: JSON.stringify({
            displayName,
            firstName,
            lastName,
            bio,
            ...(requestedPhoto !== undefined ? { photoURL: requestedPhoto } : {}),
          }),
        }).catch(() => null);

        if (pluginRes && pluginRes.ok) {
          const meJson = (await pluginRes.json().catch(() => ({}))) as Record<string, unknown>;
          const updatedSession = buildSessionFromPluginPayload(
            rawAuth,
            meJson,
            wpSession.seoPluginDetected
          );
          if (!updatedSession.wpPhotoUrl && requestedPhoto) {
            updatedSession.wpPhotoUrl = requestedPhoto;
          }
          storeWpSession(uid, updatedSession);
        } else {
          if (pluginRes && pluginRes.status === 403) {
            const errJson = (await pluginRes.json().catch(() => ({}))) as { message?: string };
            res.status(403).json({ error: errJson.message || 'Account is not allowed to update profile.' });
            return;
          }
          if (pluginRes && pluginRes.status === 400) {
            const errJson = (await pluginRes.json().catch(() => ({}))) as { message?: string };
            res.status(400).json({ error: errJson.message || 'Invalid profile fields.' });
            return;
          }

          // Fallback to standard /wp/v2/users/me
          await fetch(`${WP_BASE_URL}/users/me`, {
            method: 'POST',
            redirect: 'error',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
              Authorization: rawAuth,
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
            body: JSON.stringify({
              name: displayName,
              first_name: firstName,
              last_name: lastName,
              description: bio,
            }),
          }).catch(() => {});

          wpSession.wpDisplayName = displayName;
          wpSession.firstName = firstName;
          wpSession.lastName = lastName;
          wpSession.bio = bio;
          if (requestedPhoto !== undefined) {
            wpSession.wpPhotoUrl = requestedPhoto || undefined;
          }
          storeWpSession(uid, wpSession);
        }
      } catch {
        wpSession.wpDisplayName = displayName;
        wpSession.firstName = firstName;
        wpSession.lastName = lastName;
        wpSession.bio = bio;
        if (requestedPhoto !== undefined) {
          wpSession.wpPhotoUrl = requestedPhoto || undefined;
        }
        storeWpSession(uid, wpSession);
      }
    }

    if (adminAuth && !uid.startsWith('wp:')) {
      const fbUpdates: { displayName?: string; photoURL?: string | null } = { displayName };
      if (requestedPhoto && requestedPhoto.startsWith('https://')) {
        fbUpdates.photoURL = requestedPhoto;
      } else if (requestedPhoto === '') {
        fbUpdates.photoURL = null;
      }
      await adminAuth.updateUser(uid, fbUpdates).catch(() => {});
    }

    const latestSession = (req.authSid ? wpSessionsBySid.get(req.authSid) : undefined) || wpSessionsByUid.get(uid);
    recordServerAudit(uid, 'update_profile', uid, `Updated profile (${displayName})`);

    res.json({
      updated: true,
      userProfile: latestSession
        ? buildAppUserProfileFromWpSession(latestSession)
        : {
            uid,
            displayName,
            firstName,
            lastName,
            bio,
            photoURL: requestedPhoto || undefined,
            email: req.authEmail || '',
          },
    });
  });

  // Upload Profile Photo (for any logged-in user or writer, magic-byte validated <= 5MB)
  app.post(
    '/api/profile/avatar',
    express.json({ limit: '7mb' }),
    verifyBearerToken,
    async (req: AuthenticatedRequest, res) => {
      const uid = req.authUid!;
      const resolved = await resolveWpSessionForAuthRequest(req);
      if (resolved.status === 403) {
        res.status(403).json({ error: resolved.error });
        return;
      }

      const { dataBase64 } = (req.body || {}) as { dataBase64?: unknown };
      if (typeof dataBase64 !== 'string' || dataBase64.length < 16) {
        res.status(400).json({ error: 'Invalid base64 image payload.' });
        return;
      }

      const rawBase64 = dataBase64.replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, '');
      const buf = Buffer.from(rawBase64, 'base64');
      if (buf.byteLength === 0 || buf.byteLength > MAX_MEDIA_BYTES) {
        res.status(413).json({ error: 'Profile photo must be between 1 byte and 5 MB.' });
        return;
      }

      const detected = detectImageMagicBytes(buf);
      if (!detected) {
        res.status(415).json({
          error: 'Unsupported file format. Only valid JPEG, PNG, WebP, or GIF photos are allowed.',
        });
        return;
      }

      const safeFilename = `${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${detected.ext}`;
      const resolvedPath = path.resolve(AVATAR_UPLOAD_ROOT, safeFilename);
      if (!resolvedPath.startsWith(AVATAR_UPLOAD_ROOT + path.sep)) {
        res.status(400).json({ error: 'Invalid avatar filename.' });
        return;
      }
      fs.writeFileSync(resolvedPath, buf);

      let finalAvatarUrl = `/api/profile/avatar/${safeFilename}`;
      const wpSession = resolved.session;
      if (wpSession) {
        const rawAuth = openWpAuthHeader(wpSession.authHeader);
        try {
          const form = new FormData();
          form.append('file', new Blob([buf], { type: detected.mime }), safeFilename);
          const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/profile/avatar', {
            method: 'POST',
            redirect: 'error',
            headers: {
              Authorization: rawAuth,
              Accept: 'application/json',
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
            body: form,
          }).catch(() => null);

          if (wpRes && wpRes.ok) {
            const wpJson = (await wpRes.json().catch(() => ({}))) as {
              photoURL?: unknown;
              avatarUrl?: unknown;
            };
            const candidate = String(wpJson.photoURL || wpJson.avatarUrl || '').trim();
            if (candidate.startsWith('https://')) {
              finalAvatarUrl = candidate;
            }
          } else if (wpRes?.status === 404 && wpSession.capabilities.canUploadFiles) {
            // Fallback to standard /wp/v2/media + /shiva-cms/v1/profile if older plugin is running
            const mediaRes = await fetch(`${WP_BASE_URL}/media`, {
              method: 'POST',
              redirect: 'error',
              headers: {
                Authorization: rawAuth,
                'Content-Type': detected.mime,
                'Content-Disposition': `attachment; filename="${safeFilename}"`,
                Accept: 'application/json',
                'User-Agent': 'ShivaBlogCMS/1.0',
              },
              body: buf,
            }).catch(() => null);
            if (mediaRes && mediaRes.ok) {
              const mJson = (await mediaRes.json().catch(() => ({}))) as { source_url?: unknown };
              const sourceUrl = String(mJson.source_url || '').trim();
              if (sourceUrl.startsWith('https://')) {
                finalAvatarUrl = sourceUrl;
                await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/profile', {
                  method: 'POST',
                  redirect: 'error',
                  headers: {
                    Authorization: rawAuth,
                    'Content-Type': 'application/json',
                    Accept: 'application/json',
                  },
                  body: JSON.stringify({
                    displayName: wpSession.wpDisplayName,
                    photoURL: sourceUrl,
                    avatarSource: 'uploaded',
                  }),
                }).catch(() => {});
              }
            }
          }
        } catch {
          // Local confined avatar URL remains active
        }

        wpSession.wpPhotoUrl = finalAvatarUrl;
        storeWpSession(uid, wpSession);
      }

      if (adminAuth && !uid.startsWith('wp:') && finalAvatarUrl.startsWith('https://')) {
        await adminAuth.updateUser(uid, { photoURL: finalAvatarUrl }).catch(() => {});
      }

      recordServerAudit(uid, 'upload_avatar', safeFilename, `Updated profile photo (${detected.mime})`);
      res.status(201).json({
        photoURL: finalAvatarUrl,
        userProfile: wpSession ? buildAppUserProfileFromWpSession(wpSession) : undefined,
      });
    }
  );

  // Confined Profile Avatar Serving
  app.get('/api/profile/avatar/:filename', (req, res) => {
    const filename = String(req.params.filename || '');
    if (!/^[0-9]+_[a-f0-9]+\.(jpg|png|webp|gif)$/.test(filename)) {
      res.status(400).json({ error: 'Invalid avatar filename' });
      return;
    }
    const resolved = path.resolve(AVATAR_UPLOAD_ROOT, filename);
    if (!resolved.startsWith(AVATAR_UPLOAD_ROOT + path.sep) || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Profile photo not found' });
      return;
    }
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.sendFile(resolved);
  });

  // Register device push token (authenticated + validated, privacy-friendly logging)
  app.post('/api/notifications/register-device', verifyBearerToken, (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const { token, platform, topics } = (req.body || {}) as {
      token?: unknown;
      platform?: unknown;
      topics?: unknown;
    };

    if (typeof token !== 'string' || !/^[a-zA-Z0-9_:\-]{16,4096}$/.test(token)) {
      res.status(400).json({ error: 'Invalid device push token format' });
      return;
    }

    if (platform !== 'android' && platform !== 'ios' && platform !== 'web') {
      res.status(400).json({ error: 'Unsupported device platform' });
      return;
    }

    const sanitizedTopics = Array.isArray(topics)
      ? topics.filter((t): t is string => typeof t === 'string' && ALLOWED_TOPICS.has(t)).slice(0, 4)
      : ['new_posts'];

    const tokenHash = privacyHash(token);
    let userDevices = deviceRegistryByUid.get(uid);
    if (!userDevices) {
      userDevices = new Map();
      deviceRegistryByUid.set(uid, userDevices);
    }

    // Cap per-user registered devices to prevent storage abuse
    if (userDevices.size >= 10 && !userDevices.has(tokenHash)) {
      const oldestKey = userDevices.keys().next().value;
      if (oldestKey) userDevices.delete(oldestKey);
    }

    userDevices.set(tokenHash, {
      tokenHash,
      platform,
      topics: sanitizedTopics,
      updatedAt: new Date().toISOString(),
    });

    console.info(
      `[fcm] Device registered user:${privacyHash(uid)} device:${tokenHash} platform:${platform}`
    );

    res.json({
      registered: true,
      deviceId: tokenHash,
      topics: sanitizedTopics,
    });
  });

  // Update server-tracked notification preferences
  app.put('/api/notifications/preferences', verifyBearerToken, (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const body = (req.body || {}) as Record<string, unknown>;
    const prefs = {
      notifyNewPosts: Boolean(body.notifyNewPosts ?? true),
      notifyVacancies: Boolean(body.notifyVacancies ?? true),
      notifyResults: Boolean(body.notifyResults ?? true),
      notifyExamRoutines: Boolean(body.notifyExamRoutines ?? true),
    };
    userNotificationPrefs.set(uid, prefs);
    res.json({ updated: true, preferences: prefs });
  });

  // Read device registration status (returns masked hashes only, never raw tokens or PII)
  app.get('/api/notifications/status', verifyBearerToken, (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const devices = Array.from(deviceRegistryByUid.get(uid)?.values() || []);
    res.json({
      deviceCount: devices.length,
      devices,
      preferences: userNotificationPrefs.get(uid) || {
        notifyNewPosts: true,
        notifyVacancies: true,
        notifyResults: true,
        notifyExamRoutines: true,
      },
    });
  });

  // Protected WordPress -> FCM dispatch webhook endpoint
  app.post('/api/notifications/dispatch', strictDispatchRateLimit, (req, res) => {
    const configuredSecret = process.env.WP_NOTIFICATION_WEBHOOK_SECRET || '';
    if (!configuredSecret || configuredSecret.length < 16) {
      res.status(503).json({
        error: 'Notification dispatch webhook secret is not configured on the server.',
      });
      return;
    }

    const suppliedSecret = String(req.headers['x-webhook-secret'] || '');
    const expectedBuf = Buffer.from(configuredSecret);
    const suppliedBuf = Buffer.from(suppliedSecret);
    if (
      expectedBuf.length !== suppliedBuf.length ||
      !crypto.timingSafeEqual(expectedBuf, suppliedBuf)
    ) {
      res.status(403).json({ error: 'Invalid notification webhook credentials' });
      return;
    }

    const { topic, title, body, postId, deepLink } = (req.body || {}) as Record<string, unknown>;
    if (typeof topic !== 'string' || !ALLOWED_TOPICS.has(topic)) {
      res.status(400).json({ error: 'Invalid notification topic' });
      return;
    }
    if (typeof title !== 'string' || title.trim().length < 3 || title.length > 140) {
      res.status(400).json({ error: 'Invalid notification title' });
      return;
    }
    if (typeof body !== 'string' || body.trim().length < 3 || body.length > 300) {
      res.status(400).json({ error: 'Invalid notification body' });
      return;
    }
    if (typeof postId !== 'number' || !Number.isInteger(postId) || postId <= 0) {
      res.status(400).json({ error: 'Invalid postId' });
      return;
    }
    if (
      typeof deepLink !== 'string' ||
      !/^https:\/\/(www\.)?shivapaswan\.com\.np\/.+$/.test(deepLink)
    ) {
      res.status(400).json({ error: 'Deep link must be an HTTPS shivapaswan.com.np URL' });
      return;
    }

    console.info(`[fcm-dispatch] Validated topic:${topic} post:${postId}`);
    res.json({
      queued: true,
      topic,
      postId,
      deepLink,
      note: 'Validated payload ready for Firebase Admin SDK messaging().send() on your production FCM server.',
    });
  });

  // Categories endpoint
  app.get('/api/wp/categories', async (req, res) => {
    try {
      const refresh = req.query.refresh === '1';
      const url = `${WP_BASE_URL}/categories?per_page=100&orderby=count&order=desc`;
      const { data, source } = await fetchWpJson<
        Array<{ id: number; name: string; slug: string; count: number; description?: string }>
      >(url, 'categories:all', refresh);

      if (!Array.isArray(data)) {
        res.status(502).json({ error: 'Invalid categories payload from server' });
        return;
      }

      const normalized = data
        .filter((c) => typeof c.id === 'number' && typeof c.name === 'string' && c.count > 0)
        .map((c) => ({
          id: c.id,
          name: decodeHtmlEntities(c.name),
          slug: c.slug,
          count: c.count,
          description: decodeHtmlEntities(c.description || ''),
        }));

      res.json({ categories: normalized, source });
    } catch (error) {
      res.status(502).json({
        error: error instanceof Error ? error.message : 'Failed to fetch categories',
      });
    }
  });

  // Posts feed endpoint (latest, category filter, search)
  app.get('/api/wp/posts', async (req, res) => {
    try {
      const page = Math.max(1, Math.min(500, Number(req.query.page || 1)));
      const perPage = Math.max(1, Math.min(50, Number(req.query.per_page || 12)));
      const category =
        typeof req.query.category === 'string' && /^\d+(,\d+)*$/.test(req.query.category)
          ? req.query.category
          : '';
      const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 80) : '';
      const refresh = req.query.refresh === '1';

      const params = new URLSearchParams({
        page: String(page),
        per_page: String(perPage),
        _embed: '1',
      });
      if (category) params.set('categories', category);
      if (search) params.set('search', search);

      const url = `${WP_BASE_URL}/posts?${params.toString()}`;
      const cacheKey = `posts:${params.toString()}`;
      const { data, headers, source } = await fetchWpJson<RawWpPost[]>(url, cacheKey, refresh);

      if (!Array.isArray(data)) {
        res.status(502).json({ error: 'Invalid posts payload from server' });
        return;
      }

      const articles = data.map(normalizeWpPost);
      const total = Number(headers.get('x-wp-total') || articles.length);
      const totalPages = Number(headers.get('x-wp-totalpages') || 1);

      res.json({
        articles,
        total,
        totalPages,
        page,
        source,
        fetchedAt: new Date().toISOString(),
      });
    } catch (error) {
      res.status(502).json({
        error: error instanceof Error ? error.message : 'Failed to fetch posts',
      });
    }
  });

  // Single post detail endpoint
  app.get('/api/wp/posts/:id', async (req, res) => {
    try {
      const postId = req.params.id;
      if (!/^\d+$/.test(postId)) {
        res.status(400).json({ error: 'Invalid numeric post ID' });
        return;
      }
      const refresh = req.query.refresh === '1';
      const url = `${WP_BASE_URL}/posts/${postId}?_embed=1`;
      const { data, source } = await fetchWpJson<RawWpPost>(url, `post:${postId}`, refresh);
      const article = normalizeWpPost(data);
      res.json({ article, source });
    } catch (error) {
      res.status(502).json({
        error: error instanceof Error ? error.message : 'Failed to fetch article',
      });
    }
  });

  // Public read: Fetch approved comments for an article
  app.get('/api/wp/posts/:id/comments', async (req, res) => {
    const postId = String(req.params.id || '');
    if (!/^\d+$/.test(postId)) {
      res.status(400).json({ error: 'Invalid numeric post ID' });
      return;
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        // 1. Prefer shiva-cms/v1/posts/:id/comments
        const pluginRes = await fetch(
          `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/posts/${postId}/comments`,
          {
            signal: controller.signal,
            redirect: 'error',
            headers: { Accept: 'application/json', 'User-Agent': 'ShivaBlogCMS/1.0' },
          }
        ).catch(() => null);

        if (pluginRes && pluginRes.ok) {
          const data = (await pluginRes.json().catch(() => ({}))) as {
            comments?: Array<Record<string, unknown>>;
            total?: number;
          };
          const comments = (Array.isArray(data.comments) ? data.comments : []).map((c) => ({
            id: Number(c.id || 0),
            postId: Number(c.postId || postId),
            parentId: Number(c.parentId || 0),
            authorId: typeof c.authorId === 'number' ? c.authorId : undefined,
            authorName: decodeHtmlEntities(String(c.authorName || 'Reader')),
            authorAvatarUrl:
              typeof c.authorAvatarUrl === 'string' && c.authorAvatarUrl.startsWith('https://')
                ? c.authorAvatarUrl
                : '',
            authorRoleLabel: c.authorRoleLabel ? String(c.authorRoleLabel) : undefined,
            content: stripHtmlTags(String(c.content || '')),
            date: String(c.date || new Date().toISOString()),
            status: 'approved' as const,
          }));
          res.setHeader('Cache-Control', 'no-store');
          res.json({ comments, total: Number(data.total || comments.length), source: 'shiva_cms_plugin' });
          return;
        }

        // 2. Fallback to standard wp/v2/comments
        const wpRes = await fetch(
          `${WP_BASE_URL}/comments?post=${postId}&per_page=50&orderby=date_gmt&order=desc`,
          {
            signal: controller.signal,
            redirect: 'error',
            headers: { Accept: 'application/json', 'User-Agent': 'ShivaBlogMobile/1.0' },
          }
        );

        if (!wpRes.ok) {
          res.status(wpRes.status).json({ comments: [], total: 0, error: `Unable to load comments (HTTP ${wpRes.status})` });
          return;
        }

        const rawComments = (await wpRes.json()) as Array<{
          id?: number;
          post?: number;
          parent?: number;
          author?: number;
          author_name?: string;
          author_avatar_urls?: Record<string, string>;
          content?: { rendered?: string };
          date_gmt?: string;
          date?: string;
          status?: string;
        }>;
        const comments = (Array.isArray(rawComments) ? rawComments : []).map((c) => {
          const avatarUrl = c.author_avatar_urls?.['96'] || c.author_avatar_urls?.['48'] || '';
          const rawDate = c.date_gmt ? `${c.date_gmt}Z` : c.date || new Date().toISOString();
          return {
            id: Number(c.id || 0),
            postId: Number(c.post || postId),
            parentId: Number(c.parent || 0),
            authorId: typeof c.author === 'number' && c.author > 0 ? c.author : undefined,
            authorName: decodeHtmlEntities(String(c.author_name || 'Reader')),
            authorAvatarUrl: avatarUrl.startsWith('https://') ? avatarUrl : '',
            content: stripHtmlTags(String(c.content?.rendered || '')),
            date: rawDate,
            status: 'approved' as const,
          };
        });
        res.setHeader('Cache-Control', 'no-store');
        res.json({ comments, total: comments.length, source: 'wp_v2' });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ comments: [], total: 0, error: 'Failed to load comments from server.' });
    }
  });

  // Strictly authenticated-only: Post a comment on an article (blocks unauthenticated & suspended users)
  app.post('/api/wp/posts/:id/comments', verifyBearerToken, strictActionRateLimit('comment_post', 12, 'comment posting'), async (req: AuthenticatedRequest, res) => {
    const postId = String(req.params.id || '');
    if (!/^\d+$/.test(postId)) {
      res.status(400).json({ error: 'Invalid numeric post ID' });
      return;
    }

    const body = (req.body || {}) as { content?: unknown; parentId?: unknown };
    const cleanContent = stripHtmlTags(String(body.content || '')).trim();
    if (cleanContent.length < 2 || cleanContent.length > 2000) {
      res.status(400).json({ error: 'Comment must be between 2 and 2000 characters.' });
      return;
    }

    const parentId =
      typeof body.parentId === 'number' && Number.isInteger(body.parentId) && body.parentId > 0
        ? body.parentId
        : 0;

    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    if (!resolved.session) {
      res.status(401).json({
        error: resolved.error || 'Only logged-in users can post a comment. Please sign in first.',
      });
      return;
    }

    const wpSession = resolved.session;
    const rawAuth = openWpAuthHeader(wpSession.authHeader);

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        // 1. Prefer shiva-cms/v1/posts/:id/comments
        const pluginRes = await fetch(
          `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/posts/${postId}/comments`,
          {
            method: 'POST',
            signal: controller.signal,
            redirect: 'error',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
              Authorization: rawAuth,
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
            body: JSON.stringify({ content: cleanContent, parentId }),
          }
        ).catch(() => null);

        if (pluginRes && pluginRes.ok) {
          const pJson = (await pluginRes.json().catch(() => ({}))) as {
            comment?: Record<string, unknown>;
          };
          const c = pJson.comment || {};
          const comment = {
            id: Number(c.id || Date.now()),
            postId: Number(c.postId || postId),
            parentId: Number(c.parentId || parentId),
            authorId: wpSession.wpUserId,
            authorName: decodeHtmlEntities(String(c.authorName || wpSession.wpDisplayName)),
            authorAvatarUrl:
              typeof c.authorAvatarUrl === 'string' && c.authorAvatarUrl
                ? c.authorAvatarUrl
                : wpSession.wpPhotoUrl || '',
            authorRoleLabel: c.authorRoleLabel ? String(c.authorRoleLabel) : wpSession.wpRoleLabel,
            content: stripHtmlTags(String(c.content || cleanContent)),
            date: String(c.date || new Date().toISOString()),
            status: 'approved' as const,
          };
          recordServerAudit(req.authUid!, 'post_comment', `wp_post:${postId}`, 'Posted article comment');
          res.status(201).json({ comment });
          return;
        }

        if (pluginRes && pluginRes.status !== 404) {
          const errJson = (await pluginRes.json().catch(() => ({}))) as { message?: string };
          res.status(pluginRes.status).json({
            error: errJson.message || `Unable to submit comment (HTTP ${pluginRes.status}).`,
          });
          return;
        }

        // 2. Fallback to standard wp/v2/comments using the authenticated WP user's credentials
        const wpRes = await fetch(`${WP_BASE_URL}/comments`, {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            Authorization: rawAuth,
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
          body: JSON.stringify({
            post: Number(postId),
            content: cleanContent,
            ...(parentId > 0 ? { parent: parentId } : {}),
          }),
        });
        const wpJson = (await wpRes.json().catch(() => ({}))) as {
          id?: number;
          message?: string;
          author_name?: string;
          date_gmt?: string;
          status?: string;
        };

        if (!wpRes.ok || typeof wpJson.id !== 'number') {
          res.status(wpRes.status || 400).json({
            error: wpJson.message || `Comment could not be submitted (HTTP ${wpRes.status}).`,
          });
          return;
        }

        recordServerAudit(req.authUid!, 'post_comment', `wp_post:${postId}`, 'Posted article comment via WP REST');
        res.status(201).json({
          comment: {
            id: wpJson.id,
            postId: Number(postId),
            parentId,
            authorId: wpSession.wpUserId,
            authorName: decodeHtmlEntities(String(wpJson.author_name || wpSession.wpDisplayName)),
            authorAvatarUrl: wpSession.wpPhotoUrl || '',
            authorRoleLabel: wpSession.wpRole !== 'subscriber' ? wpSession.wpRoleLabel : undefined,
            content: cleanContent,
            date: wpJson.date_gmt ? `${wpJson.date_gmt}Z` : new Date().toISOString(),
            status: wpJson.status === 'hold' ? 'pending' : 'approved',
          },
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np comment service.' });
    }
  });

  // Strict HTTPS Image Proxy for offline caching (SSRF-hardened: no redirects, size-capped)
  app.get('/api/media-proxy', async (req, res) => {
    try {
      const rawUrl = typeof req.query.url === 'string' ? req.query.url : '';
      const parsed = new URL(rawUrl);
      if (
        parsed.protocol !== 'https:' ||
        (parsed.hostname !== 'www.shivapaswan.com.np' && parsed.hostname !== 'shivapaswan.com.np') ||
        !parsed.pathname.startsWith('/wp-content/')
      ) {
        res.status(400).json({ error: 'Unsupported media URL' });
        return;
      }

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const imgRes = await fetch(parsed.toString(), {
          signal: controller.signal,
          redirect: 'error',
          headers: { 'User-Agent': 'ShivaBlogMobile/1.0' },
        });
        if (!imgRes.ok) {
          res.status(imgRes.status).end();
          return;
        }
        const contentType = imgRes.headers.get('content-type') || 'image/jpeg';
        if (!contentType.startsWith('image/')) {
          res.status(415).json({ error: 'Invalid image content type' });
          return;
        }
        const contentLength = Number(imgRes.headers.get('content-length') || 0);
        if (contentLength > MAX_MEDIA_BYTES) {
          res.status(413).json({ error: 'Image exceeds maximum allowed size' });
          return;
        }
        const buf = Buffer.from(await imgRes.arrayBuffer());
        if (buf.byteLength > MAX_MEDIA_BYTES) {
          res.status(413).json({ error: 'Image exceeds maximum allowed size' });
          return;
        }
        res.setHeader('Content-Type', contentType);
        res.setHeader('Cache-Control', 'public, max-age=86400');
        res.send(buf);
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(400).json({ error: 'Failed to proxy image' });
    }
  });

  // WordPress Tags endpoint
  app.get('/api/wp/tags', async (req, res) => {
    try {
      const refresh = req.query.refresh === '1';
      const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 60) : '';
      const params = new URLSearchParams({ per_page: '50', orderby: 'count', order: 'desc' });
      if (search) params.set('search', search);
      const url = `${WP_BASE_URL}/tags?${params.toString()}`;
      const { data, source } = await fetchWpJson<
        Array<{ id: number; name: string; slug: string; count: number }>
      >(url, `tags:${params.toString()}`, refresh);

      const tags = Array.isArray(data)
        ? data.map((t) => ({
            id: Number(t.id),
            name: decodeHtmlEntities(String(t.name)),
            slug: String(t.slug),
            count: Number(t.count || 0),
          }))
        : [];
      res.json({ tags, source });
    } catch (error) {
      res.status(502).json({
        error: error instanceof Error ? error.message : 'Failed to fetch tags',
      });
    }
  });

  // Live WordPress REST API & SEO inspection endpoint (Administrator Only)
  app.get('/api/cms/wp/inspect', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolved.session;
    const isAdmin = Boolean(
      wpSession &&
      wpSession.cwmUserStatus !== 'suspended' &&
      (wpSession.wpRole === 'administrator' || wpSession.capabilities?.canManageOptions)
    );
    if (!isAdmin) {
      res.status(403).json({ error: resolved.error || 'Administrator permission required to view REST Security & SEO Status.' });
      return;
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const rootRes = await fetch('https://www.shivapaswan.com.np/wp-json/', {
          signal: controller.signal,
          redirect: 'error',
          headers: { Accept: 'application/json', 'User-Agent': 'ShivaBlogCMS/1.0' },
        });
        const rootData = rootRes.ok ? ((await rootRes.json()) as { namespaces?: string[] }) : {};
        const namespaces = Array.isArray(rootData.namespaces) ? rootData.namespaces : [];

        const xmlRpcRes = await fetch('https://www.shivapaswan.com.np/xmlrpc.php', {
          method: 'POST',
          signal: controller.signal,
        }).catch(() => null);

        res.json({
          httpsOnly: true,
          xmlRpcDisabled: !xmlRpcRes || xmlRpcRes.status === 403 || xmlRpcRes.status === 404 || xmlRpcRes.status === 405,
          seoPluginDetected: namespaces.some((n) => n.startsWith('rankmath/')) ? 'rank_math' : 'standard',
          customPluginActive: namespaces.includes('shiva-cms/v1'),
          namespacesCount: namespaces.length,
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to inspect site REST capabilities right now.' });
    }
  });

  // Account Token / Password / Application Password Connect (with brute-force lockout protection)
  app.post('/api/cms/wp/connect', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const clientKey = `${req.ip || 'ip'}:${uid}`;
    const now = Date.now();
    const failState = wpLoginFailStore.get(clientKey);
    if (failState && failState.lockedUntil > now) {
      const waitSec = Math.ceil((failState.lockedUntil - now) / 1000);
      res.status(429).json({
        error: `Too many failed sign-in attempts. Locked for ${waitSec}s.`,
      });
      return;
    }

    const { username, email, password, appPassword, jwtToken } = (req.body || {}) as {
      username?: unknown;
      email?: unknown;
      password?: unknown;
      appPassword?: unknown;
      jwtToken?: unknown;
    };

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const loginIdentifier = typeof email === 'string' && email.trim()
          ? email.trim().toLowerCase()
          : typeof username === 'string'
            ? username.trim().toLowerCase()
            : '';

        if (loginIdentifier && typeof password === 'string' && password.length >= 1) {
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(loginIdentifier)) {
            res.status(400).json({ error: 'Please enter a valid email address.' });
            return;
          }
          const loginRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/login', {
            method: 'POST',
            signal: controller.signal,
            redirect: 'error',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
              'User-Agent': 'ShivaBlogCMS/1.0',
              ...extractClientDeviceHeaders(req),
            },
            body: JSON.stringify({ email: loginIdentifier, username: loginIdentifier, password }),
          });
          const loginJson = (await loginRes.json().catch(() => ({}))) as Record<string, unknown>;
          if (loginRes.ok && loginJson.twoFactorRequired === true && typeof loginJson.challengeToken === 'string') {
            wpLoginFailStore.delete(clientKey);
            res.json({
              twoFactorRequired: true,
              challengeToken: loginJson.challengeToken,
              email: String(loginJson.email || loginIdentifier),
              method: String(loginJson.method || 'totp'),
              message: String(loginJson.message || 'Enter the 6-digit verification code from your authenticator app.'),
            });
            return;
          }
          if (!loginRes.ok || typeof loginJson.token !== 'string') {
            const nextFails = (failState?.count || 0) + 1;
            wpLoginFailStore.set(clientKey, {
              count: nextFails,
              lockedUntil: nextFails >= 5 ? now + 15 * 60 * 1000 : 0,
            });
            res.status(loginRes.status || 401).json({
              error: String(loginJson.message || `Account login failed (HTTP ${loginRes.status}).`),
            });
            return;
          }

          wpLoginFailStore.delete(clientKey);
          const session = buildSessionFromPluginPayload(
            `Bearer ${loginJson.token}`,
            loginJson,
            loginJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
          );
          storeWpSession(uid, session);
          recordServerAudit(uid, 'wp_connect', `wp_user:${session.wpUserId}`, `Signed in as ${session.wpRoleLabel}`);
          res.json(serializeWpSession(session));
          return;
        }

        // Mode B: JWT Token or Application Password
        let wpAuthHeader = '';
        if (typeof jwtToken === 'string' && jwtToken.trim().length >= 20 && jwtToken.trim().length <= 4096) {
          wpAuthHeader = `Bearer ${jwtToken.trim()}`;
        } else if (
          loginIdentifier.length >= 2 &&
          loginIdentifier.length <= 120 &&
          typeof appPassword === 'string' &&
          appPassword.trim().length >= 8 &&
          appPassword.trim().length <= 160
        ) {
          wpAuthHeader = `Basic ${Buffer.from(`${loginIdentifier}:${appPassword.trim()}`).toString('base64')}`;
        } else {
          res.status(400).json({
            error: 'Provide your email and password, Application Password, or Bearer token.',
          });
          return;
        }

        const resolved = await fetchAuthoritativeWpSession(wpAuthHeader, controller.signal);
        if (!resolved.session) {
          const nextFails = (failState?.count || 0) + 1;
          wpLoginFailStore.set(clientKey, {
            count: nextFails,
            lockedUntil: nextFails >= 5 ? now + 15 * 60 * 1000 : 0,
          });
          res.status(resolved.status || 401).json({
            error: resolved.error || `Authentication rejected (HTTP ${resolved.status}).`,
          });
          return;
        }

        wpLoginFailStore.delete(clientKey);
        storeWpSession(uid, resolved.session);
        recordServerAudit(
          uid,
          'wp_connect',
          `wp_user:${resolved.session.wpUserId}`,
          `Connected account session as ${resolved.session.wpRoleLabel}`
        );
        res.json(serializeWpSession(resolved.session));
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Failed to reach shivapaswan.com.np account service.' });
    }
  });

  // Sync verified Google Sign-In with account backend
  app.post('/api/cms/wp/google-sync', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const authHeader = String(req.headers.authorization || '');
    const bodyToken = typeof (req.body as { idToken?: unknown } | undefined)?.idToken === 'string'
      ? (req.body as { idToken: string }).idToken.trim()
      : '';
    const idToken = bodyToken || (authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '');
    if (!idToken) {
      res.status(400).json({ error: 'Verified Google token is required.' });
      return;
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/google', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
            ...extractClientDeviceHeaders(req),
          },
          body: JSON.stringify({ idToken }),
        });
        const wpJson = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!wpRes.ok || typeof wpJson.token !== 'string') {
          wpSessionsByUid.delete(uid);
          res.status(wpRes.status || 400).json({
            error: String(wpJson.message || `Unable to sync account (HTTP ${wpRes.status}).`),
          });
          return;
        }
        const session = buildSessionFromPluginPayload(
          `Bearer ${wpJson.token}`,
          wpJson,
          wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
        );
        if (session.cwmUserStatus === 'suspended') {
          wpSessionsByUid.delete(uid);
          res.status(403).json({
            error: 'This account is suspended.',
          });
          return;
        }
        storeWpSession(uid, session);
        recordServerAudit(uid, 'wp_google_sync', `wp_user:${session.wpUserId}`, `Synced live role: ${session.wpRoleLabel}`);
        res.status(wpRes.status).json({
          ...serializeWpSession(session),
          created: Boolean(wpJson.created),
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to sync with shivapaswan.com.np API.' });
    }
  });

  // Register new Subscriber account
  app.post('/api/cms/wp/register', verifyBearerToken, strictActionRateLimit('wp_register', 6, 'registration'), async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const { username, email, password } = (req.body || {}) as {
      username?: unknown;
      email?: unknown;
      password?: unknown;
    };
    const cleanUser = typeof username === 'string' ? username.trim() : '';
    const cleanEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
    const cleanPass = typeof password === 'string' ? password : '';

    if (cleanUser.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) || cleanPass.length < 6) {
      res.status(400).json({ error: 'Name (2+ chars), valid email address, and password (6+ chars) are required.' });
      return;
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);
      try {
        const regRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/register', {
          method: 'POST',
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
            ...extractClientDeviceHeaders(req),
          },
          body: JSON.stringify({ username: cleanUser, email: cleanEmail, password: cleanPass }),
        });
        const wpJson = (await regRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!regRes.ok || typeof wpJson.token !== 'string') {
          res.status(regRes.status || 400).json({
            error: String(wpJson.message || `Registration failed (HTTP ${regRes.status}).`),
          });
          return;
        }

        const session = buildSessionFromPluginPayload(
          `Bearer ${wpJson.token}`,
          wpJson,
          wpJson.seoPlugin === 'rank_math' ? 'rank_math' : 'standard'
        );
        storeWpSession(uid, session);
        recordServerAudit(uid, 'wp_register_subscriber', `wp_user:${session.wpUserId}`, `Registered account as ${session.wpRoleLabel}`);
        res.status(201).json(serializeWpSession(session));
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.status(502).json({ error: 'Unable to reach shivapaswan.com.np for registration.' });
    }
  });

  // Trigger forgot-password reset email (email only)
  app.post('/api/cms/wp/forgot-password', strictActionRateLimit('wp_forgot', 5, 'password reset'), async (req, res) => {
    const { identifier, email } = (req.body || {}) as { identifier?: unknown; email?: unknown };
    const emailStr = String(email || identifier || '').trim().toLowerCase();
    if (!emailStr || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailStr)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/forgot-password', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify({ email: emailStr, identifier: emailStr }),
      });
      const data = (await wpRes.json().catch(() => ({}))) as { message?: string; sent?: boolean };
      res.status(wpRes.ok ? 200 : wpRes.status).json({
        sent: Boolean(data.sent),
        message: data.message || 'Password reset request processed.',
      });
    } catch {
      res.status(502).json({ error: 'Unable to reach password reset service.' });
    }
  });

  // Refresh authoritative live role & writer status
  app.get('/api/cms/wp/me', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    let existing = (req.authSid ? wpSessionsBySid.get(req.authSid) : undefined) || wpSessionsByUid.get(uid);
    if (!existing) {
      const hydrated = await resolveWpSessionForAuthRequest(req);
      if (hydrated.status === 403) {
        res.status(403).json({
          connected: false,
          cwmUserStatus: 'suspended',
          error: hydrated.error || 'This account is suspended.',
          xmlRpcDisabled: true,
        });
        return;
      }
      if (!hydrated.session) {
        res.json({ connected: false, xmlRpcDisabled: true });
        return;
      }
      existing = hydrated.session;
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const resolved = await fetchAuthoritativeWpSession(existing.authHeader, controller.signal);
        if (!resolved.session) {
          if (resolved.status === 401 || resolved.status === 403) {
            if (existing.currentSid) wpSessionsBySid.delete(existing.currentSid);
            wpSessionsByUid.delete(uid);
            wpSessionsByUid.delete(`wp:${existing.wpUserId}`);
          }
          res.status(resolved.status || 401).json({
            connected: false,
            cwmUserStatus: resolved.status === 403 ? 'suspended' : undefined,
            error: resolved.error || 'Session expired or suspended.',
            xmlRpcDisabled: true,
          });
          return;
        }
        storeWpSession(uid, resolved.session);
        res.json(serializeWpSession(resolved.session));
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      res.json(serializeWpSession(existing));
    }
  });

  app.get('/api/cms/wp/status', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({
        connected: false,
        cwmUserStatus: 'suspended',
        error: resolved.error || 'This account is suspended.',
        xmlRpcDisabled: true,
      });
      return;
    }
    if (!resolved.session) {
      res.json({ connected: false, xmlRpcDisabled: true });
      return;
    }
    res.json(serializeWpSession(resolved.session));
  });

  app.post('/api/cms/wp/disconnect', verifyBearerToken, (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const sid = req.authSid || '';
    const session = (sid ? wpSessionsBySid.get(sid) : undefined) || wpSessionsByUid.get(uid);
    const rawAuth = session ? openWpAuthHeader(session.authHeader) : '';
    if (rawAuth.startsWith('Bearer scms1.')) {
      fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/auth/logout', {
        method: 'POST',
        headers: { Authorization: rawAuth },
      }).catch(() => {});
    }
    if (sid) {
      wpSessionsBySid.delete(sid);
      revokedAppSids.add(sid);
    } else if (session) {
      if (session.currentSid) wpSessionsBySid.delete(session.currentSid);
      wpSessionsByUid.delete(`wp:${session.wpUserId}`);
      wpSessionsByUid.delete(uid);
    }
    recordServerAudit(uid, 'wp_disconnect', 'session', 'Disconnected editorial session');
    res.json({ connected: false });
  });

  // CWM writer-apply GET & POST proxy
  app.get('/api/cms/wp/writer-apply', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Sign in first to view writer application status.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/writer-apply', {
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      const data = await wpRes.json().catch(() => ({}));
      res.status(wpRes.status).json(data);
    } catch {
      res.status(502).json({ error: 'Failed to reach shivapaswan.com.np writer-apply endpoint.' });
    }
  });

  app.post('/api/cms/wp/writer-apply', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Sign in first before applying as a writer.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/writer-apply', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify(req.body || {}),
      });
      const data = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
      if (wpRes.ok) {
        session.cwmWriterStatus = String(data.cwmWriterStatus || 'pending');
        storeWpSession(uid, session);
        recordServerAudit(uid, 'cwm_writer_apply', `wp_user:${session.wpUserId}`, 'Submitted writer application');
      }
      res.status(wpRes.status).json(data);
    } catch {
      res.status(502).json({ error: 'Failed to submit writer application.' });
    }
  });

  // Content Writer Manager (CWM) User Control List & Actions (Administrator & Content Writer Manager only)
  app.get('/api/cms/wp/cwm/users', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Account sign-in required to manage Content Writer Manager users.' });
      return;
    }
    const canManage =
      session.wpRole === 'administrator' ||
      session.wpRole === 'content_writer_manager' ||
      session.capabilities.canManageWriters;
    if (!canManage) {
      res.status(403).json({ error: 'Administrator or Content Writer Manager permission required.' });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/cwm/users', {
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      const data = await wpRes.json().catch(() => ({}));
      res.status(wpRes.status).json(data);
    } catch {
      res.status(502).json({ error: 'Failed to fetch writer team users from server.' });
    }
  });

  app.post('/api/cms/wp/cwm/users/:id/action', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Account sign-in required.' });
      return;
    }
    const canManage =
      session.wpRole === 'administrator' ||
      session.wpRole === 'content_writer_manager' ||
      session.capabilities.canManageWriters;
    if (!canManage) {
      res.status(403).json({ error: 'Administrator or Content Writer Manager permission required.' });
      return;
    }
    const targetId = String(req.params.id || '');
    if (!/^\d+$/.test(targetId)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    try {
      const wpRes = await fetch(`https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/cwm/users/${targetId}/action`, {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify(req.body || {}),
      });
      const data = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
      if (wpRes.ok) {
        const bodyObj = (req.body || {}) as { action?: unknown; sid?: unknown };
        const act = String(bodyObj.action || 'cwm_action');
        const targetWpId = Number(targetId);
        if (act === 'force_logout_user' || act === 'suspend_user') {
          for (const [sidKey, sess] of Array.from(wpSessionsBySid.entries())) {
            if (sess.wpUserId === targetWpId) {
              wpSessionsBySid.delete(sidKey);
              revokedAppSids.add(sidKey);
            }
          }
          wpSessionsByUid.delete(`wp:${targetWpId}`);
          revokedBeforeByUid.set(`wp:${targetWpId}`, Math.floor(Date.now() / 1000));
        } else if (act === 'terminate_session' && typeof bodyObj.sid === 'string' && bodyObj.sid) {
          wpSessionsBySid.delete(bodyObj.sid);
          revokedAppSids.add(bodyObj.sid);
        }
        recordServerAudit(uid, `cwm_${act}`, `wp_user:${targetId}`, `Executed ${act} via Content Writer Manager`);
      }
      res.status(wpRes.status).json(data);
    } catch {
      res.status(502).json({ error: 'Failed to apply Content Writer Manager action on server.' });
    }
  });

  // Review article directly on server (Editor, Content Writer Manager, Administrator)
  app.post('/api/cms/wp/review-article', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolved = await resolveWpSessionForAuthRequest(req);
    if (resolved.status === 403) {
      res.status(403).json({ error: resolved.error });
      return;
    }
    const session = resolved.session;
    if (!session) {
      res.status(401).json({ error: resolved.error || 'Account sign-in required to review articles.' });
      return;
    }
    const isReviewer =
      ['administrator', 'content_writer_manager', 'editor'].includes(session.wpRole) ||
      session.capabilities.canEditOthersPosts;
    if (!isReviewer) {
      res.status(403).json({ error: 'Editor, Content Writer Manager, or Administrator permission required.' });
      return;
    }
    const { wpPostId, decision, reason } = (req.body || {}) as {
      wpPostId?: unknown;
      decision?: unknown;
      reason?: unknown;
    };
    if (typeof wpPostId !== 'number' || !Number.isInteger(wpPostId) || wpPostId <= 0) {
      res.status(400).json({ error: 'Valid wpPostId is required.' });
      return;
    }
    try {
      const endpoint = session.customPluginActive
        ? `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles/${wpPostId}/review`
        : `${WP_BASE_URL}/posts/${wpPostId}`;
      const payload = session.customPluginActive
        ? { decision, reason }
        : { status: decision === 'approve' || decision === 'approve_publish' ? 'publish' : 'draft' };

      const wpRes = await fetch(endpoint, {
        method: 'POST',
        redirect: 'error',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: openWpAuthHeader(session.authHeader),
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
        body: JSON.stringify(payload),
      });
      const data = await wpRes.json().catch(() => ({}));
      if (wpRes.ok) {
        recordServerAudit(uid, `wp_review_${String(decision)}`, `wp_post:${wpPostId}`, `Reviewed article #${wpPostId}`);
      }
      res.status(wpRes.status).json(data);
    } catch {
      res.status(502).json({ error: 'Failed to submit editorial decision to server.' });
    }
  });

  // Fetch WordPress CMS posts scoped strictly to the authenticated user's live WordPress role
  app.get('/api/cms/wp/articles', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    const page = Math.max(1, Math.min(500, Number(req.query.page || 1)));
    const perPage = Math.max(1, Math.min(100, Number(req.query.per_page || 50)));
    const status = typeof req.query.status === 'string' ? req.query.status.trim() : '';
    const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 80) : '';
    const category = typeof req.query.category === 'string' && /^\d+$/.test(req.query.category) ? req.query.category : '';
    const authorParam =
      typeof req.query.author === 'string' && /^\d+$/.test(req.query.author)
        ? Number(req.query.author)
        : 0;

    if (resolvedSession.status === 403) {
      res.status(403).json({
        articles: [],
        total: 0,
        totalPages: 1,
        page,
        cwmUserStatus: 'suspended',
        error: resolvedSession.error || 'This account is suspended.',
      });
      return;
    }

    if (!wpSession) {
      res.status(401).json({
        articles: [],
        total: 0,
        totalPages: 1,
        page,
        connected: false,
        error: resolvedSession.error || 'Sign-in required to load CMS articles.',
      });
      return;
    }

    if (!isApprovedCmsSession(wpSession)) {
      res.status(403).json({
        articles: [],
        total: 0,
        totalPages: 1,
        page,
        error: `Your current role (${wpSession.wpRoleLabel}) is not approved for Shiva Blog Content Management System. Please submit and wait for approval on Apply to Become a Content Writer.`,
      });
      return;
    }

    const isReviewer =
      wpSession.capabilities.canEditOthersPosts ||
      wpSession.wpRole === 'administrator' ||
      wpSession.wpRole === 'content_writer_manager' ||
      wpSession.wpRole === 'editor';
    const effectiveAuthorId = !isReviewer
      ? wpSession.wpUserId
      : authorParam > 0
        ? authorParam
        : 0;

    try {
      const rawOrderBy = typeof req.query.orderby === 'string' ? req.query.orderby.trim().toLowerCase() : 'modified';
      const orderBy = rawOrderBy === 'title' || rawOrderBy === 'date' || rawOrderBy === 'modified' ? rawOrderBy : 'modified';
      const order = typeof req.query.order === 'string' && req.query.order.toUpperCase() === 'ASC' ? 'ASC' : 'DESC';

      // 1. Try shiva-cms/v1/articles first (enforces server-side author/role scoping + Rank Math SEO)
      const cmsParams = new URLSearchParams({
        page: String(page),
        per_page: String(perPage),
        orderby: orderBy,
        order,
      });
      if (status && status !== 'all') cmsParams.set('status', status);
      if (search) cmsParams.set('search', search);
      if (category) cmsParams.set('category', category);
      if (effectiveAuthorId > 0) cmsParams.set('author', String(effectiveAuthorId));

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 15000);
      try {
        const pluginRes = await fetch(
          `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles?${cmsParams.toString()}`,
          {
            signal: controller.signal,
            redirect: 'error',
            headers: {
              Authorization: openWpAuthHeader(wpSession.authHeader),
              Accept: 'application/json',
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
          }
        ).catch(() => null);

        if (pluginRes && pluginRes.ok) {
          const pJson = (await pluginRes.json()) as {
            articles?: Array<Record<string, unknown>>;
            total?: number;
            totalPages?: number;
          };
          const rows = (Array.isArray(pJson.articles) ? pJson.articles : []).map((item) => {
            const contentHtml = String(item.contentHtml || '');
            const plain = stripHtmlTags(contentHtml);
            const wpId = Number(item.id);
            const itemAuthorId = Number(item.authorId || 0);
            const ownerId =
              wpSession.wpUserId > 0 && itemAuthorId === wpSession.wpUserId
                ? uid
                : `wp_author_${itemAuthorId || 0}`;
            const dateIso = item.date ? new Date(String(item.date)).toISOString() : new Date().toISOString();
            const modIso = item.modified ? new Date(String(item.modified)).toISOString() : dateIso;
            const itemStatusRaw = String(item.status || 'published');
            const normalizedStatus =
              itemStatusRaw === 'publish'
                ? 'published'
                : itemStatusRaw === 'future'
                  ? 'scheduled'
                  : itemStatusRaw;
            return {
              id: `wp_${wpId}`,
              ownerId,
              wpAuthorId: itemAuthorId > 0 ? itemAuthorId : undefined,
              authorName: String(item.authorName || wpSession.wpDisplayName || 'Shiva Blog Author'),
              authorEmail: String(item.authorEmail || ''),
              wpPostId: wpId,
              title: decodeHtmlEntities(String(item.title || `Post #${wpId}`)),
              contentHtml,
              excerpt: stripHtmlTags(String(item.excerpt || '')).slice(0, 1000),
              status: normalizedStatus,
              featuredMediaId:
                typeof item.featuredMediaId === 'number' && item.featuredMediaId > 0
                  ? String(item.featuredMediaId)
                  : undefined,
              featuredImageUrl: item.featuredImageUrl ? String(item.featuredImageUrl) : undefined,
              categoryIds: Array.isArray(item.categoryIds) ? item.categoryIds.map(Number) : [],
              tagNames: Array.isArray(item.tagNames) ? item.tagNames.map(String) : [],
              seoTitle: String(item.seoTitle || ''),
              seoDescription: String(item.seoDescription || ''),
              focusKeyword: String(item.focusKeyword || ''),
              canonicalUrl: String(item.canonicalUrl || item.link || ''),
              ogTitle: String(item.ogTitle || ''),
              ogDescription: String(item.ogDescription || ''),
              ogImageUrl: String(item.ogImageUrl || ''),
              rejectionReason: item.rejectionReason ? String(item.rejectionReason) : undefined,
              editorialComments: Array.isArray(item.editorialComments) ? item.editorialComments : [],
              submissionHistory: Array.isArray(item.submissionHistory) ? item.submissionHistory : [],
              revision: Number(item.revision || 1),
              wordCount: plain ? plain.split(/\s+/).filter(Boolean).length : 0,
              charCount: Array.from(plain).length,
              createdAt: dateIso,
              updatedAt: modIso,
            };
          });

          res.json({
            articles: rows,
            total: Number(pJson.total || rows.length),
            totalPages: Number(pJson.totalPages || 1),
            page,
            publicOnly: false,
            source: 'shiva_cms_plugin',
          });
          return;
        }

        // 2. Fallback to authenticated wp/v2/posts strictly scoped by role & author.
        // Never request status=any without edit_others_posts, because WordPress core returns HTTP 403 for standard Author/Content Writer roles.
        const v2StatusMap: Record<string, string> = {
          published: 'publish',
          pending: 'pending',
          draft: 'draft',
          scheduled: 'future',
          private: 'private',
          rejected: 'draft',
        };
        const explicitV2Status = status && status !== 'all' ? (v2StatusMap[status] || status) : '';
        const wpV2Params = new URLSearchParams({
          page: String(page),
          per_page: String(perPage),
          context: 'edit',
          status: explicitV2Status || (isReviewer ? 'publish,pending,draft,future,private' : 'publish,draft,pending,future'),
          _embed: '1',
        });
        if (effectiveAuthorId > 0) {
          wpV2Params.set('author', String(effectiveAuthorId));
        }
        if (search) wpV2Params.set('search', search);
        if (category) wpV2Params.set('categories', category);

        let v2Res = await fetch(`${WP_BASE_URL}/posts?${wpV2Params.toString()}`, {
          signal: controller.signal,
          redirect: 'error',
          headers: {
            Authorization: openWpAuthHeader(wpSession.authHeader),
            Accept: 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
        }).catch(() => null);

        let fallbackPublicOnly = false;
        if (v2Res && (v2Res.status === 400 || v2Res.status === 403)) {
          // Retry with author-scoped public read (works when custom role cannot use context=edit or draft query params)
          const pubParams = new URLSearchParams({
            page: String(page),
            per_page: String(perPage),
            _embed: '1',
          });
          if (effectiveAuthorId > 0) pubParams.set('author', String(effectiveAuthorId));
          if (search) pubParams.set('search', search);
          if (category) pubParams.set('categories', category);
          const pubRes = await fetch(`${WP_BASE_URL}/posts?${pubParams.toString()}`, {
            signal: controller.signal,
            redirect: 'error',
            headers: {
              Accept: 'application/json',
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
          }).catch(() => null);
          if (pubRes && pubRes.ok) {
            v2Res = pubRes;
            fallbackPublicOnly = true;
          }
        }

        if (v2Res && v2Res.ok) {
          const rawPosts = (await v2Res.json()) as Array<
            RawWpPost & { status?: string; author?: number; featured_media?: number }
          >;
          const rows = rawPosts.map((raw) => {
            const norm = normalizeWpPost(raw);
            const rawAuthorId = Number(raw.author || 0);
            const ownerId =
              wpSession.wpUserId > 0 && rawAuthorId === wpSession.wpUserId
                ? uid
                : `wp_author_${rawAuthorId || 0}`;
            const mappedStatus =
              raw.status === 'publish' || !raw.status
                ? 'published'
                : raw.status === 'future'
                  ? 'scheduled'
                  : raw.status;
            return {
              id: `wp_${norm.id}`,
              ownerId,
              wpAuthorId: rawAuthorId > 0 ? rawAuthorId : undefined,
              authorName: norm.authorName,
              authorEmail: '',
              wpPostId: norm.id,
              title: norm.title,
              contentHtml: sanitizeCmsRichHtml(norm.contentHtml),
              excerpt: norm.excerpt,
              status: mappedStatus,
              featuredMediaId:
                typeof raw.featured_media === 'number' && raw.featured_media > 0
                  ? String(raw.featured_media)
                  : undefined,
              featuredImageUrl: norm.featuredImage || undefined,
              categoryIds: norm.categories.map((c) => c.id),
              tagNames: [],
              canonicalUrl: norm.link,
              revision: 1,
              wordCount: norm.plainText ? norm.plainText.split(/\s+/).filter(Boolean).length : 0,
              charCount: Array.from(norm.plainText).length,
              createdAt: norm.date,
              updatedAt: norm.modified || norm.date,
            };
          });

          res.json({
            articles: rows,
            total: Number(v2Res.headers.get('x-wp-total') || rows.length),
            totalPages: Number(v2Res.headers.get('x-wp-totalpages') || 1),
            page,
            publicOnly: fallbackPublicOnly,
            source: fallbackPublicOnly ? 'wp_v2_author_public' : 'wp_v2_authenticated',
          });
          return;
        }

        const pluginErr = pluginRes ? ((await pluginRes.json().catch(() => ({}))) as { message?: string }) : {};
        const v2Err = v2Res ? ((await v2Res.json().catch(() => ({}))) as { message?: string }) : {};
        res.status(pluginRes?.status || v2Res?.status || 502).json({
          articles: [],
          total: 0,
          totalPages: 1,
          page,
          error:
            pluginErr.message ||
            v2Err.message ||
            'Unable to load authorized articles for this role.',
        });
      } finally {
        clearTimeout(timeout);
      }
    } catch (error) {
      res.status(502).json({
        error: error instanceof Error ? error.message : 'Unable to fetch articles.',
      });
    }
  });

  // Fetch single CMS article (with editorial comments & submission history)
  app.get('/api/cms/wp/articles/:id', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const postId = Number(req.params.id);
    if (!Number.isInteger(postId) || postId <= 0) {
      res.status(400).json({ error: 'Invalid article ID.' });
      return;
    }
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    if (resolvedSession.status === 403) {
      res.status(403).json({ error: resolvedSession.error });
      return;
    }
    const wpSession = resolvedSession.session;
    if (!wpSession) {
      res.status(401).json({ error: resolvedSession.error || 'Account sign-in required.' });
      return;
    }
    if (!isApprovedCmsSession(wpSession)) {
      res.status(403).json({ error: 'Approved writer or editorial permission required.' });
      return;
    }

    try {
      const pluginRes = await fetch(`https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles/${postId}`, {
        redirect: 'error',
        headers: {
          Authorization: openWpAuthHeader(wpSession.authHeader),
          Accept: 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      }).catch(() => null);

      if (pluginRes && pluginRes.ok) {
        const item = (await pluginRes.json()) as Record<string, unknown>;
        const contentHtml = sanitizeCmsRichHtml(String(item.contentHtml || ''));
        const plain = stripHtmlTags(contentHtml);
        const itemAuthorId = Number(item.authorId || 0);
        const dateIso = item.date ? new Date(String(item.date)).toISOString() : new Date().toISOString();
        const modIso = item.modified ? new Date(String(item.modified)).toISOString() : dateIso;
        const itemStatusRaw = String(item.status || 'published');
        res.json({
          article: {
            id: `wp_${postId}`,
            ownerId: itemAuthorId === wpSession.wpUserId ? uid : `wp_author_${itemAuthorId || 0}`,
            wpAuthorId: itemAuthorId > 0 ? itemAuthorId : undefined,
            authorName: String(item.authorName || wpSession.wpDisplayName || 'Shiva Blog Author'),
            authorEmail: String(item.authorEmail || ''),
            wpPostId: postId,
            title: decodeHtmlEntities(String(item.title || `Post #${postId}`)),
            contentHtml,
            excerpt: stripHtmlTags(String(item.excerpt || '')).slice(0, 1000),
            status: itemStatusRaw === 'publish' ? 'published' : itemStatusRaw === 'future' ? 'scheduled' : itemStatusRaw,
            featuredMediaId: typeof item.featuredMediaId === 'number' && item.featuredMediaId > 0 ? String(item.featuredMediaId) : undefined,
            featuredImageUrl: item.featuredImageUrl ? String(item.featuredImageUrl) : undefined,
            categoryIds: Array.isArray(item.categoryIds) ? item.categoryIds.map(Number) : [],
            tagNames: Array.isArray(item.tagNames) ? item.tagNames.map(String) : [],
            seoTitle: String(item.seoTitle || ''),
            seoDescription: String(item.seoDescription || ''),
            focusKeyword: String(item.focusKeyword || ''),
            canonicalUrl: String(item.canonicalUrl || item.link || ''),
            ogTitle: String(item.ogTitle || ''),
            ogDescription: String(item.ogDescription || ''),
            ogImageUrl: String(item.ogImageUrl || ''),
            rejectionReason: item.rejectionReason ? String(item.rejectionReason) : undefined,
            editorialComments: Array.isArray(item.editorialComments) ? item.editorialComments : [],
            submissionHistory: Array.isArray(item.submissionHistory) ? item.submissionHistory : [],
            revision: Number(item.revision || 1),
            wordCount: plain ? plain.split(/\s+/).filter(Boolean).length : 0,
            charCount: Array.from(plain).length,
            createdAt: dateIso,
            updatedAt: modIso,
          },
        });
        return;
      }

      if (pluginRes && (pluginRes.status === 403 || pluginRes.status === 404)) {
        const err = (await pluginRes.json().catch(() => ({}))) as { message?: string };
        res.status(pluginRes.status).json({ error: err.message || 'Article access denied or not found.' });
        return;
      }

      // Fallback to standard wp/v2/posts/:id
      const v2Res = await fetch(`${WP_BASE_URL}/posts/${postId}?context=edit&_embed=1`, {
        redirect: 'error',
        headers: {
          Authorization: openWpAuthHeader(wpSession.authHeader),
          Accept: 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      if (!v2Res.ok) {
        res.status(v2Res.status).json({ error: `Unable to load article #${postId} (HTTP ${v2Res.status}).` });
        return;
      }
      const raw = (await v2Res.json()) as RawWpPost & { status?: string; author?: number; featured_media?: number };
      const isReviewer =
        wpSession.capabilities.canEditOthersPosts ||
        wpSession.wpRole === 'administrator' ||
        wpSession.wpRole === 'content_writer_manager' ||
        wpSession.wpRole === 'editor';
      if (!isReviewer && Number(raw.author || 0) !== wpSession.wpUserId) {
        res.status(403).json({ error: 'Forbidden: you can only access your own articles.' });
        return;
      }
      const norm = normalizeWpPost(raw);
      res.json({
        article: {
          id: `wp_${norm.id}`,
          ownerId: Number(raw.author || 0) === wpSession.wpUserId ? uid : `wp_author_${raw.author || 0}`,
          wpAuthorId: Number(raw.author || 0) || undefined,
          authorName: norm.authorName,
          authorEmail: '',
          wpPostId: norm.id,
          title: norm.title,
          contentHtml: sanitizeCmsRichHtml(norm.contentHtml),
          excerpt: norm.excerpt,
          status: raw.status === 'publish' || !raw.status ? 'published' : raw.status === 'future' ? 'scheduled' : raw.status,
          featuredMediaId: typeof raw.featured_media === 'number' && raw.featured_media > 0 ? String(raw.featured_media) : undefined,
          featuredImageUrl: norm.featuredImage || undefined,
          categoryIds: norm.categories.map((c) => c.id),
          tagNames: [],
          canonicalUrl: norm.link,
          editorialComments: [],
          submissionHistory: [],
          revision: 1,
          wordCount: norm.plainText ? norm.plainText.split(/\s+/).filter(Boolean).length : 0,
          charCount: Array.from(norm.plainText).length,
          createdAt: norm.date,
          updatedAt: norm.modified || norm.date,
        },
      });
    } catch {
      res.status(502).json({ error: 'Failed to load article from server.' });
    }
  });

  // Editorial comment thread on an article (author or reviewer)
  app.post(
    '/api/cms/wp/articles/:id/comments',
    verifyBearerToken,
    strictActionRateLimit('editorial_comment', 20, 'editorial comment'),
    async (req: AuthenticatedRequest, res) => {
      const uid = req.authUid!;
      const postId = Number(req.params.id);
      if (!Number.isInteger(postId) || postId <= 0) {
        res.status(400).json({ error: 'Invalid article ID.' });
        return;
      }
      const resolvedSession = await resolveWpSessionForAuthRequest(req);
      if (resolvedSession.status === 403) {
        res.status(403).json({ error: resolvedSession.error });
        return;
      }
      const wpSession = resolvedSession.session;
      if (!wpSession || !isApprovedCmsSession(wpSession)) {
        res.status(403).json({ error: resolvedSession.error || 'Approved writer or editorial permission required.' });
        return;
      }
      const { message } = (req.body || {}) as { message?: unknown };
      const cleanMessage = stripHtmlTags(typeof message === 'string' ? message : '').slice(0, 1500);
      if (cleanMessage.length < 2) {
        res.status(400).json({ error: 'Comment message must be at least 2 characters.' });
        return;
      }
      try {
        const wpRes = await fetch(`https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles/${postId}/comments`, {
          method: 'POST',
          redirect: 'error',
          headers: {
            Authorization: openWpAuthHeader(wpSession.authHeader),
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
          body: JSON.stringify({ message: cleanMessage }),
        });
        const data = (await wpRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!wpRes.ok) {
          res.status(wpRes.status).json({ error: String(data.message || 'Unable to save editorial comment.') });
          return;
        }
        recordServerAudit(uid, 'wp_editorial_comment', `wp_post:${postId}`, `Added editorial comment on post #${postId}`);
        res.status(201).json(data);
      } catch {
        res.status(502).json({ error: 'Failed to save editorial comment to server.' });
      }
    }
  );

  // Server-side HTML Rich Text Sanitization
  app.post(
    '/api/cms/sanitize-html',
    express.json({ limit: '512kb' }),
    verifyBearerToken,
    (req: AuthenticatedRequest, res) => {
      const { html } = (req.body || {}) as { html?: unknown };
      if (typeof html !== 'string') {
        res.status(400).json({ error: 'html must be a string' });
        return;
      }
      const sanitizedHtml = sanitizeCmsRichHtml(html);
      const plainText = stripHtmlTags(sanitizedHtml);
      const words = plainText ? plainText.split(/\s+/).filter(Boolean).length : 0;
      const chars = Array.from(plainText).length;
      res.json({ sanitizedHtml, wordCount: words, charCount: chars });
    }
  );

  // Fetch Media Library items scoped by author/role
  app.get('/api/cms/wp/media', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    const page = Math.max(1, Math.min(500, Number(req.query.page || 1)));
    const perPage = Math.max(1, Math.min(100, Number(req.query.per_page || 100)));
    const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 80) : '';
    const authorParam =
      typeof req.query.author === 'string' && /^\d+$/.test(req.query.author)
        ? Number(req.query.author)
        : 0;

    if (resolvedSession.status === 403) {
      res.status(403).json({ media: [], total: 0, totalPages: 1, page, error: resolvedSession.error });
      return;
    }
    if (!wpSession) {
      res.status(401).json({ media: [], total: 0, totalPages: 1, page, error: resolvedSession.error || 'Account sign-in required.' });
      return;
    }
    if (!isApprovedCmsSession(wpSession)) {
      res.status(403).json({
        error: 'Approved Content Writer or staff access is required for CMS media.',
      });
      return;
    }

    const isReviewer =
      wpSession.capabilities.canEditOthersPosts ||
      wpSession.wpRole === 'administrator' ||
      wpSession.wpRole === 'content_writer_manager' ||
      wpSession.wpRole === 'editor';
    const effectiveAuthorId = !isReviewer
      ? wpSession.wpUserId
      : authorParam > 0
        ? authorParam
        : 0;

    try {
      const cmsParams = new URLSearchParams({
        page: String(page),
        per_page: String(perPage),
      });
      if (effectiveAuthorId > 0) cmsParams.set('author', String(effectiveAuthorId));
      if (search) cmsParams.set('search', search);

      const pluginRes = await fetch(
        `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/media?${cmsParams.toString()}`,
        {
          redirect: 'error',
          headers: {
            Authorization: openWpAuthHeader(wpSession.authHeader),
            Accept: 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
        }
      ).catch(() => null);

      if (pluginRes && pluginRes.ok) {
        const pJson = (await pluginRes.json().catch(() => ({}))) as {
          media?: Array<Record<string, unknown>>;
          total?: number;
          totalPages?: number;
          page?: number;
        };
        const media = (Array.isArray(pJson.media) ? pJson.media : []).map((m) => {
          const itemAuthorId = Number(m.authorId || 0);
          const mediaId = Number(m.wpMediaId || m.id || 0);
          const ownerId =
            wpSession.wpUserId > 0 && itemAuthorId === wpSession.wpUserId
              ? uid
              : `wp_author_${itemAuthorId || 0}`;
          const postId = Number(m.wpPostId || 0);
          return {
            id: `wp_media_${mediaId}`,
            ownerId,
            wpAuthorId: itemAuthorId > 0 ? itemAuthorId : undefined,
            authorName: decodeHtmlEntities(String(m.authorName || 'Shiva Blog Author')),
            wpMediaId: mediaId,
            wpPostId: postId > 0 ? postId : undefined,
            postTitle: m.postTitle ? decodeHtmlEntities(String(m.postTitle)) : undefined,
            url: String(m.url || ''),
            title: decodeHtmlEntities(String(m.title || `Media #${mediaId}`)),
            altText: String(m.altText || ''),
            caption: stripHtmlTags(String(m.caption || '')),
            mimeType: String(m.mimeType || 'image/jpeg'),
            sizeBytes: Number(m.sizeBytes || 0),
            createdAt: m.createdAt ? new Date(String(m.createdAt)).toISOString() : new Date().toISOString(),
            source: 'library',
          };
        });
        res.json({
          media,
          total: Number(pJson.total || media.length),
          totalPages: Number(pJson.totalPages || 1),
          page: Number(pJson.page || page),
          source: 'shiva_cms_plugin',
        });
        return;
      }

      // Fallback to standard wp/v2/media?_embed=1 (works immediately on existing WordPress sites)
      const wpV2Params = new URLSearchParams({
        page: String(page),
        per_page: String(perPage),
        media_type: 'image',
        _embed: '1',
      });
      if (effectiveAuthorId > 0) wpV2Params.set('author', String(effectiveAuthorId));
      if (search) wpV2Params.set('search', search);

      const wpRes = await fetch(`${WP_BASE_URL}/media?${wpV2Params.toString()}`, {
        redirect: 'error',
        headers: {
          Authorization: openWpAuthHeader(wpSession.authHeader),
          Accept: 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      if (!wpRes.ok) {
        if (wpRes.status === 401 || wpRes.status === 403) {
          res.status(wpRes.status).json({
            media: [],
            total: 0,
            totalPages: 1,
            page,
            error: `Media library access denied (HTTP ${wpRes.status}).`,
          });
          return;
        }
        res.json({ media: [], total: 0, totalPages: 1, page });
        return;
      }
      const rows = (await wpRes.json()) as Array<{
        id?: number;
        author?: number;
        post?: number;
        source_url?: string;
        title?: { rendered?: string };
        alt_text?: string;
        caption?: { rendered?: string };
        mime_type?: string;
        media_details?: { filesize?: number };
        date_gmt?: string;
        _embedded?: { author?: Array<{ name?: string }> };
      }>;
      const media = (Array.isArray(rows) ? rows : []).map((m) => {
        const itemAuthorId = Number(m.author || 0);
        const ownerId =
          wpSession.wpUserId > 0 && itemAuthorId === wpSession.wpUserId
            ? uid
            : `wp_author_${itemAuthorId || 0}`;
        const embeddedAuthorName = m._embedded?.author?.[0]?.name;
        const postId = Number(m.post || 0);
        return {
          id: `wp_media_${m.id}`,
          ownerId,
          wpAuthorId: itemAuthorId > 0 ? itemAuthorId : undefined,
          authorName: decodeHtmlEntities(
            embeddedAuthorName ||
              (itemAuthorId === wpSession.wpUserId ? wpSession.wpDisplayName : `Author #${itemAuthorId || 'Staff'}`)
          ),
          url: String(m.source_url || ''),
          wpMediaId: Number(m.id || 0),
          wpPostId: postId > 0 ? postId : undefined,
          title: decodeHtmlEntities(stripHtmlTags(m.title?.rendered || `Media #${m.id}`)),
          altText: String(m.alt_text || ''),
          caption: stripHtmlTags(m.caption?.rendered || ''),
          mimeType: String(m.mime_type || 'image/jpeg'),
          sizeBytes: Number(m.media_details?.filesize || 0),
          createdAt: m.date_gmt ? new Date(m.date_gmt).toISOString() : new Date().toISOString(),
          source: 'library',
        };
      });
      res.json({
        media,
        total: Number(wpRes.headers.get('x-wp-total') || media.length),
        totalPages: Number(wpRes.headers.get('x-wp-totalpages') || 1),
        page,
        source: 'wp_v2_media',
      });
    } catch {
      res.status(502).json({ media: [], total: 0, totalPages: 1, page, error: 'Failed to reach media library.' });
    }
  });

  // Validated CMS Image Upload (Strict upload_files check + Magic-byte + MIME + 5MB cap + media forward)
  app.post(
    '/api/cms/media/upload',
    express.json({ limit: '7mb' }),
    verifyBearerToken,
    async (req: AuthenticatedRequest, res) => {
      const uid = req.authUid!;
      const resolvedSession = await resolveWpSessionForAuthRequest(req);
      if (resolvedSession.status === 403) {
        res.status(403).json({ error: resolvedSession.error });
        return;
      }
      const wpSession = resolvedSession.session;
      if (!wpSession) {
        res.status(401).json({
          error: resolvedSession.error || 'Sign in first before uploading media.',
        });
        return;
      }
      if (
        !isApprovedCmsSession(wpSession) ||
        !wpSession.capabilities.canUploadFiles ||
        wpSession.wpRole === 'contributor'
      ) {
        res.status(403).json({
          error: `Your current role (${wpSession.wpRoleLabel}) is not permitted to upload media files.`,
        });
        return;
      }

      const { dataBase64, filename, title, altText, caption } = (req.body || {}) as {
        dataBase64?: unknown;
        filename?: unknown;
        title?: unknown;
        altText?: unknown;
        caption?: unknown;
      };

      if (typeof dataBase64 !== 'string' || dataBase64.length < 16) {
        res.status(400).json({ error: 'Invalid base64 image payload' });
        return;
      }

      const rawBase64 = dataBase64.replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, '');
      const buf = Buffer.from(rawBase64, 'base64');
      if (buf.byteLength === 0 || buf.byteLength > MAX_MEDIA_BYTES) {
        res.status(413).json({ error: 'Image must be between 1 byte and 5 MB.' });
        return;
      }

      // Block executables / scripts / non-images by inspecting real file magic bytes
      const detected = detectImageMagicBytes(buf);
      if (!detected) {
        res.status(415).json({
          error: 'Unsupported or unsafe file format. Only valid JPEG, PNG, WebP, or GIF image signatures are permitted.',
        });
        return;
      }

      const safeFilename = `${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${detected.ext}`;
      const resolvedPath = path.resolve(CMS_UPLOAD_ROOT, safeFilename);
      if (!resolvedPath.startsWith(CMS_UPLOAD_ROOT + path.sep)) {
        res.status(400).json({ error: 'Invalid upload filename' });
        return;
      }

      fs.writeFileSync(resolvedPath, buf);

      const safeTitle = stripHtmlTags(typeof title === 'string' && title.trim() ? title : typeof filename === 'string' ? filename : safeFilename).slice(0, 160);
      const safeAlt = stripHtmlTags(typeof altText === 'string' ? altText : safeTitle).slice(0, 250);
      const safeCaption = stripHtmlTags(typeof caption === 'string' ? caption : '').slice(0, 350);

      let wpMediaId: number | undefined;
      let wpUrl: string | undefined;

      if (wpSession) {
        const normalizeWpHttpsUrl = (rawUrl: unknown): string | undefined => {
          if (typeof rawUrl !== 'string' || !rawUrl.trim()) return undefined;
          const fixed = rawUrl.trim().replace(/^http:\/\//i, 'https://');
          return fixed.startsWith('https://') ? fixed : undefined;
        };

        try {
          const wpRes = await fetch(`${WP_BASE_URL}/media`, {
            method: 'POST',
            redirect: 'error',
            headers: {
              Authorization: openWpAuthHeader(wpSession.authHeader),
              'Content-Type': detected.mime,
              'Content-Disposition': `attachment; filename="${safeFilename}"`,
              'User-Agent': 'ShivaBlogCMS/1.0',
            },
            body: buf,
          });
          if (wpRes.ok) {
            const wpJson = (await wpRes.json()) as { id?: number; source_url?: string };
            wpMediaId = typeof wpJson.id === 'number' ? wpJson.id : undefined;
            wpUrl = normalizeWpHttpsUrl(wpJson.source_url);
            if (wpMediaId) {
              await fetch(`${WP_BASE_URL}/media/${wpMediaId}`, {
                method: 'POST',
                headers: {
                  Authorization: openWpAuthHeader(wpSession.authHeader),
                  'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                  title: safeTitle,
                  alt_text: safeAlt,
                  caption: safeCaption,
                }),
              }).catch(() => {});
            }
          }
        } catch {
          // Try custom connector plugin multipart upload fallback below
        }

        if (!wpUrl) {
          try {
            const boundary = `----ShivaMediaBoundary${crypto.randomBytes(8).toString('hex')}`;
            const stripHeaderControls = (val: string) =>
              val.replace(/[\r\n\0]/g, ' ').replace(new RegExp(boundary, 'g'), '');
            const fieldPart = (name: string, val: string) =>
              Buffer.from(
                `--${boundary}\r\nContent-Disposition: form-data; name="${stripHeaderControls(name).replace(/["\\]/g, '')}"\r\n\r\n${stripHeaderControls(val)}\r\n`,
                'utf8'
              );
            const fileHeader = Buffer.from(
              `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${stripHeaderControls(safeFilename).replace(/["\\]/g, '')}"\r\nContent-Type: ${detected.mime}\r\n\r\n`,
              'utf8'
            );
            const tail = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
            const multipartBody = Buffer.concat([
              fieldPart('title', safeTitle),
              fieldPart('altText', safeAlt),
              fieldPart('caption', safeCaption),
              fileHeader,
              buf,
              tail,
            ]);
            const pluginMediaRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/media', {
              method: 'POST',
              redirect: 'error',
              headers: {
                Authorization: openWpAuthHeader(wpSession.authHeader),
                'Content-Type': `multipart/form-data; boundary=${boundary}`,
                'User-Agent': 'ShivaBlogCMS/1.0',
              },
              body: multipartBody,
            });
            if (pluginMediaRes.ok) {
              const pMedia = (await pluginMediaRes.json()) as { id?: number; url?: string };
              wpMediaId = typeof pMedia.id === 'number' ? pMedia.id : wpMediaId;
              wpUrl = normalizeWpHttpsUrl(pMedia.url);
            }
          } catch {
            // Keep local backup if WordPress is temporarily unreachable
          }
        }
      }

      recordServerAudit(uid, 'upload_media', wpMediaId ? `wp_media:${wpMediaId}` : safeFilename, `Validated ${detected.mime} (${buf.byteLength} bytes)`);

      res.status(201).json({
        url: wpUrl || `/api/cms/media/file/${safeFilename}`,
        wpMediaId,
        wpAuthorId: wpSession.wpUserId,
        authorName: wpSession.wpDisplayName,
        title: safeTitle,
        altText: safeAlt,
        caption: safeCaption,
        mimeType: detected.mime,
        sizeBytes: buf.byteLength,
      });
    }
  );

  // Confined CMS Uploaded Image Serving
  app.get('/api/cms/media/file/:filename', (req, res) => {
    const filename = String(req.params.filename || '');
    if (!/^[0-9]+_[a-f0-9]+\.(jpg|png|webp|gif)$/.test(filename)) {
      res.status(400).json({ error: 'Invalid media filename' });
      return;
    }
    const resolved = path.resolve(CMS_UPLOAD_ROOT, filename);
    if (!resolved.startsWith(CMS_UPLOAD_ROOT + path.sep) || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Media file not found' });
      return;
    }
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.sendFile(resolved);
  });

  // Sync / Publish CMS Article to WordPress REST API (strict server-side role & status enforcement)
  app.post(
    '/api/cms/wp/sync-article',
    express.json({ limit: '512kb' }),
    verifyBearerToken,
    async (req: AuthenticatedRequest, res) => {
      const uid = req.authUid!;
      const resolvedSession = await resolveWpSessionForAuthRequest(req);
      if (resolvedSession.status === 403) {
        res.status(403).json({ error: resolvedSession.error });
        return;
      }
      const wpSession = resolvedSession.session;
      if (!wpSession) {
        res.status(401).json({
          error: resolvedSession.error || 'No active CMS session. Please sign in first.',
        });
        return;
      }

      if (!isApprovedCmsSession(wpSession)) {
        res.status(403).json({
          error: `Your role (${wpSession.wpRoleLabel}) is not approved for Shiva Blog Content Management System. Apply to Become a Content Writer first.`,
        });
        return;
      }

      const body = (req.body || {}) as Record<string, unknown>;
      const title = stripHtmlTags(String(body.title || '')).slice(0, 300);
      if (!title) {
        res.status(400).json({ error: 'Article title is required.' });
        return;
      }

      // Server-side role & status enforcement: NEVER trust client status from Contributors or Content Writers
      let requestedStatus = String(body.status || 'pending');
      if (
        wpSession.wpRole === 'contributor' ||
        wpSession.wpRole === 'content_writer' ||
        !wpSession.capabilities.canPublishPosts
      ) {
        requestedStatus = requestedStatus === 'draft' ? 'draft' : 'pending';
      }

      const wpStatusMap: Record<string, string> = {
        draft: 'draft',
        pending: 'pending',
        published: 'publish',
        scheduled: 'future',
        private: 'private',
        rejected: 'draft',
      };
      const wpStatus = wpStatusMap[requestedStatus] || 'pending';
      const sanitizedContent = sanitizeCmsRichHtml(String(body.contentHtml || ''));
      const wpBlockContent = convertHtmlToWpBlocks(sanitizedContent);
      const excerpt = stripHtmlTags(String(body.excerpt || '')).slice(0, 1000);
      const wpPostId = typeof body.wpPostId === 'number' && Number.isInteger(body.wpPostId) && body.wpPostId > 0 ? body.wpPostId : null;
      const featuredMediaNumeric =
        typeof body.featuredMediaId === 'number' && Number.isInteger(body.featuredMediaId) && body.featuredMediaId > 0
          ? body.featuredMediaId
          : undefined;

      const endpoint = wpSession.customPluginActive
        ? wpPostId
          ? `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles/${wpPostId}`
          : 'https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles'
        : wpPostId
          ? `${WP_BASE_URL}/posts/${wpPostId}`
          : `${WP_BASE_URL}/posts`;

      const wpPayload: Record<string, unknown> = wpSession.customPluginActive
        ? {
            title,
            contentHtml: wpBlockContent,
            excerpt,
            status: requestedStatus,
            scheduledAt: body.scheduledAt,
            categoryIds: Array.isArray(body.categoryIds) ? body.categoryIds.slice(0, 10) : [],
            tagNames: Array.isArray(body.tagNames) ? body.tagNames.slice(0, 15) : [],
            featuredMediaId: featuredMediaNumeric ?? body.featuredMediaId,
            seoTitle: body.seoTitle,
            seoDescription: body.seoDescription,
            focusKeyword: body.focusKeyword,
            canonicalUrl: body.canonicalUrl,
            ogTitle: body.ogTitle,
            ogDescription: body.ogDescription,
            ogImageUrl: body.ogImageUrl,
            ...(typeof body.expectedRevision === 'number' && !body.forceOverwrite
              ? { expectedRevision: body.expectedRevision }
              : {}),
          }
        : {
            title,
            content: wpBlockContent,
            excerpt,
            status: wpStatus,
            categories: Array.isArray(body.categoryIds) ? body.categoryIds.slice(0, 10) : undefined,
            ...(featuredMediaNumeric ? { featured_media: featuredMediaNumeric } : {}),
          };

      try {
        const wpRes = await fetch(endpoint, {
          method: 'POST',
          redirect: 'error',
          headers: {
            Authorization: openWpAuthHeader(wpSession.authHeader),
            'Content-Type': 'application/json',
            'User-Agent': 'ShivaBlogCMS/1.0',
          },
          body: JSON.stringify(wpPayload),
        });

        const wpJson = (await wpRes.json().catch(() => ({}))) as {
          id?: number;
          link?: string;
          message?: string;
          revision?: number;
          serverArticle?: Record<string, unknown>;
        };
        if (wpRes.status === 409) {
          const sa = wpJson.serverArticle;
          const normalizedServerArticle = sa
            ? {
                id: `wp_${Number(sa.id || wpPostId || 0)}`,
                ownerId: uid,
                wpPostId: Number(sa.id || wpPostId || 0),
                title: decodeHtmlEntities(String(sa.title || title)),
                contentHtml: sanitizeCmsRichHtml(String(sa.contentHtml || '')),
                excerpt: stripHtmlTags(String(sa.excerpt || '')).slice(0, 1000),
                status: sa.status === 'publish' ? 'published' : String(sa.status || 'draft'),
                featuredMediaId: typeof sa.featuredMediaId === 'number' ? String(sa.featuredMediaId) : undefined,
                featuredImageUrl: sa.featuredImageUrl ? String(sa.featuredImageUrl) : undefined,
                categoryIds: Array.isArray(sa.categoryIds) ? sa.categoryIds.map(Number) : [],
                tagNames: Array.isArray(sa.tagNames) ? sa.tagNames.map(String) : [],
                seoTitle: String(sa.seoTitle || ''),
                seoDescription: String(sa.seoDescription || ''),
                focusKeyword: String(sa.focusKeyword || ''),
                canonicalUrl: String(sa.canonicalUrl || sa.link || ''),
                ogTitle: String(sa.ogTitle || ''),
                ogDescription: String(sa.ogDescription || ''),
                ogImageUrl: String(sa.ogImageUrl || ''),
                revision: Number(sa.revision || 1),
                updatedAt: sa.modified ? new Date(String(sa.modified)).toISOString() : new Date().toISOString(),
                createdAt: sa.date ? new Date(String(sa.date)).toISOString() : new Date().toISOString(),
              }
            : undefined;
          res.status(409).json({
            error: wpJson.message || 'Conflicting edits detected on server.',
            conflict: true,
            serverArticle: normalizedServerArticle,
          });
          return;
        }
        if (!wpRes.ok || typeof wpJson.id !== 'number') {
          res.status(wpRes.status || 502).json({
            error: wpJson.message || `Server article error (HTTP ${wpRes.status})`,
          });
          return;
        }

        // Push Rank Math SEO fields via rankmath/v1/updateMeta if custom plugin is not installed
        if (!wpSession.customPluginActive && wpSession.seoPluginDetected === 'rank_math') {
          const metaObj: Record<string, string> = {};
          if (typeof body.seoTitle === 'string' && body.seoTitle) metaObj.rank_math_title = body.seoTitle.slice(0, 160);
          if (typeof body.seoDescription === 'string' && body.seoDescription) metaObj.rank_math_description = body.seoDescription.slice(0, 320);
          if (typeof body.focusKeyword === 'string' && body.focusKeyword) metaObj.rank_math_focus_keyword = body.focusKeyword.slice(0, 120);
          if (typeof body.canonicalUrl === 'string' && body.canonicalUrl) metaObj.rank_math_canonical_url = body.canonicalUrl.slice(0, 500);
          if (Object.keys(metaObj).length > 0) {
            await fetch('https://www.shivapaswan.com.np/wp-json/rankmath/v1/updateMeta', {
              method: 'POST',
              headers: {
                Authorization: openWpAuthHeader(wpSession.authHeader),
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                objectID: wpJson.id,
                objectType: 'post',
                meta: metaObj,
              }),
            }).catch(() => {});
          }
        }

        recordServerAudit(uid, 'wp_sync_article', `wp_post:${wpJson.id}`, `Synced article "${title.slice(0, 60)}" as ${wpStatus}`);
        res.json({
          synced: true,
          wpPostId: wpJson.id,
          enforcedStatus: wpStatus,
          revision: typeof wpJson.revision === 'number' ? wpJson.revision : undefined,
          link: wpJson.link,
        });
      } catch {
        res.status(502).json({ error: 'Failed to communicate with shivapaswan.com.np publishing server.' });
      }
    }
  );

  // Move Article to Trash (never permanent delete unless Admin; Contributors blocked on published)
  app.post('/api/cms/wp/trash-article', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    if (resolvedSession.status === 403) {
      res.status(403).json({ error: resolvedSession.error });
      return;
    }
    const wpSession = resolvedSession.session;
    if (!wpSession) {
      res.status(401).json({ error: resolvedSession.error || 'Account session not connected.' });
      return;
    }
    const { wpPostId, status } = (req.body || {}) as { wpPostId?: unknown; status?: unknown };
    if (typeof wpPostId !== 'number' || !Number.isInteger(wpPostId) || wpPostId <= 0) {
      res.status(400).json({ error: 'Invalid wpPostId' });
      return;
    }
    if (!isApprovedCmsSession(wpSession)) {
      res.status(403).json({ error: `Your role (${wpSession.wpRoleLabel}) is not approved for CMS article actions.` });
      return;
    }
    if (
      (wpSession.wpRole === 'contributor' || wpSession.wpRole === 'content_writer' || !wpSession.capabilities.canDeletePublishedPosts) &&
      status === 'published'
    ) {
      res.status(403).json({ error: 'Your role cannot delete published articles.' });
      return;
    }
    try {
      const endpoint = wpSession.customPluginActive
        ? `https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/articles/${wpPostId}`
        : `${WP_BASE_URL}/posts/${wpPostId}`;
      const wpRes = await fetch(endpoint, {
        method: 'DELETE',
        redirect: 'error',
        headers: { Authorization: openWpAuthHeader(wpSession.authHeader), 'User-Agent': 'ShivaBlogCMS/1.0' },
      });
      if (!wpRes.ok) {
        res.status(wpRes.status).json({ error: `Move to trash failed (HTTP ${wpRes.status})` });
        return;
      }
      recordServerAudit(uid, 'wp_trash_article', `wp_post:${wpPostId}`, 'Moved article to Trash');
      res.json({ trashed: true, wpPostId });
    } catch {
      res.status(502).json({ error: 'Failed to contact publishing server' });
    }
  });

  // Editorial Notification Dispatch & Server Audit Trail
  app.post('/api/cms/notifications/dispatch', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const uid = req.authUid!;
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    if (!wpSession || !isApprovedCmsSession(wpSession)) {
      res.status(403).json({ error: resolvedSession.error || 'Approved writer or editorial permission required.' });
      return;
    }
    const { eventType, articleId, title } = (req.body || {}) as {
      eventType?: unknown;
      articleId?: unknown;
      title?: unknown;
    };
    const allowedEvents = new Set([
      'submitted', 'approved', 'rejected', 'published', 'needs_revision', 'editorial_comment', 'draft_reminder',
    ]);
    if (typeof eventType !== 'string' || !allowedEvents.has(eventType)) {
      res.status(400).json({ error: 'Unsupported editorial notification event type' });
      return;
    }
    if (typeof articleId !== 'string' || !/^[a-zA-Z0-9_\-]{1,128}$/.test(articleId)) {
      res.status(400).json({ error: 'Invalid articleId' });
      return;
    }
    const cleanTitle = stripHtmlTags(String(title || 'Article')).slice(0, 140);
    recordServerAudit(uid, `notif_${eventType}`, `article:${articleId}`, `Editorial event ${eventType} for "${cleanTitle}"`);
    console.info(`[cms-fcm] user:${privacyHash(uid)} event:${eventType} article:${articleId}`);
    res.json({ dispatched: true, eventType, articleId });
  });

  // WordPress CMS Notifications (all 7 triggers + automatic 24h draft reminders)
  app.get('/api/cms/wp/notifications', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    if (!wpSession || !isApprovedCmsSession(wpSession)) {
      res.json({ notifications: [] });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/notifications', {
        redirect: 'error',
        headers: {
          Authorization: openWpAuthHeader(wpSession.authHeader),
          Accept: 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      if (!wpRes.ok) {
        res.json({ notifications: [] });
        return;
      }
      const data = (await wpRes.json().catch(() => ({}))) as { notifications?: unknown[] };
      res.json({ notifications: Array.isArray(data.notifications) ? data.notifications : [] });
    } catch {
      res.json({ notifications: [] });
    }
  });

  app.post('/api/cms/wp/notifications/:id/read', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const id = String(req.params.id || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!id) {
      res.status(400).json({ error: 'Invalid notification ID' });
      return;
    }
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    if (!wpSession || !isApprovedCmsSession(wpSession)) {
      res.status(403).json({ error: 'Approved CMS access required.' });
      return;
    }
    try {
      const wpRes = await fetch(`https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/notifications/${id}/read`, {
        method: 'POST',
        redirect: 'error',
        headers: {
          Authorization: openWpAuthHeader(wpSession.authHeader),
          Accept: 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      const data = await wpRes.json().catch(() => ({ updated: false }));
      res.status(wpRes.status).json(data);
    } catch {
      res.status(502).json({ error: 'Failed to update notification status on server.' });
    }
  });

  app.post('/api/cms/wp/notifications/draft-reminders', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    if (!wpSession || !isApprovedCmsSession(wpSession)) {
      res.json({ createdCount: 0, reminders: [] });
      return;
    }
    try {
      const wpRes = await fetch('https://www.shivapaswan.com.np/wp-json/shiva-cms/v1/notifications/draft-reminders', {
        method: 'POST',
        redirect: 'error',
        headers: {
          Authorization: openWpAuthHeader(wpSession.authHeader),
          Accept: 'application/json',
          'User-Agent': 'ShivaBlogCMS/1.0',
        },
      });
      if (!wpRes.ok) {
        res.json({ createdCount: 0, reminders: [] });
        return;
      }
      const data = await wpRes.json().catch(() => ({ createdCount: 0, reminders: [] }));
      res.json(data);
    } catch {
      res.json({ createdCount: 0, reminders: [] });
    }
  });

  app.get('/api/cms/audit-logs', verifyBearerToken, async (req: AuthenticatedRequest, res) => {
    const resolvedSession = await resolveWpSessionForAuthRequest(req);
    const wpSession = resolvedSession.session;
    const isManager = Boolean(
      wpSession &&
      wpSession.cwmUserStatus !== 'suspended' &&
      (wpSession.wpRole === 'administrator' ||
        wpSession.wpRole === 'content_writer_manager' ||
        wpSession.capabilities?.canManageWriters)
    );
    if (!isManager) {
      res.status(403).json({ error: resolvedSession.error || 'Administrator or Content Writer Manager permission required to view server audit logs.' });
      return;
    }
    res.json({ logs: serverAuditTrail });
  });

  // Flutter Source & Documentation Deliverables endpoint
  app.get('/api/deliverables', (_req, res) => {
    const flutterRoot = path.resolve(__dirname, 'flutter_app');
    const files: Array<{ path: string; content: string; category: string }> = [];
    collectDeliverables(flutterRoot, flutterRoot, files);
    files.sort((a, b) => a.path.localeCompare(b.path));
    res.json({ files });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Shiva Blog server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
