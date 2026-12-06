import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import sharp from 'sharp';
import jsQR from 'jsqr';
import QRCode from 'qrcode';
import axios from 'axios';
import nodemailer from 'nodemailer';

import { config, PLANS } from '../lib/config.js';
import { connectDB } from '../lib/db.js';
import { User, PlanOrder, Transaction, ApiLog } from '../lib/models.js';
import { memCache, invalidateUserCache, enqueueApiLog } from '../lib/cache.js';
import {
    gobizRequestOtp,
    gobizVerifyOtp,
    gobizLoginWithPassword,
    gobizConnectWithToken,
    refreshGobizAccessToken,
    fetchGobizMerchantProfile,
    checkGopayIncomingPayment
} from '../lib/gopay.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.join(__dirname, '..', 'public');

const app = express();
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));

const imageUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 4 * 1024 * 1024, files: 1 },
    fileFilter: (_req, file, cb) => {
        const allowed = ['image/png', 'image/jpeg', 'image/webp'];
        cb(allowed.includes(file.mimetype) ? null : new Error('Format gambar harus PNG, JPG, atau WEBP.'), allowed.includes(file.mimetype));
    }
});

function isPrivateIp(ip) {
    if (net.isIPv4(ip)) {
        const [a, b] = ip.split('.').map(Number);
        return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
            (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
            (a === 100 && b >= 64 && b <= 127) || a >= 224 ||
            (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19));
    }
    if (net.isIPv6(ip)) {
        const normalized = ip.toLowerCase();
        return !(normalized.startsWith('2') || normalized.startsWith('3')) ||
            normalized.startsWith('2001:db8:') || normalized.startsWith('2001:10:');
    }
    return true;
}

async function assertSafeWebhook(raw) {
    const u = new URL(raw);
    if (u.protocol !== 'https:' || u.username || u.password) {
        throw new Error('Webhook wajib menggunakan HTTPS dan tanpa kredensial URL.');
    }
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
        throw new Error('Host webhook tidak diizinkan.');
    }
    const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true })).map(x => x.address);
    if (!ips.length || ips.some(isPrivateIp)) {
        throw new Error('Alamat IP webhook tidak diizinkan.');
    }
    return u.toString();
}

const GOOGLE_CLIENT_ID = config.googleClientId || process.env.GOOGLE_CLIENT_ID || '';
const GOOGLE_CLIENT_SECRET = config.googleClientSecret || process.env.GOOGLE_CLIENT_SECRET || '';

/* =========================================================================
   EMVCo QRIS DINAMIS & CRC16-CCITT
   ========================================================================= */
function calcCRC16(payload) {
    const bytes = Buffer.from(String(payload ?? ''), 'utf8');
    let crc = 0xFFFF;
    for (const byte of bytes) {
        crc = (crc ^ (byte << 8)) & 0xFFFF;
        for (let bit = 0; bit < 8; bit++) {
            crc = (crc & 0x8000)
                ? ((crc << 1) ^ 0x1021) & 0xFFFF
                : (crc << 1) & 0xFFFF;
        }
    }
    return crc.toString(16).toUpperCase().padStart(4, '0');
}

function parseEmvTlvTags(qrisPayload) {
    const raw = String(qrisPayload || '');
    const tags = [];
    let idx = 0;
    while (idx < raw.length) {
        if (idx + 4 > raw.length) return { tags, valid: false, error: 'Header TLV QRIS terpotong.' };
        const tag = raw.slice(idx, idx + 2);
        const lengthText = raw.slice(idx + 2, idx + 4);
        if (!/^\d{2}$/.test(tag) || !/^\d{2}$/.test(lengthText)) {
            return { tags, valid: false, error: 'Tag atau panjang TLV QRIS tidak valid.' };
        }
        const len = Number(lengthText);
        const valueStart = idx + 4;
        const valueEnd = valueStart + len;
        if (valueEnd > raw.length) return { tags, valid: false, error: `Panjang data tag ${tag} tidak lengkap.` };
        tags.push({ tag, value: raw.slice(valueStart, valueEnd), start: idx, end: valueEnd });
        idx = valueEnd;
    }
    return { tags, valid: idx === raw.length, error: '' };
}

function normalizeQrisString(value) {
    return String(value || '')
        .replace(/^\uFEFF/, '')
        .replace(/[\u200B-\u200D\u2060]/g, '')
        .replace(/[\r\n\t]/g, '')
        .trim();
}

function decodeQrisPayload(qrisString) {
    const raw = normalizeQrisString(qrisString);
    if (!raw.startsWith('000201') || raw.length < 20) {
        throw new Error('Format string QRIS tidak valid (harus diawali 000201).');
    }

    const parsed = parseEmvTlvTags(raw);
    if (!parsed.valid || !parsed.tags.length) {
        throw new Error(parsed.error || 'Struktur TLV QRIS tidak lengkap.');
    }
    const lastTag = parsed.tags[parsed.tags.length - 1];
    if (lastTag.tag !== '63' || lastTag.value.length !== 4 || lastTag.end !== raw.length) {
        throw new Error('QRIS harus diakhiri tag CRC 6304 dan empat karakter checksum.');
    }

    const map = {};
    for (const item of parsed.tags) map[item.tag] = item.value;
    const providedCrc = lastTag.value.toUpperCase();
    const crcInput = raw.slice(0, lastTag.start + 4);
    const computedCrc = calcCRC16(crcInput);
    return {
        isValidCrc: /^[0-9A-F]{4}$/.test(providedCrc) && providedCrc === computedCrc,
        providedCrc,
        computedCrc,
        pointOfInitiation: map['01'] === '12' ? 'dynamic' : 'static',
        merchantName: (map['59'] || 'MERCHANT').trim(),
        merchantCity: (map['60'] || '').trim(),
        postalCode: (map['61'] || '').trim(),
        currencyCode: map['53'] || '360',
        countryCode: map['58'] || 'ID',
        amount: map['54'] ? Number(map['54']) : null
    };
}

function resolveOptionalStaticQris(rawInput, existingSavedQris = '') {
    const cleaned = normalizeQrisString(rawInput);
    if (cleaned) {
        const decoded = decodeQrisPayload(cleaned);
        if (!decoded.isValidCrc) {
            throw new Error('Checksum CRC16 QRIS statis tidak valid.');
        }
        return { staticQris: cleaned, decoded };
    }
    const saved = normalizeQrisString(existingSavedQris);
    if (saved && saved.startsWith('000201')) {
        try {
            const decoded = decodeQrisPayload(saved);
            if (decoded.isValidCrc) {
                return { staticQris: saved, decoded };
            }
        } catch {}
    }
    return { staticQris: '', decoded: null };
}

function convertStaticToDynamicQris(staticQris, nominal) {
    const raw = String(staticQris || '').trim();
    if (!raw.startsWith('000201')) {
        throw new Error('String QRIS statis tidak valid.');
    }
    if (!decodeQrisPayload(raw).isValidCrc) {
        throw new Error('Checksum CRC QRIS statis tidak valid.');
    }

    const amountInt = Math.floor(Number(nominal));
    if (!amountInt || amountInt <= 0) {
        throw new Error('Nominal QRIS harus lebih besar dari 0.');
    }

    const amountStr = String(amountInt);
    const tag54Value = `54${String(amountStr.length).padStart(2, '0')}${amountStr}`;

    const parsedTags = parseEmvTlvTags(raw);
    const tags = parsedTags.tags;
    if (parsedTags.valid && tags.length > 0) {
        const rebuilt = [];
        let inserted54 = false;

        for (const item of tags) {
            if (item.tag === '63') break;
            if (item.tag === '54') continue;

            if (item.tag === '01') {
                rebuilt.push('010212');
                continue;
            }

            if (item.tag === '58' && !inserted54) {
                rebuilt.push(tag54Value);
                inserted54 = true;
            }

            const lenStr = String(item.value.length).padStart(2, '0');
            rebuilt.push(`${item.tag}${lenStr}${item.value}`);
        }

        if (!inserted54) {
            rebuilt.push(tag54Value);
        }

        const payloadBeforeCrc = rebuilt.join('') + '6304';
        return payloadBeforeCrc + calcCRC16(payloadBeforeCrc);
    }

    let qrisWithoutCrc = raw.slice(0, -4).replace('010211', '010212');
    const countryTagIndex = qrisWithoutCrc.indexOf('5802ID');
    if (countryTagIndex !== -1) {
        qrisWithoutCrc =
            qrisWithoutCrc.slice(0, countryTagIndex) +
            tag54Value +
            qrisWithoutCrc.slice(countryTagIndex);
    } else {
        const crcTagIndex = qrisWithoutCrc.lastIndexOf('6304');
        qrisWithoutCrc =
            qrisWithoutCrc.slice(0, crcTagIndex) +
            tag54Value +
            qrisWithoutCrc.slice(crcTagIndex);
    }
    return qrisWithoutCrc + calcCRC16(qrisWithoutCrc);
}

function getBaseUrl(req) {
    const envBase = (config.baseUrl || process.env.BASE_URL || '').replace(/\/$/, '');
    if (envBase) return envBase;
    const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
    const host = req.headers['x-forwarded-host'] || req.get('host');
    return `${proto}://${host}`;
}

function getGoogleCallbackUrl(req) {
    return (config.googleCallbackUrl || process.env.GOOGLE_CALLBACK_URL || `${getBaseUrl(req)}/auth/google/callback`).trim();
}

function sanitizeReturnTo(rawUrl, fallback = '/dashboard') {
    if (!rawUrl || typeof rawUrl !== 'string') return fallback;
    const trimmed = rawUrl.trim();
    if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) return fallback;
    return trimmed;
}

app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: true, limit: '64kb', parameterLimit: 100 }));
app.use(cookieParser());

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 45,
    standardHeaders: true,
    legacyHeaders: false,
    message: { status: false, message: 'Terlalu banyak percobaan. Coba lagi 15 menit.' }
});
const uploadLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 15, standardHeaders: true, legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 180, standardHeaders: true, legacyHeaders: false });

app.use('/api/v1', apiLimiter);
app.use('/api/merchant', authLimiter);
app.use(['/api/auth/login', '/api/auth/register'], authLimiter);
app.use(express.static(publicDir, { maxAge: '1h' }));
app.get('/privacy', (_req, res) => res.sendFile(path.join(publicDir, 'privacy.html')));
app.get('/terms', (_req, res) => res.sendFile(path.join(publicDir, 'terms.html')));

app.use((req, res, next) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    if (req.path.startsWith('/api/v1/')) return next();
    const origin = req.get('origin');
    if (!origin) return next();
    try {
        if (new URL(origin).host !== req.get('host')) {
            return res.status(403).json({ status: false, message: 'Origin tidak diizinkan.' });
        }
    } catch {
        return res.status(403).json({ status: false, message: 'Origin tidak valid.' });
    }
    next();
});

app.use(['/api', '/auth'], async (req, res, next) => {
    if (req.originalUrl.startsWith('/api/plans') && req.method === 'GET') {
        return next();
    }
    try {
        await connectDB();
        next();
    } catch (err) {
        if (req.originalUrl.startsWith('/auth')) {
            return res.redirect('/login?error=' + encodeURIComponent('Koneksi database gagal, silakan coba lagi.'));
        }
        res.status(500).json({ status: false, message: 'Database connection error.' });
    }
});

function setAuthCookie(res, userId) {
    const token = jwt.sign({ uid: userId }, config.jwtSecret, { expiresIn: '7d' });
    const isSecure = Boolean(config.isProd || process.env.VERCEL || process.env.NODE_ENV === 'production');
    res.cookie('axp_session', token, {
        httpOnly: true,
        secure: isSecure,
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000
    });
    return token;
}

async function syncUserQuotaAndPlanAtomic(user) {
    if (String(user.email || '').toLowerCase() === config.adminEmail) return;
    const updates = {};
    const currentPlan = PLANS[user.plan] || PLANS.free;
    if (user.quotaLimit == null) { user.quotaLimit = currentPlan.quota; updates.quotaLimit = currentPlan.quota; }
    if (user.quotaUsed == null) { user.quotaUsed = 0; updates.quotaUsed = 0; }
    if (user.dailyQuotaLimit == null) { user.dailyQuotaLimit = currentPlan.dailyQuota; updates.dailyQuotaLimit = currentPlan.dailyQuota; }
    if (user.dailyQuotaUsed == null) { user.dailyQuotaUsed = 0; updates.dailyQuotaUsed = 0; }
    const today = new Date().toISOString().slice(0, 10);
    if (user.plan !== 'free' && user.planExpiredAt && new Date(user.planExpiredAt).getTime() <= Date.now()) {
        user.plan = 'free';
        user.dailyQuotaLimit = PLANS.free.dailyQuota;
        user.quotaLimit = PLANS.free.quota;
        user.quotaUsed = 0;
        user.dailyQuotaUsed = 0;
        user.planExpiredAt = null;
        user.planReminderSentAt = null;
        Object.assign(updates, { plan: 'free', dailyQuotaLimit: PLANS.free.dailyQuota, quotaLimit: PLANS.free.quota, quotaUsed: 0, dailyQuotaUsed: 0, planExpiredAt: null, planReminderSentAt: null });
    }
    if (user.quotaResetDate !== today) {
        user.dailyQuotaUsed = 0;
        user.quotaResetDate = today;
        updates.dailyQuotaUsed = 0;
        updates.quotaResetDate = today;
    }
    if (Object.keys(updates).length) {
        await User.updateOne({ _id: user._id }, { $set: updates });
        invalidateUserCache(user._id, user.apiKey);
    }
}

async function getCachedUserById(uid) {
    const key = `user:id:${uid}`;
    let user = memCache.get(key);
    if (!user) {
        user = await User.findById(uid).select('-passwordHash -gopayMerchant.otpToken').lean();
        if (user) memCache.set(key, user, 15000);
    }
    return user;
}

async function getCachedUserByApiKey(apiKey) {
    const key = `user:key:${apiKey}`;
    let user = memCache.get(key);
    if (!user) {
        user = await User.findOne({ apiKey }).select('-passwordHash -gopayMerchant.otpToken').lean();
        if (user) memCache.set(key, user, 15000);
    }
    return user;
}

async function requireUser(req, res, next) {
    try {
        const token = req.cookies?.axp_session || (req.headers.authorization || '').replace('Bearer ', '');
        if (!token) return res.status(401).json({ status: false, message: 'Sesi tidak valid. Silakan login.' });

        const decoded = jwt.verify(token, config.jwtSecret);
        const user = await getCachedUserById(decoded.uid);
        if (!user) return res.status(401).json({ status: false, message: 'Akun tidak ditemukan.' });

        await syncUserQuotaAndPlanAtomic(user);
        req.user = user;
        next();
    } catch {
        res.status(401).json({ status: false, message: 'Sesi kedaluwarsa. Silakan login kembali.' });
    }
}

async function requireApiKey(req, res, next) {
    try {
        const apiKey = String(req.headers['x-api-key'] || '').trim();
        if (!apiKey) {
            return sendApiError(res, 401, 'MISSING_API_KEY', 'Header x-api-key wajib disertakan.');
        }

        const user = await getCachedUserByApiKey(apiKey);
        if (!user) {
            return sendApiError(res, 401, 'INVALID_API_KEY', 'X-API-KEY tidak ditemukan atau tidak valid.');
        }

        await syncUserQuotaAndPlanAtomic(user);
        req.apiUser = user;
        req.apiStartTime = Date.now();
        next();
    } catch (err) {
        sendApiError(res, 500, 'AUTH_ERROR', err.message);
    }
}

function sendApiError(res, httpStatus, errorCode, message, extra = {}) {
    return res.status(httpStatus).json({
        status: false,
        provider: 'ArulzXD Pay',
        error_code: errorCode,
        message,
        ...extra
    });
}

async function chargeSingleApiQuotaAndLog(user, req, statusCode, startTime) {
    const latencyMs = Math.max(1, Date.now() - (startTime || Date.now()));
    const isAdmin = String(user.email || '').toLowerCase() === config.adminEmail;
    const isBackgroundPoll = req.headers['x-background-poll'] === '1';
    if (isAdmin || isBackgroundPoll) {
        const limit = isAdmin ? Infinity : (user.plan === 'free' ? user.dailyQuotaLimit : user.quotaLimit);
        const used = user.plan === 'free' ? user.dailyQuotaUsed : user.quotaUsed;
        return { allowed: true, remaining: limit === Infinity ? 'unlimited' : Math.max(0, limit - used) };
    }

    const quotaField = user.plan === 'free' ? 'dailyQuotaUsed' : 'quotaUsed';
    const limitField = user.plan === 'free' ? 'dailyQuotaLimit' : 'quotaLimit';
    const updated = await User.findOneAndUpdate(
        { _id: user._id, [quotaField]: { $lt: Number(user[limitField] || 0) } },
        { $inc: { [quotaField]: 1 } },
        { new: true, projection: { dailyQuotaUsed: 1, dailyQuotaLimit: 1, quotaUsed: 1, quotaLimit: 1 } }
    ).lean();

    if (!updated) {
        enqueueApiLog({ userId: user._id, method: req.method, endpoint: req.originalUrl.split('?')[0], statusCode: 429, latencyMs });
        return { allowed: false, remaining: 0 };
    }
    user[quotaField] = updated[quotaField];
    invalidateUserCache(user._id, user.apiKey);
    enqueueApiLog({ userId: user._id, method: req.method, endpoint: req.originalUrl.split('?')[0], statusCode, latencyMs });
    return { allowed: true, remaining: Math.max(0, updated[limitField] - updated[quotaField]) };
}

async function triggerMerchantWebhook(user, transaction) {
    if (!user?.webhookUrl || transaction.webhookDelivered) return;
    try {
        const safeUrl = await assertSafeWebhook(user.webhookUrl);
        const payload = {
            event: 'payment.paid',
            provider: 'ArulzXD Pay',
            invoice_id: transaction.invoiceId,
            reference_id: transaction.referenceId || '',
            amount: transaction.amount,
            unique_code: transaction.uniqueCode || 0,
            fee_amount: transaction.feeAmount || 0,
            total_amount: transaction.totalAmount,
            status: 'paid',
            paid_at: transaction.paidAt || new Date().toISOString()
        };
        const rawBody = JSON.stringify(payload);
        const signature = crypto
            .createHmac('sha256', user.webhookSecret || '')
            .update(rawBody)
            .digest('hex');

        await axios.post(safeUrl, rawBody, {
            timeout: 6000,
            headers: {
                'Content-Type': 'application/json',
                'X-ArulzXD-Signature': signature,
                'X-Webhook-Signature': signature
            }
        });

        await Transaction.updateOne({ _id: transaction._id }, { $set: { webhookDelivered: true } });
    } catch {
        // Webhook gagal dikirim, tetap biarkan transaksi ter-update paid
    }
}

function formatUserResponse(user) {
    const planInfo = PLANS[user.plan] || PLANS.free;
    const isPaidActive = (user.plan !== 'free') &&
        (!user.planExpiredAt || new Date(user.planExpiredAt).getTime() > Date.now());

    return {
        id: user._id,
        name: user.name,
        email: user.email,
        avatar: user.avatar || '',
        apiKey: user.apiKey,
        webhookUrl: user.webhookUrl || '',
        webhookSecret: user.webhookSecret || '',
        integrationFeePercent: user.integrationFeePercent || 0,
        plan: user.plan,
        planInfo,
        planExpiredAt: user.planExpiredAt,
        dailyQuotaLimit: user.dailyQuotaLimit,
        dailyQuotaUsed: user.dailyQuotaUsed,
        quotaLimit: String(user.email || '').toLowerCase() === config.adminEmail ? 'unlimited' : (user.plan === 'free' ? user.dailyQuotaLimit : (user.quotaLimit || planInfo.quota)),
        quotaUsed: user.quotaUsed || 0,
        quotaRemaining: String(user.email || '').toLowerCase() === config.adminEmail ? 'unlimited' : (user.plan === 'free' ? Math.max(0, user.dailyQuotaLimit - user.dailyQuotaUsed) : Math.max(0, (user.quotaLimit || planInfo.quota) - (user.quotaUsed || 0))),
        maxLinkedAccounts: planInfo.maxAccounts || 1,
        linkedAccountCount: Array.isArray(user.linkedAccounts) ? user.linkedAccounts.length : 0,
        premiumFeatures: { businessMultiAccount: user.plan === 'business' && isPaidActive },
        createdAt: user.createdAt,
        gopayMerchant: {
            isConnected: Boolean(user.gopayMerchant?.isConnected),
            phoneNumber: user.gopayMerchant?.phoneNumber || '',
            merchantId: user.gopayMerchant?.merchantId || '',
            merchantName: user.gopayMerchant?.merchantName || '',
            merchantCity: user.gopayMerchant?.merchantCity || '',
            hasStaticQris: Boolean(user.gopayMerchant?.staticQris)
        }
    };
}

/* =========================================================================
   HTML PAGE ROUTES
   ========================================================================= */
const htmlPages = ['index', 'login', 'dashboard', 'console', 'profile', 'plans', 'qris', 'transactions', 'payout', 'docs'];
htmlPages.forEach((page) => {
    const routePath = page === 'index' ? '/' : `/${page}`;
    app.get(routePath, (_req, res) => {
        res.sendFile(path.join(publicDir, `${page}.html`));
    });
});

/* =========================================================================
   AUTHENTICATION ROUTES
   ========================================================================= */
app.get('/api/auth/me', async (req, res) => {
    try {
        const token = req.cookies?.axp_session || (req.headers.authorization || '').replace('Bearer ', '');
        if (!token) return res.json({ status: true, authenticated: false });
        const decoded = jwt.verify(token, config.jwtSecret);
        const user = await getCachedUserById(decoded.uid);
        if (!user) return res.json({ status: true, authenticated: false });
        await syncUserQuotaAndPlanAtomic(user);
        res.json({ status: true, authenticated: true, user: formatUserResponse(user) });
    } catch {
        res.json({ status: true, authenticated: false });
    }
});

app.post('/api/auth/register', async (req, res) => {
    try {
        const name = String(req.body.name || '').trim();
        const email = String(req.body.email || '').trim().toLowerCase();
        const password = String(req.body.password || '');

        if (!name || !email || password.length < 6) {
            return res.status(400).json({ status: false, message: 'Nama, email, dan password minimal 6 karakter wajib diisi.' });
        }

        const exists = await User.exists({ email });
        if (exists) {
            return res.status(409).json({ status: false, message: 'Email sudah terdaftar. Silakan masuk.' });
        }

        const passwordHash = await bcrypt.hash(password, 10);
        const user = await User.create({ name, email, passwordHash });
        setAuthCookie(res, user._id);

        res.json({ status: true, message: 'Registrasi berhasil.', user: formatUserResponse(user) });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const email = String(req.body.email || '').trim().toLowerCase();
        const password = String(req.body.password || '');

        const user = await User.findOne({ email });
        if (!user || !user.passwordHash) {
            return res.status(401).json({ status: false, message: 'Email atau password salah.' });
        }

        const valid = await bcrypt.compare(password, user.passwordHash);
        if (!valid) {
            return res.status(401).json({ status: false, message: 'Email atau password salah.' });
        }

        setAuthCookie(res, user._id);
        res.json({ status: true, message: 'Login berhasil.', user: formatUserResponse(user) });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/auth/logout', (_req, res) => {
    res.clearCookie('axp_session');
    res.json({ status: true, message: 'Logout berhasil.' });
});

app.get('/auth/google', (req, res) => {
    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
        return res.redirect('/login?error=' + encodeURIComponent('Google OAuth belum dikonfigurasi di server.'));
    }
    const returnTo = sanitizeReturnTo(req.query.returnTo, '/dashboard');
    const state = jwt.sign({ returnTo }, config.jwtSecret, { expiresIn: '10m' });
    const redirectUri = getGoogleCallbackUrl(req);
    const params = new URLSearchParams({
        client_id: GOOGLE_CLIENT_ID,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid email profile',
        state,
        prompt: 'select_account'
    });
    res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

app.get('/auth/google/callback', async (req, res) => {
    try {
        const { code, state } = req.query;
        if (!code) return res.redirect('/login?error=' + encodeURIComponent('Kode otorisasi Google tidak ditemukan.'));

        let returnTo = '/dashboard';
        if (state) {
            try {
                const decodedState = jwt.verify(String(state), config.jwtSecret);
                returnTo = sanitizeReturnTo(decodedState.returnTo, '/dashboard');
            } catch {}
        }

        const tokenRes = await axios.post('https://oauth2.googleapis.com/token', {
            code: String(code),
            client_id: GOOGLE_CLIENT_ID,
            client_secret: GOOGLE_CLIENT_SECRET,
            redirect_uri: getGoogleCallbackUrl(req),
            grant_type: 'authorization_code'
        }, { timeout: 8000 });

        const profileRes = await axios.get('https://www.googleapis.com/oauth2/v3/userinfo', {
            headers: { Authorization: `Bearer ${tokenRes.data.access_token}` },
            timeout: 8000
        });

        const email = String(profileRes.data.email || '').toLowerCase();
        const name = String(profileRes.data.name || email.split('@')[0]);
        const googleId = String(profileRes.data.sub || '');
        const avatar = String(profileRes.data.picture || '');

        let user = await User.findOne({ email });
        if (!user) {
            user = await User.create({ name, email, googleId, avatar });
        } else {
            await User.updateOne({ _id: user._id }, { $set: { googleId, avatar: avatar || user.avatar } });
            invalidateUserCache(user._id, user.apiKey);
        }

        setAuthCookie(res, user._id);
        res.redirect(returnTo);
    } catch (err) {
        res.redirect('/login?error=' + encodeURIComponent('Gagal login dengan Google: ' + err.message));
    }
});

/* =========================================================================
   DASHBOARD, PLANS, TRANSACTIONS & PROFILE ROUTES (PARALLEL + LEAN + CACHED)
   ========================================================================= */
app.get('/api/plans', (_req, res) => {
    res.json({ status: true, plans: PLANS });
});

app.get('/api/dashboard/me', requireUser, async (req, res) => {
    try {
        const uid = req.user._id;
        const cacheKey = `dash:${uid}`;
        const cachedPayload = memCache.get(cacheKey);
        if (cachedPayload) {
            return res.json(cachedPayload);
        }

        const sevenDaysAgo = new Date(Date.now() - 6 * 24 * 60 * 60 * 1000);
        sevenDaysAgo.setUTCHours(0, 0, 0, 0);

        const [
            paidStats,
            recentTransactions,
            dailyLogs,
            recentLogs,
            planOrders
        ] = await Promise.all([
            Transaction.aggregate([
                { $match: { userId: uid, status: 'paid' } },
                {
                    $group: {
                        _id: null,
                        totalVolume: { $sum: '$totalAmount' },
                        totalPaidCount: { $sum: 1 }
                    }
                }
            ]),
            Transaction.find({ userId: uid })
                .sort({ createdAt: -1 })
                .limit(20)
                .lean(),
            ApiLog.aggregate([
                { $match: { userId: uid, createdAt: { $gte: sevenDaysAgo } } },
                {
                    $group: {
                        _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } },
                        requests: { $sum: 1 }
                    }
                },
                { $sort: { _id: 1 } }
            ]),
            ApiLog.find({ userId: uid })
                .sort({ createdAt: -1 })
                .limit(20)
                .lean(),
            PlanOrder.find({ userId: uid })
                .select('-qrisString')
                .sort({ createdAt: -1 })
                .limit(10)
                .lean()
        ]);

        const summary = {
            totalVolume: paidStats[0]?.totalVolume || 0,
            totalPaidCount: paidStats[0]?.totalPaidCount || 0
        };

        const responsePayload = {
            status: true,
            user: formatUserResponse(req.user),
            summary,
            recentTransactions: recentTransactions.map((trx) => ({
                ...trx,
                type: 'payment',
                status: String(trx.status || 'pending').toLowerCase(),
                paidAt: trx.paidAt || null,
                expiredAt: trx.expiredAt || null,
                displayAmount: Number(trx.totalAmount || 0),
                displayReference: trx.referenceId || trx.invoiceId || '',
                displayMethod: trx.paymentMethod || 'QRIS'
            })),
            dailyLogs,
            recentLogs,
            planOrders
        };

        memCache.set(cacheKey, responsePayload, 5000);
        res.json(responsePayload);
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.get('/api/transactions', requireUser, async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page, 10) || 1);
        const limit = Math.min(50, Math.max(1, parseInt(req.query.limit, 10) || 20));
        const skip = (page - 1) * limit;

        const [transactions, total] = await Promise.all([
            Transaction.find({ userId: req.user._id })
                .sort({ createdAt: -1 })
                .skip(skip)
                .limit(limit)
                .lean(),
            Transaction.countDocuments({ userId: req.user._id })
        ]);

        const normalizedTransactions = transactions.map((trx) => ({
            ...trx,
            type: 'payment',
            status: String(trx.status || 'pending').toLowerCase(),
            paidAt: trx.paidAt || null,
            expiredAt: trx.expiredAt || null,
            displayAmount: Number(trx.totalAmount || 0),
            displayReference: trx.referenceId || trx.invoiceId || '',
            displayMethod: trx.paymentMethod || 'QRIS'
        }));
        res.json({ status: true, transactions: normalizedTransactions, total, page, limit });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/dashboard/settings', requireUser, async (req, res) => {
    try {
        const updates = {};
        if (typeof req.body.name === 'string' && req.body.name.trim().length >= 2) {
            updates.name = req.body.name.trim();
        }
        if (typeof req.body.webhookUrl === 'string') {
            const rawUrl = req.body.webhookUrl.trim();
            updates.webhookUrl = rawUrl ? await assertSafeWebhook(rawUrl) : '';
        }
        if (req.body.regenerateApiKey) {
            updates.apiKey = 'axp_live_' + crypto.randomBytes(20).toString('hex');
        }

        const updated = await User.findByIdAndUpdate(req.user._id, { $set: updates }, { new: true }).lean();
        invalidateUserCache(req.user._id, req.user.apiKey);
        if (updated?.apiKey) invalidateUserCache(req.user._id, updated.apiKey);

        res.json({
            status: true,
            message: 'Pengaturan berhasil disimpan.',
            apiKey: updated?.apiKey
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/dashboard/plan', requireUser, async (req, res) => {
    try {
        const plan = String(req.body.plan || '');
        if (plan !== 'free') {
            return res.status(400).json({ status: false, message: 'Gunakan checkout paket untuk upgrade ke paket berbayar.' });
        }
        await User.updateOne(
            { _id: req.user._id },
            { $set: { plan: 'free', dailyQuotaLimit: PLANS.free.dailyQuota, dailyQuotaUsed: 0, quotaLimit: PLANS.free.quota, quotaUsed: 0, planExpiredAt: null, planReminderSentAt: null } }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);
        res.json({ status: true, message: 'Berhasil beralih ke paket Free.' });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

async function sendAccountEmail(to, subject, html) {
    const smtp = config.smtp;
    if (!smtp.host || !smtp.user || !smtp.pass || !smtp.from) {
        return { sent: false, reason: 'SMTP belum dikonfigurasi.' };
    }
    const transporter = nodemailer.createTransport({
        host: smtp.host, port: smtp.port, secure: smtp.secure,
        auth: { user: smtp.user, pass: smtp.pass }
    });
    await transporter.sendMail({ from: smtp.from, to, subject, html });
    return { sent: true };
}

async function activatePlanOrder(order, gopayRefId = '') {
    const claimed = await PlanOrder.findOneAndUpdate(
        { _id: order._id, status: 'pending' },
        { $set: { status: 'paid', paidAt: new Date(), ...(gopayRefId ? { gopayRefId } : {}) } },
        { new: true }
    );
    if (!claimed) return false;
    const planObj = PLANS[claimed.plan];
    const expiresAt = new Date(Date.now() + planObj.durationDays * 86400000);
    const user = await User.findByIdAndUpdate(claimed.userId, {
        $set: {
            plan: claimed.plan,
            dailyQuotaLimit: planObj.dailyQuota,
            dailyQuotaUsed: 0,
            quotaLimit: planObj.quota,
            quotaUsed: 0,
            planExpiredAt: expiresAt,
            planReminderSentAt: null
        }
    }, { new: true }).lean();
    if (user) {
        invalidateUserCache(user._id, user.apiKey);
        sendAccountEmail(user.email, `Paket ${planObj.name} aktif - ArulzXD Pay`,
            `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:24px"><h2>Pembayaran berhasil</h2><p>Halo ${String(user.name).replace(/[<>]/g,'')}, paket <b>${planObj.name}</b> sudah aktif.</p><p>Kuota: ${planObj.quota.toLocaleString('id-ID')} request<br>Masa aktif: ${planObj.durationDays} hari<br>Berakhir: ${expiresAt.toLocaleString('id-ID')}</p><p>Invoice: ${claimed.orderId}</p><a href="${config.appUrl}/dashboard">Buka dashboard</a></div>`
        ).catch(() => {});
    }
    return true;
}

async function handleCreatePlanOrder(req, res) {
    try {
        const planKey = String(req.body.plan || '').toLowerCase();
        const planObj = PLANS[planKey];
        if (!planObj || planKey === 'free') {
            return res.status(400).json({ status: false, error_code: 'INVALID_PLAN', message: 'Paket berbayar tidak valid.' });
        }
        const adminUser = await User.findOne({ email: config.adminEmail }).lean();
        if (!adminUser?.gopayMerchant?.isConnected || !adminUser?.gopayMerchant?.staticQris) {
            return res.status(503).json({ status: false, error_code: 'PAYMENT_UNAVAILABLE', message: `Payment gateway belum siap. Hubungkan GoPay Merchant pada akun admin ${config.adminEmail}.` });
        }
        const orderId = `PLN-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        const uniqueCode = crypto.randomInt(1, 100);
        const feeAmount = Math.round(planObj.price * 0.007) + 200;
        const totalAmount = planObj.price + feeAmount + uniqueCode;
        const expiredAt = new Date(Date.now() + 15 * 60 * 1000);
        const qrisString = convertStaticToDynamicQris(adminUser.gopayMerchant.staticQris, totalAmount);
        const qrDataUrl = await QRCode.toDataURL(qrisString, { width: 420, margin: 2, errorCorrectionLevel: 'M' });
        await PlanOrder.create({
            orderId, userId: req.user._id, userEmail: req.user.email,
            plan: planKey, planName: planObj.name, amount: planObj.price, feeAmount, uniqueCode, totalAmount,
            channel: 'qris', status: 'pending', qrisString, expiredAt
        });
        res.status(201).json({
            status: true, message: 'Invoice langganan berhasil dibuat. Scan QRIS dan periksa status pembayaran.',
            order: { orderId, plan: planKey, planName: planObj.name, amount: planObj.price, feeAmount, uniqueCode, totalAmount, status: 'pending', expiredAt },
            payment: { method: 'QRIS', qrisString, qrDataUrl }
        });
    } catch (err) {
        res.status(500).json({ status: false, error_code: 'PLAN_ORDER_CREATE_FAILED', message: 'Gagal membuat invoice langganan.', detail: err.message });
    }
}
app.post('/api/plans/order', requireUser, handleCreatePlanOrder);
app.post('/api/dashboard/plan/order', requireUser, handleCreatePlanOrder);

app.get('/api/plans/orders', requireUser, asyncHandler(async (req, res) => {
    const orders = await PlanOrder.find({ userId: req.user._id }).sort({ createdAt: -1 }).limit(30)
        .select('-qrisString').lean();
    res.json({ status: true, orders });
}));

app.post('/api/plans/order/:orderId/check', requireUser, async (req, res) => {
    try {
        const order = await PlanOrder.findOne({ orderId: String(req.params.orderId), userId: req.user._id }).lean();
        if (!order) return res.status(404).json({ status: false, error_code: 'ORDER_NOT_FOUND', message: 'Pesanan tidak ditemukan.' });
        if (order.status === 'pending' && order.expiredAt && new Date(order.expiredAt) <= new Date()) {
            await PlanOrder.updateOne({ _id: order._id, status: 'pending' }, { $set: { status: 'expired' } });
            return res.json({ status: true, message: 'Invoice kedaluwarsa.', order: { orderId: order.orderId, status: 'expired' } });
        }
        if (order.status === 'pending') {
            const adminUser = await User.findOne({ email: config.adminEmail }).lean();
            if (!adminUser?.gopayMerchant?.isConnected) {
                return res.status(503).json({ status: false, error_code: 'PAYMENT_CHECK_UNAVAILABLE', message: 'Akun merchant admin belum terhubung.' });
            }
            const payment = await checkGopayIncomingPayment(adminUser, {
                totalAmount: order.totalAmount || (order.amount + (order.uniqueCode || 0)),
                amount: order.totalAmount || order.amount,
                createdAt: order.createdAt
            });
            if (payment.paid) {
                const activated = await activatePlanOrder(order, payment.refId || '');
                if (activated) {
                    return res.json({ status: true, message: 'Pembayaran berhasil dan paket telah aktif.', order: { orderId: order.orderId, status: 'paid', plan: order.plan } });
                }
            }
        }
        const fresh = await PlanOrder.findById(order._id).select('-qrisString').lean();
        return res.json({ status: true, message: fresh.status === 'paid' ? 'Pembayaran telah lunas.' : 'Pembayaran belum terdeteksi.', order: fresh });
    } catch (err) {
        res.status(500).json({ status: false, error_code: 'PLAN_STATUS_CHECK_FAILED', message: 'Gagal memeriksa pembayaran.', detail: err.message });
    }
});

app.post('/api/plans/order/:orderId/cancel', requireUser, asyncHandler(async (req, res) => {
    const order = await PlanOrder.findOneAndUpdate(
        { orderId: String(req.params.orderId), userId: req.user._id, status: 'pending' },
        { $set: { status: 'cancelled' } }, { new: true }
    );
    if (!order) return res.status(409).json({ status: false, error_code: 'ORDER_NOT_CANCELLABLE', message: 'Pesanan tidak ditemukan atau sudah tidak berstatus pending.' });
    res.json({ status: true, message: 'Pesanan berhasil dibatalkan.', order: { orderId: order.orderId, status: order.status } });
}));

app.get('/api/plans/order/:orderId/qris.png', requireUser, asyncHandler(async (req, res) => {
    const order = await PlanOrder.findOne({ orderId: String(req.params.orderId), userId: req.user._id }).select('+qrisString').lean();
    if (!order || !order.qrisString) return res.status(404).json({ status: false, message: 'QRIS pesanan tidak tersedia.' });
    const png = await QRCode.toBuffer(order.qrisString, { type: 'png', width: 640, margin: 3, errorCorrectionLevel: 'M' });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Content-Disposition', `attachment; filename="${order.orderId}.png"`);
    res.send(png);
}));

app.post('/api/dashboard/transactions/:invoiceId/check', requireUser, async (req, res) => {
    try {
        let trx = await Transaction.findOne({
            invoiceId: String(req.params.invoiceId),
            userId: req.user._id
        }).lean();
        if (!trx) {
            return res.status(404).json({ status: false, message: 'Transaksi tidak ditemukan.' });
        }

        if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
            const expired = await Transaction.findOneAndUpdate(
                { _id: trx._id, status: 'pending' },
                { $set: { status: 'expired' } },
                { new: true }
            ).lean();
            if (expired) trx = expired;
            invalidateUserCache(req.user._id, req.user.apiKey);
            return res.json({ status: true, message: 'Invoice sudah kedaluwarsa.', transaction: trx });
        }

        if (trx.status === 'pending') {
            const check = await checkGopayIncomingPayment(req.user, trx);
            if (check.paid) {
                const paid = await Transaction.findOneAndUpdate(
                    { _id: trx._id, status: 'pending' },
                    {
                        $set: {
                            status: 'paid',
                            paidAt: new Date(),
                            gopayRefId: check.refId || '',
                            paymentProvider: check.paymentProvider || '',
                            paymentMethod: check.paymentMethod || 'QRIS'
                        }
                    },
                    { new: true }
                ).lean();
                if (paid) {
                    invalidateUserCache(req.user._id, req.user.apiKey);
                    triggerMerchantWebhook(req.user, paid);
                    return res.json({ status: true, message: 'Pembayaran LUNAS terdeteksi!', transaction: paid });
                }
                trx = await Transaction.findById(trx._id).lean();
            }
        }

        res.json({
            status: true,
            message: trx.status === 'paid' ? 'Transaksi sudah lunas.' : 'Belum ada mutasi masuk yang cocok.',
            transaction: trx
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/dashboard/transactions/:invoiceId/cancel', requireUser, asyncHandler(async (req, res) => {
    const trx = await Transaction.findOneAndUpdate(
        { invoiceId: String(req.params.invoiceId), userId: req.user._id, status: 'pending' },
        { $set: { status: 'cancelled' } },
        { new: true }
    );
    if (!trx) return res.status(409).json({ status: false, message: 'Invoice tidak ditemukan atau sudah tidak pending.' });
    invalidateUserCache(req.user._id, req.user.apiKey);
    res.json({ status: true, message: 'Invoice berhasil dibatalkan.', transaction: trx });
}));

app.get('/api/dashboard/invoices/poll-background', requireUser, async (req, res) => {
    try {
        const pendingList = await Transaction.find({
            userId: req.user._id,
            status: 'pending'
        })
            .sort({ createdAt: -1 })
            .limit(50)
            .lean();

        if (!pendingList.length) {
            return res.json({ status: true, updates: [] });
        }

        const updates = [];
        const now = Date.now();

        for (const trx of pendingList) {
            if (new Date(trx.expiredAt).getTime() <= now) {
                const expired = await Transaction.findOneAndUpdate(
                    { _id: trx._id, status: 'pending' },
                    { $set: { status: 'expired' } },
                    { new: true }
                ).lean();
                if (expired) {
                    updates.push({ invoiceId: trx.invoiceId, status: 'expired' });
                }
                continue;
            }

            const check = await checkGopayIncomingPayment(req.user, trx);
            if (check.paid) {
                const paid = await Transaction.findOneAndUpdate(
                    { _id: trx._id, status: 'pending' },
                    {
                        $set: {
                            status: 'paid',
                            paidAt: new Date(),
                            gopayRefId: check.refId || '',
                            paymentProvider: check.paymentProvider || '',
                            paymentMethod: check.paymentMethod || 'QRIS'
                        }
                    },
                    { new: true }
                ).lean();
                if (paid) {
                    updates.push({ invoiceId: trx.invoiceId, status: 'paid' });
                    triggerMerchantWebhook(req.user, paid);
                }
            }
        }

        if (updates.length > 0) {
            invalidateUserCache(req.user._id, req.user.apiKey);
        }

        res.json({ status: true, updates });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

/* =========================================================================
   PROFILE QRIS IMAGE UPLOAD, CANVAS & INTEGRATION SETTINGS
   ========================================================================= */
app.get('/api/profile/qris', requireUser, async (req, res) => {
    try {
        const user = await User.findById(req.user._id).select('gopayMerchant.staticQris gopayMerchant.merchantName gopayMerchant.merchantCity').lean();
        res.set('Cache-Control', 'no-store');
        res.json({ status: true, qrisString: user?.gopayMerchant?.staticQris || '', merchantName: user?.gopayMerchant?.merchantName || '', merchantCity: user?.gopayMerchant?.merchantCity || '' });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/profile/qris-image', requireUser, uploadLimiter, imageUpload.single('image'), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ status: false, message: 'File gambar QRIS wajib diunggah.' });

        const meta = await sharp(req.file.buffer, { failOn: 'none' }).metadata();
        if (!meta.width || !meta.height || meta.width < 80 || meta.height < 80) {
            return res.status(400).json({ status: false, message: 'Resolusi gambar terlalu kecil untuk membaca QRIS.' });
        }

        const candidates = [];
        const maxSide = Math.max(meta.width, meta.height);
        for (const side of [0, 2200, 1800, 1400, 1000, 700]) {
            if (side && maxSide <= side) continue;
            for (const mode of ['color', 'gray', 'sharp']) candidates.push({ side, mode });
        }
        if (maxSide < 1000) candidates.push({ side: 1200, mode: 'gray' }, { side: 1600, mode: 'sharp' });

        let validResult = null;
        let invalidResult = null;
        const seen = new Set();
        for (const candidate of candidates) {
            let pipeline = sharp(req.file.buffer, { failOn: 'none' }).rotate().flatten({ background: '#ffffff' });
            if (candidate.side) pipeline = pipeline.resize({ width: candidate.side, height: candidate.side, fit: 'inside', withoutEnlargement: false });
            if (candidate.mode === 'gray') pipeline = pipeline.greyscale().toColourspace('srgb').normalise();
            if (candidate.mode === 'sharp') pipeline = pipeline.greyscale().toColourspace('srgb').normalise().sharpen();
            const { data, info } = await pipeline.ensureAlpha().raw().toBuffer({ resolveWithObject: true });
            const decodedQr = jsQR(new Uint8ClampedArray(data), info.width, info.height, { inversionAttempts: 'attemptBoth' });
            if (!decodedQr?.data) continue;

            const text = normalizeQrisString(decodedQr.data);
            if (!text.startsWith('000201') || seen.has(text)) continue;
            seen.add(text);
            try {
                const decoded = decodeQrisPayload(text);
                if (decoded.isValidCrc) { validResult = { text, decoded }; break; }
                if (!invalidResult) invalidResult = { text, decoded };
            } catch (parseError) {
                if (!invalidResult) invalidResult = { text, error: parseError.message };
            }
        }

        if (!validResult) {
            if (!invalidResult) return res.status(400).json({ status: false, message: 'Kode QR tidak terbaca. Unggah gambar QRIS asli dengan fokus dan pencahayaan yang baik.' });
            const detail = invalidResult.decoded
                ? `Checksum tidak cocok (terbaca ${invalidResult.decoded.providedCrc}, seharusnya ${invalidResult.decoded.computedCrc}).`
                : invalidResult.error;
            return res.status(400).json({ status: false, code: 'QRIS_CHECKSUM_INVALID', message: `QR berhasil dibaca, tetapi data QRIS tidak valid. ${detail} QRIS tidak disimpan. Coba unggah gambar asli yang lebih jelas atau salin QRIS string dari sumber merchant.` });
        }

        const { text: qrisString, decoded: infoQris } = validResult;
        await User.updateOne({ _id: req.user._id }, { $set: {
            'gopayMerchant.staticQris': qrisString,
            'gopayMerchant.merchantName': infoQris.merchantName || req.user.gopayMerchant?.merchantName || 'ARULZXD PAY',
            'gopayMerchant.merchantCity': infoQris.merchantCity || ''
        }});
        invalidateUserCache(req.user._id, req.user.apiKey);
        res.set('Cache-Control', 'no-store');
        res.json({ status: true, message: 'QRIS berhasil dibaca, checksum valid, dan string disimpan ke akun.', qrisString, merchantName: infoQris.merchantName, merchantCity: infoQris.merchantCity, providedCrc: infoQris.providedCrc, computedCrc: infoQris.computedCrc });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/profile/integration', requireUser, async (req, res) => {
    try {
        const feePercent = Math.min(20, Math.max(0, Number(req.body.feePercent || 0)));
        const rawWebhook = String(req.body.webhookUrl || '').trim();
        const webhookUrl = rawWebhook ? await assertSafeWebhook(rawWebhook) : '';

        await User.updateOne(
            { _id: req.user._id },
            { $set: { integrationFeePercent: feePercent, webhookUrl } }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({ status: true, message: 'Pengaturan integrasi & fee berhasil disimpan.' });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

/* =========================================================================
   MERCHANT GOBIZ CONNECTION ROUTES (ANTI-GAGAL & INSTAN)
   ========================================================================= */
app.post('/api/merchant/request-otp', requireUser, async (req, res) => {
    try {
        const { phoneNumber, otpToken, uniqueId } = await gobizRequestOtp(req.body.phoneNumber);
        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.phoneNumber': phoneNumber,
                    'gopayMerchant.otpToken': otpToken,
                    'gopayMerchant.deviceId': uniqueId
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);
        res.json({ status: true, phoneNumber, message: `Kode OTP berhasil dikirim ke +${phoneNumber}.` });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/verify-otp', requireUser, async (req, res) => {
    try {
        const freshUser = await User.findById(req.user._id)
            .select('gopayMerchant.otpToken gopayMerchant.phoneNumber gopayMerchant.deviceId gopayMerchant.staticQris')
            .lean();

        const { staticQris, decoded } = resolveOptionalStaticQris(
            req.body.staticQris,
            freshUser?.gopayMerchant?.staticQris
        );

        const phoneCandidate = String(req.body.phoneNumber || freshUser?.gopayMerchant?.phoneNumber || '').trim();
        const result = await gobizVerifyOtp(
            freshUser?.gopayMerchant?.otpToken,
            req.body.otpCode,
            {
                phoneNumber: phoneCandidate,
                uniqueId: freshUser?.gopayMerchant?.deviceId || ''
            }
        );

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': true,
                    'gopayMerchant.accessToken': result.accessToken,
                    'gopayMerchant.refreshToken': result.refreshToken || '',
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    'gopayMerchant.deviceId': result.uniqueId || freshUser?.gopayMerchant?.deviceId || '',
                    'gopayMerchant.merchantId': result.merchantId || '',
                    'gopayMerchant.merchantName': result.merchantName || decoded?.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': decoded?.merchantCity || '',
                    'gopayMerchant.phoneNumber': result.phoneNumber || phoneCandidate || '',
                    ...(staticQris ? { 'gopayMerchant.staticQris': staticQris } : {}),
                    'gopayMerchant.otpToken': ''
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({
            status: true,
            message: staticQris
                ? 'GoPay Merchant berhasil terhubung secara instan via OTP!'
                : 'GoPay Merchant terhubung! Lengkapi QRIS Statis Anda agar siap membuat invoice.'
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/login-password', requireUser, async (req, res) => {
    try {
        const freshUser = await User.findById(req.user._id)
            .select('gopayMerchant.staticQris')
            .lean();

        const { staticQris, decoded } = resolveOptionalStaticQris(
            req.body.staticQris,
            freshUser?.gopayMerchant?.staticQris
        );

        const result = await gobizLoginWithPassword(req.body.email, req.body.password);

        if (result.requiresOtp) {
            await User.updateOne(
                { _id: req.user._id },
                {
                    $set: {
                        'gopayMerchant.email': String(req.body.email || '').trim(),
                        'gopayMerchant.otpToken': result.otpToken || '',
                        'gopayMerchant.deviceId': result.uniqueId || '',
                        ...(result.phoneNumber ? { 'gopayMerchant.phoneNumber': result.phoneNumber } : {}),
                        ...(staticQris ? { 'gopayMerchant.staticQris': staticQris } : {})
                    }
                }
            );
            invalidateUserCache(req.user._id, req.user.apiKey);
            return res.status(200).json({
                status: false,
                requiresOtp: true,
                phoneNumber: result.phoneNumber || '',
                message: result.message
            });
        }

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': true,
                    'gopayMerchant.email': String(req.body.email || '').trim(),
                    'gopayMerchant.accessToken': result.accessToken,
                    'gopayMerchant.refreshToken': result.refreshToken || '',
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    'gopayMerchant.deviceId': result.uniqueId || '',
                    'gopayMerchant.merchantId': result.merchantId || '',
                    'gopayMerchant.merchantName': result.merchantName || decoded?.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': decoded?.merchantCity || '',
                    'gopayMerchant.phoneNumber': result.phoneNumber || '',
                    ...(staticQris ? { 'gopayMerchant.staticQris': staticQris } : {}),
                    'gopayMerchant.otpToken': ''
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({
            status: true,
            message: staticQris
                ? 'GoPay Merchant berhasil terhubung secara instan!'
                : 'GoPay Merchant terhubung! Lengkapi QRIS Statis Anda agar siap membuat invoice.'
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/connect-token', requireUser, async (req, res) => {
    try {
        const freshUser = await User.findById(req.user._id)
            .select('gopayMerchant.staticQris')
            .lean();

        const { staticQris, decoded } = resolveOptionalStaticQris(
            req.body.staticQris,
            freshUser?.gopayMerchant?.staticQris
        );

        const result = await gobizConnectWithToken(req.body.accessToken, req.body.refreshToken);

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': true,
                    'gopayMerchant.accessToken': result.accessToken,
                    'gopayMerchant.refreshToken': result.refreshToken || '',
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    'gopayMerchant.deviceId': result.uniqueId || '',
                    'gopayMerchant.merchantId': result.merchantId || '',
                    'gopayMerchant.merchantName': result.merchantName || decoded?.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': decoded?.merchantCity || '',
                    'gopayMerchant.phoneNumber': result.phoneNumber || '',
                    ...(staticQris ? { 'gopayMerchant.staticQris': staticQris } : {}),
                    'gopayMerchant.otpToken': ''
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({
            status: true,
            message: staticQris
                ? 'GoPay Merchant berhasil terhubung menggunakan Token!'
                : 'Token GoBiz terhubung! Lengkapi QRIS Statis Anda agar siap membuat invoice.'
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/sync', requireUser, async (req, res) => {
    try {
        const freshUser = await User.findById(req.user._id).lean();
        const gm = freshUser?.gopayMerchant;
        if (!gm?.isConnected) {
            return res.status(400).json({ status: false, message: 'Merchant belum terhubung.' });
        }

        let accessToken = gm.accessToken || '';
        let refreshToken = gm.refreshToken || '';
        const deviceId = gm.deviceId || crypto.randomUUID();
        let profile = {};

        try {
            profile = await fetchGobizMerchantProfile(accessToken, deviceId, { strict: true });
        } catch (err) {
            if (refreshToken) {
                const refreshed = await refreshGobizAccessToken(refreshToken, deviceId);
                if (refreshed?.accessToken) {
                    accessToken = refreshed.accessToken;
                    refreshToken = refreshed.refreshToken;
                    profile = await fetchGobizMerchantProfile(accessToken, deviceId, { strict: true });
                } else {
                    throw err;
                }
            } else {
                throw err;
            }
        }

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.accessToken': accessToken,
                    'gopayMerchant.refreshToken': refreshToken,
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    ...(profile.merchantId ? { 'gopayMerchant.merchantId': profile.merchantId } : {}),
                    ...(profile.merchantName ? { 'gopayMerchant.merchantName': profile.merchantName } : {}),
                    ...(profile.phoneNumber ? { 'gopayMerchant.phoneNumber': profile.phoneNumber } : {})
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);
        res.json({ status: true, message: 'Sesi GoBiz aktif & tersinkronisasi.' });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/disconnect', requireUser, async (req, res) => {
    try {
        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': false,
                    'gopayMerchant.accessToken': '',
                    'gopayMerchant.refreshToken': '',
                    'gopayMerchant.otpToken': ''
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);
        res.json({ status: true, message: 'Koneksi GoPay Merchant diputuskan.' });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

/* =========================================================================
   PUBLIC GATEWAY API v1 (QRIS CREATE, INVOICE STATUS, DECODE)
   ========================================================================= */
app.post('/api/v1/qris/create', requireApiKey, async (req, res) => {
    try {
        const user = req.apiUser;
        if (!user.gopayMerchant?.isConnected || !user.gopayMerchant?.staticQris) {
            return sendApiError(res, 400, 'MERCHANT_NOT_CONNECTED', 'Akun GoPay Merchant atau QRIS Statis belum terhubung di Dashboard.');
        }

        const amount = Math.floor(Number(req.body.amount || 0));
        if (!amount || amount < 100 || amount > 100000000) {
            return sendApiError(res, 400, 'INVALID_AMOUNT', 'Nominal amount harus antara Rp 100 hingga Rp 100.000.000.');
        }

        const quota = await chargeSingleApiQuotaAndLog(user, req, 200, req.apiStartTime);
        if (!quota.allowed) {
            return sendApiError(res, 429, 'QUOTA_EXCEEDED', 'Kuota API paket Anda telah habis. Silakan upgrade paket atau perpanjang langganan.');
        }

        const referenceId = String(req.body.reference_id || '').trim().slice(0, 100);
        const useUniqueCode = Boolean(req.body.unique_code);
        const expiryMinutes = Math.min(1440, Math.max(1, Number(req.body.expiry_minutes || 15)));

        const uniqueCode = useUniqueCode ? crypto.randomInt(1, 99) : 0;
        const feePct = Number(user.integrationFeePercent || 0);
        const feeAmount = feePct > 0 ? Math.round((amount * feePct) / 100) : 0;
        const totalAmount = amount + uniqueCode + feeAmount;

        const dynamicQris = convertStaticToDynamicQris(user.gopayMerchant.staticQris, totalAmount);
        const invoiceId = `INV-${Date.now()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const expiredAt = new Date(Date.now() + expiryMinutes * 60 * 1000);
        const merchantName = user.gopayMerchant.merchantName || user.name || 'ARULZXD PAY';

        const trx = await Transaction.create({
            invoiceId,
            userId: user._id,
            referenceId,
            merchantName,
            amount,
            uniqueCode,
            feeAmount,
            totalAmount,
            qrisString: dynamicQris,
            status: 'pending',
            expiredAt
        });

        invalidateUserCache(user._id, user.apiKey);

        const dataObj = {
            invoice_id: trx.invoiceId,
            reference_id: trx.referenceId,
            merchant_name: trx.merchantName,
            amount: trx.amount,
            unique_code: trx.uniqueCode,
            fee_amount: trx.feeAmount,
            total_amount: trx.totalAmount,
            status: trx.status,
            expired_at: trx.expiredAt.toISOString(),
            qris_string: trx.qrisString,
            payment_provider: trx.paymentProvider || '',
            payment_method: trx.paymentMethod || 'QRIS',
            gopay_reference_id: trx.gopayRefId || ''
        };

        res.json({
            status: true,
            provider: 'ArulzXD Pay',
            quota_remaining: quota.remaining,
            ...dataObj,
            data: dataObj
        });
    } catch (err) {
        sendApiError(res, 400, 'CREATE_INVOICE_FAILED', err.message);
    }
});

app.get('/api/v1/qris/invoice/:invoiceId', requireApiKey, async (req, res) => {
    try {
        const user = req.apiUser;
        const invoiceId = String(req.params.invoiceId || '').trim();

        const quota = await chargeSingleApiQuotaAndLog(user, req, 200, req.apiStartTime);
        if (!quota.allowed) {
            return sendApiError(res, 429, 'QUOTA_EXCEEDED', 'Kuota API paket Anda telah habis. Silakan upgrade paket atau perpanjang langganan.');
        }

        let trx = await Transaction.findOne({ invoiceId, userId: user._id }).lean();
        if (!trx) {
            return sendApiError(res, 404, 'INVOICE_NOT_FOUND', `Invoice ${invoiceId} tidak ditemukan.`);
        }

        if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
            const expired = await Transaction.findOneAndUpdate(
                { _id: trx._id, status: 'pending' },
                { $set: { status: 'expired' } },
                { new: true }
            ).lean();
            if (expired) trx = expired;
            invalidateUserCache(user._id, user.apiKey);
        } else if (trx.status === 'pending') {
            const check = await checkGopayIncomingPayment(user, trx);
            if (check.paid) {
                const paid = await Transaction.findOneAndUpdate(
                    { _id: trx._id, status: 'pending' },
                    {
                        $set: {
                            status: 'paid',
                            paidAt: new Date(),
                            gopayRefId: check.refId || '',
                            paymentProvider: check.paymentProvider || '',
                            paymentMethod: check.paymentMethod || 'QRIS'
                        }
                    },
                    { new: true }
                ).lean();
                if (paid) {
                    trx = paid;
                    invalidateUserCache(user._id, user.apiKey);
                    triggerMerchantWebhook(user, paid);
                } else {
                    trx = await Transaction.findById(trx._id).lean();
                }
            }
        }

        const dataObj = {
            invoice_id: trx.invoiceId,
            reference_id: trx.referenceId,
            merchant_name: trx.merchantName,
            amount: trx.amount,
            unique_code: trx.uniqueCode,
            fee_amount: trx.feeAmount,
            total_amount: trx.totalAmount,
            status: trx.status,
            paid_at: trx.paidAt ? new Date(trx.paidAt).toISOString() : null,
            expired_at: new Date(trx.expiredAt).toISOString(),
            qris_string: trx.qrisString,
            payment_provider: trx.paymentProvider || '',
            payment_method: trx.paymentMethod || 'QRIS',
            gopay_reference_id: trx.gopayRefId || ''
        };

        res.json({
            status: true,
            provider: 'ArulzXD Pay',
            quota_remaining: quota.remaining,
            ...dataObj,
            data: dataObj
        });
    } catch (err) {
        sendApiError(res, 500, 'CHECK_INVOICE_FAILED', err.message);
    }
});

app.post('/api/v1/qris/invoice/:invoiceId/cancel', requireApiKey, async (req, res) => {
    try {
        const trx = await Transaction.findOneAndUpdate(
            { invoiceId: String(req.params.invoiceId || '').trim(), userId: req.apiUser._id, status: 'pending' },
            { $set: { status: 'cancelled' } },
            { new: true }
        );
        if (!trx) return sendApiError(res, 409, 'INVOICE_NOT_CANCELLABLE', 'Invoice tidak ditemukan atau sudah tidak pending.');
        invalidateUserCache(req.apiUser._id, req.apiUser.apiKey);
        return res.json({ status: true, invoice_id: trx.invoiceId, status_invoice: trx.status });
    } catch (err) {
        return sendApiError(res, 500, 'CANCEL_INVOICE_FAILED', err.message);
    }
});

app.post('/api/v1/qris/decode', requireApiKey, async (req, res) => {
    try {
        const user = req.apiUser;
        const quota = await chargeSingleApiQuotaAndLog(user, req, 200, req.apiStartTime);
        if (!quota.allowed) {
            return sendApiError(res, 429, 'QUOTA_EXCEEDED', 'Kuota API paket Anda telah habis. Silakan upgrade paket atau perpanjang langganan.');
        }

        const decoded = decodeQrisPayload(req.body.qris_string);
        res.json({
            status: true,
            provider: 'ArulzXD Pay',
            quota_remaining: quota.remaining,
            data: decoded
        });
    } catch (err) {
        sendApiError(res, 400, 'DECODE_FAILED', err.message);
    }
});

app.get('/api/cron/plan-reminders', async (req, res) => {
    const secret = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    if (!config.cronSecret || secret !== config.cronSecret) return res.status(401).json({ status: false, message: 'Unauthorized.' });
    try {
        const now = new Date();
        const upper = new Date(now.getTime() + 3 * 86400000);
        const users = await User.find({
            plan: { $ne: 'free' }, planExpiredAt: { $gt: now, $lte: upper },
            $or: [{ planReminderSentAt: null }, { planReminderSentAt: { $exists: false } }]
        }).select('name email plan planExpiredAt').limit(500).lean();
        let sent = 0;
        for (const user of users) {
            const plan = PLANS[user.plan];
            try {
                const mailResult = await sendAccountEmail(user.email, 'Pengingat masa aktif ArulzXD Pay akan berakhir',
                    `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:24px"><h2>Pengingat langganan</h2><p>Halo ${String(user.name).replace(/[<>]/g,'')}, paket <b>${plan?.name || user.plan}</b> akan berakhir pada <b>${new Date(user.planExpiredAt).toLocaleString('id-ID')}</b>.</p><p>Perpanjang paket agar layanan berbayar tetap aktif.</p><a href="${config.appUrl}/plans">Kelola langganan</a></div>`);
                if (mailResult.sent) {
                    await User.updateOne({ _id: user._id, planReminderSentAt: null }, { $set: { planReminderSentAt: new Date() } });
                    sent++;
                }
            } catch {}
        }
        res.json({ status: true, scanned: users.length, sent });
    } catch (err) { res.status(500).json({ status: false, message: err.message }); }
});

app.get('/api/business/accounts', requireUser, asyncHandler(async (req, res) => {
    if (req.user.plan !== 'business' || (req.user.planExpiredAt && new Date(req.user.planExpiredAt) <= new Date())) {
        return res.status(403).json({ status: false, message: 'Fitur multi-akun hanya tersedia pada paket Business aktif.' });
    }
    const owner = await User.findById(req.user._id).populate('linkedAccounts', 'name email plan').lean();
    res.json({ status: true, accounts: owner?.linkedAccounts || [], limit: 5 });
}));
app.post('/api/business/accounts', requireUser, asyncHandler(async (req, res) => {
    if (req.user.plan !== 'business' || (req.user.planExpiredAt && new Date(req.user.planExpiredAt) <= new Date())) {
        return res.status(403).json({ status: false, message: 'Fitur multi-akun hanya tersedia pada paket Business aktif.' });
    }
    const email = String(req.body.email || '').trim().toLowerCase();
    if (!email || email === req.user.email) return res.status(400).json({ status: false, message: 'Email akun tujuan tidak valid.' });
    const target = await User.findOne({ email }).select('_id email linkedOwnerId').lean();
    if (!target) return res.status(404).json({ status: false, message: 'Akun dengan email tersebut belum terdaftar.' });
    if (target.linkedOwnerId && String(target.linkedOwnerId) !== String(req.user._id)) return res.status(409).json({ status: false, message: 'Akun sudah tertaut ke workspace lain.' });
    const owner = await User.findById(req.user._id).select('linkedAccounts').lean();
    const ids = (owner?.linkedAccounts || []).map(String);
    if (ids.includes(String(target._id))) return res.json({ status: true, message: 'Akun sudah tertaut ke workspace ini.' });
    const reserved = await User.findOneAndUpdate(
        { _id: req.user._id, $expr: { $lt: [{ $size: { $ifNull: ['$linkedAccounts', []] } }, 5] } },
        { $addToSet: { linkedAccounts: target._id } }, { new: true }
    ).select('_id').lean();
    if (!reserved) return res.status(409).json({ status: false, message: 'Batas maksimal lima akun telah tercapai.' });
    const linked = await User.updateOne(
        { _id: target._id, $or: [{ linkedOwnerId: null }, { linkedOwnerId: req.user._id }] },
        { $set: { linkedOwnerId: req.user._id } }
    );
    if (!linked.modifiedCount && String(target.linkedOwnerId || '') !== String(req.user._id)) {
        await User.updateOne({ _id: req.user._id }, { $pull: { linkedAccounts: target._id } });
        return res.status(409).json({ status: false, message: 'Akun sudah tertaut ke workspace lain.' });
    }
    res.json({ status: true, message: 'Akun berhasil ditautkan.' });
}));
app.delete('/api/business/accounts/:userId', requireUser, asyncHandler(async (req, res) => {
    if (req.user.plan !== 'business') return res.status(403).json({ status: false, message: 'Fitur Business diperlukan.' });
    const targetId = String(req.params.userId);
    await Promise.all([
        User.updateOne({ _id: req.user._id }, { $pull: { linkedAccounts: targetId } }),
        User.updateOne({ _id: targetId, linkedOwnerId: req.user._id }, { $set: { linkedOwnerId: null } })
    ]);
    res.json({ status: true, message: 'Akun berhasil dilepas dari workspace.' });
}));

app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    console.error('[ArulzXD Pay] Request error:', err?.message || err);
    res.status(500).json({ status: false, error_code: 'INTERNAL_ERROR', message: 'Terjadi kesalahan internal. Silakan coba kembali.' });
});

let automaticPaymentPollRunning = false;
async function runAutomaticPaymentPolling() {
    if (automaticPaymentPollRunning) return;
    automaticPaymentPollRunning = true;
    try {
        const now = new Date();
        const pendingTransactions = await Transaction.find({ status: 'pending' })
            .sort({ createdAt: 1 }).limit(30).lean();

        const userCache = new Map();
        for (const trx of pendingTransactions) {
            try {
                if (trx.expiredAt && new Date(trx.expiredAt) <= now) {
                    await Transaction.updateOne({ _id: trx._id, status: 'pending' }, { $set: { status: 'expired' } });
                    invalidateUserCache(trx.userId);
                    continue;
                }
                const uid = String(trx.userId);
                let owner = userCache.get(uid);
                if (!owner) {
                    owner = await User.findById(trx.userId).lean();
                    if (owner) userCache.set(uid, owner);
                }
                if (!owner?.gopayMerchant?.isConnected) continue;
                const match = await checkGopayIncomingPayment(owner, trx);
                if (!match.paid) continue;
                const paid = await Transaction.findOneAndUpdate(
                    { _id: trx._id, status: 'pending' },
                    { $set: {
                        status: 'paid', paidAt: new Date(),
                        gopayRefId: match.refId || '',
                        paymentProvider: match.paymentProvider || '',
                        paymentMethod: match.paymentMethod || 'QRIS'
                    } },
                    { new: true }
                );
                if (paid) {
                    invalidateUserCache(owner._id, owner.apiKey);
                    triggerMerchantWebhook(owner, paid);
                }
            } catch (err) {
                console.error('[AutoPaymentPoll] Invoice error:', trx.invoiceId, err.message);
            }
        }

        const adminUser = await User.findOne({ email: config.adminEmail }).lean();
        if (adminUser?.gopayMerchant?.isConnected) {
            const pendingOrders = await PlanOrder.find({ status: 'pending' })
                .sort({ createdAt: 1 }).limit(30).lean();
            for (const order of pendingOrders) {
                try {
                    if (order.expiredAt && new Date(order.expiredAt) <= now) {
                        await PlanOrder.updateOne({ _id: order._id, status: 'pending' }, { $set: { status: 'expired' } });
                        continue;
                    }
                    const match = await checkGopayIncomingPayment(adminUser, {
                        totalAmount: order.totalAmount || (order.amount + (order.uniqueCode || 0)),
                        amount: order.totalAmount || order.amount,
                        createdAt: order.createdAt
                    });
                    if (!match.paid) continue;
                    await activatePlanOrder(order, match.refId || '');
                } catch (err) {
                    console.error('[AutoPaymentPoll] Plan order error:', order.orderId, err.message);
                }
            }
        }
    } catch (err) {
        console.error('[AutoPaymentPoll] Polling gagal:', err.message);
    } finally {
        automaticPaymentPollRunning = false;
    }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
    connectDB()
        .then(() => {
            runAutomaticPaymentPolling();
            setInterval(runAutomaticPaymentPolling, 10000);
            app.listen(config.port, () => {
                console.log(`[ArulzXD Pay] Server aktif di http://localhost:${config.port}`);
            });
        })
        .catch((err) => {
            console.error('[ArulzXD Pay] Gagal koneksi MongoDB:', err.message);
            process.exit(1);
        });
}

export default app;
