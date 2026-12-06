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
function calcCRC16(str) {
    let crc = 0xFFFF;
    for (let c = 0; c < str.length; c++) {
        crc ^= str.charCodeAt(c) << 8;
        for (let i = 0; i < 8; i++) {
            if (crc & 0x8000) {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc = crc << 1;
            }
        }
    }
    return (crc & 0xFFFF).toString(16).toUpperCase().padStart(4, '0');
}

function parseEmvTlvTags(qrisPayload) {
    const raw = String(qrisPayload || '').trim();
    const tags = [];
    let idx = 0;
    while (idx + 4 <= raw.length) {
        const tag = raw.slice(idx, idx + 2);
        const len = parseInt(raw.slice(idx + 2, idx + 4), 10);
        if (isNaN(len) || len < 0 || idx + 4 + len > raw.length) break;
        const value = raw.slice(idx + 4, idx + 4 + len);
        tags.push({ tag, value });
        idx += 4 + len;
    }
    return tags;
}

function decodeQrisPayload(qrisString) {
    const raw = String(qrisString || '').trim();
    if (!raw.startsWith('000201') || raw.length < 20) {
        throw new Error('Format string QRIS tidak valid (harus diawali 000201).');
    }
    const tags = parseEmvTlvTags(raw);
    const map = {};
    tags.forEach((t) => {
        map[t.tag] = t.value;
    });

    const providedCrc = raw.slice(-4).toUpperCase();
    const bodyWithoutCrc = raw.slice(0, -4);
    const computedCrc = calcCRC16(bodyWithoutCrc);

    return {
        isValidCrc: providedCrc === computedCrc,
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

    const tags = parseEmvTlvTags(raw);
    if (tags.length > 0) {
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
    if (!trimmed.startsWith('/') || trimmed.startsWith('//')) return fallback;
    return trimmed;
}

app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: true, limit: '64kb', parameterLimit: 100 }));
app.use(cookieParser());

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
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

// Koneksi database pool instan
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

// Atomic quota & plan sync (tanpa full document .save() yang berat!)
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

// Atomic increment kuota + non-blocking async log buffer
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

        // Eksekusi semua query MongoDB secara PARALEL (Promise.all) + .lean()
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
            recentTransactions,
            dailyLogs,
            recentLogs,
            planOrders
        };

        // Cache 5 detik untuk mencegah lonjakan query saat dashboard/tab berpindah cepat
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

        res.json({ status: true, transactions, total, page, limit });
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

async function activatePlanOrder(order) {
    const claimed = await PlanOrder.findOneAndUpdate(
        { _id: order._id, status: 'pending' },
        { $set: { status: 'paid', paidAt: new Date() } },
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
        const adminUser = await User.findOne({ email: config.adminEmail }).select('+gopayMerchant.accessToken +gopayMerchant.refreshToken').lean();
        if (!adminUser?.gopayMerchant?.isConnected || !adminUser?.gopayMerchant?.staticQris) {
            return res.status(503).json({ status: false, error_code: 'PAYMENT_UNAVAILABLE', message: `Payment gateway belum siap. Hubungkan GoPay Merchant pada akun admin ${config.adminEmail}.` });
        }
        const orderId = `PLN-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        const uniqueCode = 0;
        const feeAmount = Math.round(planObj.price * 0.007) + 200;
        const totalAmount = planObj.price + feeAmount;
        const expiredAt = new Date(Date.now() + 15 * 60 * 1000);
        const qrisString = convertStaticToDynamicQris(adminUser.gopayMerchant.staticQris, totalAmount);
        const qrDataUrl = await QRCode.toDataURL(qrisString, { width: 420, margin: 2, errorCorrectionLevel: 'M' });
        const order = await PlanOrder.create({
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
        const order = await PlanOrder.findOne({ orderId: String(req.params.orderId), userId: req.user._id });
        if (!order) return res.status(404).json({ status: false, error_code: 'ORDER_NOT_FOUND', message: 'Pesanan tidak ditemukan.' });
        if (order.status === 'pending' && order.expiredAt && order.expiredAt <= new Date()) {
            await PlanOrder.updateOne({ _id: order._id, status: 'pending' }, { $set: { status: 'expired' } });
            order.status = 'expired';
            return res.json({ status: true, message: 'Invoice kedaluwarsa.', order: { orderId: order.orderId, status: order.status } });
        }
        if (order.status === 'pending') {
            const adminUser = await User.findOne({ email: config.adminEmail }).lean();
            if (!adminUser?.gopayMerchant?.isConnected) {
                return res.status(503).json({ status: false, error_code: 'PAYMENT_CHECK_UNAVAILABLE', message: 'Akun merchant admin belum terhubung.' });
            }
            const payment = await checkGopayIncomingPayment(adminUser, {
                totalAmount: order.totalAmount || (order.amount + (order.uniqueCode || 0)), amount: order.totalAmount || order.amount, createdAt: order.createdAt
            });
            if (payment.paid) {
                order.gopayRefId = payment.refId || '';
                await order.save();
                const activated = await activatePlanOrder(order);
                order.status = activated ? 'paid' : (await PlanOrder.findById(order._id).lean()).status;
                if (activated) return res.json({ status: true, message: 'Pembayaran berhasil dan paket telah aktif.', order: { orderId: order.orderId, status: 'paid', plan: order.plan } });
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
        const trx = await Transaction.findOne({
            invoiceId: String(req.params.invoiceId),
            userId: req.user._id
        });
        if (!trx) {
            return res.status(404).json({ status: false, message: 'Transaksi tidak ditemukan.' });
        }

        if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
            trx.status = 'expired';
            await trx.save();
            invalidateUserCache(req.user._id, req.user.apiKey);
            return res.json({ status: true, message: 'Invoice sudah kedaluwarsa.', transaction: trx });
        }

        if (trx.status === 'pending') {
            const check = await checkGopayIncomingPayment(req.user, trx);
            if (check.paid) {
                trx.status = 'paid';
                trx.paidAt = new Date();
                trx.gopayRefId = check.refId || '';
                await trx.save();
                invalidateUserCache(req.user._id, req.user.apiKey);
                triggerMerchantWebhook(req.user, trx);
                return res.json({ status: true, message: 'Pembayaran LUNAS terdeteksi!', transaction: trx });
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

// Background polling efisien: batasi maksimal 5 pending terbaru & cek batch
app.get('/api/dashboard/invoices/poll-background', requireUser, async (req, res) => {
    try {
        const pendingList = await Transaction.find({
            userId: req.user._id,
            status: 'pending'
        })
            .sort({ createdAt: -1 })
            .limit(5);

        if (!pendingList.length) {
            return res.json({ status: true, updates: [] });
        }

        const updates = [];
        const now = Date.now();

        for (const trx of pendingList) {
            if (new Date(trx.expiredAt).getTime() <= now) {
                trx.status = 'expired';
                await trx.save();
                updates.push({ invoiceId: trx.invoiceId, status: 'expired' });
                continue;
            }

            const check = await checkGopayIncomingPayment(req.user, trx);
            if (check.paid) {
                trx.status = 'paid';
                trx.paidAt = new Date();
                trx.gopayRefId = check.refId || '';
                await trx.save();
                updates.push({ invoiceId: trx.invoiceId, status: 'paid' });
                triggerMerchantWebhook(req.user, trx);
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
app.post('/api/profile/qris-image', requireUser, uploadLimiter, imageUpload.single('image'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ status: false, message: 'File gambar QRIS wajib diunggah.' });
        }
        const { data, info } = await sharp(req.file.buffer)
            .ensureAlpha()
            .raw()
            .toBuffer({ resolveWithObject: true });

        const decodedQr = jsQR(new Uint8ClampedArray(data), info.width, info.height);
        if (!decodedQr?.data) {
            return res.status(400).json({ status: false, message: 'Kode QR tidak terbaca dari gambar tersebut.' });
        }

        const qrisString = decodedQr.data.trim();
        const infoQris = decodeQrisPayload(qrisString);
        if (!infoQris.isValidCrc) {
            return res.status(400).json({ status: false, message: 'Checksum CRC16 QRIS tidak valid.' });
        }

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.staticQris': qrisString,
                    'gopayMerchant.merchantName': infoQris.merchantName || req.user.gopayMerchant?.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': infoQris.merchantCity || ''
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({
            status: true,
            qrisString,
            merchantName: infoQris.merchantName,
            merchantCity: infoQris.merchantCity
        });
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
   MERCHANT GOBIZ CONNECTION ROUTES
   ========================================================================= */
app.post('/api/merchant/request-otp', requireUser, async (req, res) => {
    try {
        const { phoneNumber, otpToken } = await gobizRequestOtp(req.body.phoneNumber);
        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.phoneNumber': phoneNumber,
                    'gopayMerchant.otpToken': otpToken
                }
            }
        );
        res.json({ status: true, message: `Kode OTP dikirim ke +${phoneNumber}.` });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/verify-otp', requireUser, async (req, res) => {
    try {
        const staticQris = String(req.body.staticQris || '').trim().replace(/\s+/g, '');
        const decoded = decodeQrisPayload(staticQris);
        if (!decoded.isValidCrc) throw new Error('Checksum CRC16 QRIS statis tidak valid.');

        const freshUser = await User.findById(req.user._id).select('gopayMerchant.otpToken gopayMerchant.phoneNumber').lean();
        const result = await gobizVerifyOtp(freshUser?.gopayMerchant?.otpToken, req.body.otpCode);

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': true,
                    'gopayMerchant.accessToken': result.accessToken,
                    'gopayMerchant.refreshToken': result.refreshToken || '',
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    'gopayMerchant.merchantId': result.merchantId || '',
                    'gopayMerchant.merchantName': result.merchantName || decoded.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': decoded.merchantCity || '',
                    'gopayMerchant.phoneNumber': result.phoneNumber || freshUser?.gopayMerchant?.phoneNumber || '',
                    'gopayMerchant.staticQris': staticQris,
                    'gopayMerchant.otpToken': ''
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({ status: true, message: 'GoPay Merchant berhasil terhubung via OTP!' });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/login-password', requireUser, async (req, res) => {
    try {
        const staticQris = String(req.body.staticQris || '').trim().replace(/\s+/g, '');
        const decoded = decodeQrisPayload(staticQris);
        if (!decoded.isValidCrc) throw new Error('Checksum CRC16 QRIS statis tidak valid.');

        const result = await gobizLoginWithPassword(req.body.email, req.body.password);

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': true,
                    'gopayMerchant.email': String(req.body.email || '').trim(),
                    'gopayMerchant.accessToken': result.accessToken,
                    'gopayMerchant.refreshToken': result.refreshToken || '',
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    'gopayMerchant.merchantId': result.merchantId || '',
                    'gopayMerchant.merchantName': result.merchantName || decoded.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': decoded.merchantCity || '',
                    'gopayMerchant.phoneNumber': result.phoneNumber || '',
                    'gopayMerchant.staticQris': staticQris
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({ status: true, message: 'GoPay Merchant berhasil terhubung!' });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/connect-token', requireUser, async (req, res) => {
    try {
        const staticQris = String(req.body.staticQris || '').trim().replace(/\s+/g, '');
        const decoded = decodeQrisPayload(staticQris);
        if (!decoded.isValidCrc) throw new Error('Checksum CRC16 QRIS statis tidak valid.');

        const result = await gobizConnectWithToken(req.body.accessToken, req.body.refreshToken);

        await User.updateOne(
            { _id: req.user._id },
            {
                $set: {
                    'gopayMerchant.isConnected': true,
                    'gopayMerchant.accessToken': result.accessToken,
                    'gopayMerchant.refreshToken': result.refreshToken || '',
                    'gopayMerchant.tokenUpdatedAt': new Date(),
                    'gopayMerchant.merchantId': result.merchantId || '',
                    'gopayMerchant.merchantName': result.merchantName || decoded.merchantName || 'ARULZXD PAY',
                    'gopayMerchant.merchantCity': decoded.merchantCity || '',
                    'gopayMerchant.phoneNumber': result.phoneNumber || '',
                    'gopayMerchant.staticQris': staticQris
                }
            }
        );
        invalidateUserCache(req.user._id, req.user.apiKey);

        res.json({ status: true, message: 'GoPay Merchant berhasil terhubung menggunakan Token!' });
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
            return sendApiError(res, 400, 'MERCHANT_NOT_CONNECTED', 'Akun GoPay Merchant belum terhubung di Dashboard.');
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
            qris_string: trx.qrisString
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

        const trx = await Transaction.findOne({ invoiceId, userId: user._id });
        if (!trx) {
            return sendApiError(res, 404, 'INVOICE_NOT_FOUND', `Invoice ${invoiceId} tidak ditemukan.`);
        }

        if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
            trx.status = 'expired';
            await trx.save();
            invalidateUserCache(user._id, user.apiKey);
        } else if (trx.status === 'pending') {
            const check = await checkGopayIncomingPayment(user, trx);
            if (check.paid) {
                trx.status = 'paid';
                trx.paidAt = new Date();
                trx.gopayRefId = check.refId || '';
                await trx.save();
                invalidateUserCache(user._id, user.apiKey);
                triggerMerchantWebhook(user, trx);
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
            paid_at: trx.paidAt ? trx.paidAt.toISOString() : null,
            expired_at: trx.expiredAt.toISOString(),
            qris_string: trx.qrisString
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

// Cron endpoint untuk email pengingat 3 hari sebelum paket berakhir.
app.get('/api/cron/plan-reminders', async (req, res) => {
    const secret = String(req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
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

// Business workspace: pemilik paket Business dapat menautkan maksimal lima akun terdaftar.
app.get('/api/business/accounts', requireUser, asyncHandler(async (req, res) => {
    if (req.user.plan !== 'business' || (req.user.planExpiredAt && req.user.planExpiredAt <= new Date())) {
        return res.status(403).json({ status: false, message: 'Fitur multi-akun hanya tersedia pada paket Business aktif.' });
    }
    const owner = await User.findById(req.user._id).populate('linkedAccounts', 'name email plan').lean();
    res.json({ status: true, accounts: owner?.linkedAccounts || [], limit: 5 });
}));
app.post('/api/business/accounts', requireUser, asyncHandler(async (req, res) => {
    if (req.user.plan !== 'business' || (req.user.planExpiredAt && req.user.planExpiredAt <= new Date())) {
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

// Start server saat dijalankan di VPS (Node / PM2)
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
    connectDB()
        .then(() => {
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
