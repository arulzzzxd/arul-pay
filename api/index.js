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
import nodemailer from 'nodemailer';
import os from 'node:os';

import { config, PLANS } from '../lib/config.js';
import { connectDB } from '../lib/db.js';
import { User, PlanOrder, Transaction, ApiLog, ChatSession } from '../lib/models.js';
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
        const [a,b] = ip.split('.').map(Number);
        return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
            (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
            (a === 100 && b >= 64 && b <= 127) || a >= 224 ||
            (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19));
    }
    if (net.isIPv6(ip)) {
        const normalized = ip.toLowerCase();
        // Only globally routable 2000::/3 is allowed; this also blocks mapped IPv4.
        return !(normalized.startsWith('2') || normalized.startsWith('3')) ||
            normalized.startsWith('2001:db8:') || normalized.startsWith('2001:10:');
    }
    return true;
}
async function assertSafeWebhook(raw) {
    const u = new URL(raw);
    if (u.protocol !== 'https:' || u.username || u.password) throw new Error('Webhook wajib menggunakan HTTPS dan tanpa kredensial URL.');
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) throw new Error('Host webhook tidak diizinkan.');
    const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true })).map(x => x.address);
    if (!ips.length || ips.some(isPrivateIp)) throw new Error('Alamat IP webhook tidak diizinkan.');
    return u.toString();
}


const GOOGLE_CLIENT_ID = config.googleClientId || process.env.GOOGLE_CLIENT_ID || '';
const GOOGLE_CLIENT_SECRET = config.googleClientSecret || process.env.GOOGLE_CLIENT_SECRET || '';

/* =========================================================================
   EMVCo QRIS DINAMIS & CRC16-CCITT (IDENTIK & KOMPATIBEL DENGAN index2.js)
   ========================================================================= */
function normalizeQrisString(qrisString) {
    // QR hasil scan/paste kadang membawa spasi, CR/LF, atau BOM dari clipboard.
    // Karakter pemisah dibuang, tetapi data QRIS tidak pernah diubah selain itu.
    return String(qrisString || '').replace(/^\uFEFF/, '').trim().replace(/[\r\n\t\u200B-\u200D\u2060]/g, '');
}

function calcCRC16(str) {
    // CRC-16/CCITT-FALSE: poly=0x1021, init=0xFFFF, xorout=0x0000.
    // Batasi state ke 16-bit pada setiap putaran agar konsisten lintas runtime.
    let crc = 0xFFFF;
    for (let c = 0; c < str.length; c++) {
        const code = str.charCodeAt(c);
        if (code > 0x7F) throw new Error('QRIS mengandung karakter non-ASCII yang tidak valid.');
        crc ^= code << 8;
        for (let i = 0; i < 8; i++) {
            crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
            crc &= 0xFFFF;
        }
    }
    return crc.toString(16).toUpperCase().padStart(4, '0');
}

function parseEmvTlvTags(qrisPayload) {
    const raw = String(qrisPayload || '');
    const tags = [];
    let idx = 0;
    while (idx < raw.length) {
        if (idx + 4 > raw.length) throw new Error(`Struktur TLV QRIS tidak lengkap pada posisi ${idx}.`);
        const tag = raw.slice(idx, idx + 2);
        const lenText = raw.slice(idx + 2, idx + 4);
        if (!/^\d{2}$/.test(tag) || !/^\d{2}$/.test(lenText)) {
            throw new Error(`Header TLV QRIS tidak valid pada posisi ${idx}.`);
        }
        const len = Number(lenText);
        if (idx + 4 + len > raw.length) throw new Error(`Panjang tag ${tag} QRIS tidak sesuai.`);
        const value = raw.slice(idx + 4, idx + 4 + len);
        tags.push({ tag, value });
        idx += 4 + len;
    }
    return tags;
}

function decodeQrisPayload(qrisString) {
    const raw = normalizeQrisString(qrisString);
    if (!raw.startsWith('000201') || raw.length < 24) {
        throw new Error('Format string QRIS tidak valid (harus diawali 000201 dan memiliki CRC).');
    }
    if (raw.slice(-8, -4) !== '6304') {
        throw new Error('Format CRC QRIS tidak valid. QRIS harus diakhiri tag 6304 dan 4 digit checksum.');
    }

    const providedCrc = raw.slice(-4).toUpperCase();
    const bodyWithoutCrc = raw.slice(0, -4);
    const computedCrc = calcCRC16(bodyWithoutCrc);
    const tags = parseEmvTlvTags(raw.slice(0, -8));
    const map = {};
    tags.forEach((t) => { map[t.tag] = t.value; });

    return {
        isValidCrc: providedCrc === computedCrc,
        providedCrc,
        computedCrc,
        normalizedQris: raw,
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
    const raw = normalizeQrisString(staticQris);
    if (!raw.startsWith('000201')) {
        throw new Error('String QRIS statis tidak valid.');
    }
    if (!decodeQrisPayload(raw).isValidCrc) throw new Error('Checksum CRC QRIS statis tidak valid.');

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
            if (item.tag === '54') continue; // Hapus tag 54 lama jika sudah ada

            if (item.tag === '01') {
                rebuilt.push('010212'); // Ubah statis (11) -> dinamis (12)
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

    // Fallback string manipulation identik dengan index2.js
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

app.use(express.json({ limit: '256kb', verify: (req, _res, buffer) => { req.rawBody = Buffer.from(buffer); } }));
app.use(express.urlencoded({ extended: true, limit: '64kb', parameterLimit: 100 }));
app.use(cookieParser());
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false, message: { status: false, message: 'Terlalu banyak percobaan. Coba lagi 15 menit.' } });
const uploadLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false });
app.use('/api/v1', apiLimiter);
app.use('/api/merchant', authLimiter);
app.use(['/api/auth/login', '/api/auth/register', '/api/auth/forgot-password'], authLimiter);
app.use((req, res, next) => {
    if (req.path === '/admin.html') return res.status(404).end();
    return express.static(publicDir)(req, res, next);
});
app.use((req, res, next) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    if (req.path.startsWith('/api/v1/')) return next();
    const origin = req.get('origin');
    if (!origin) return next();
    try {
        if (new URL(origin).host !== req.get('host')) return res.status(403).json({ status: false, message: 'Origin tidak diizinkan.' });
    } catch { return res.status(403).json({ status: false, message: 'Origin tidak valid.' }); }
    next();
});

// Pastikan koneksi database aktif untuk /api dan /auth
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

async function syncUserQuotaAndPlan(user) {
    let dirty = false;

    if (user.plan !== 'free' && user.planExpiredAt && new Date(user.planExpiredAt).getTime() <= Date.now()) {
        user.plan = 'free';
        user.dailyQuotaLimit = PLANS.free.dailyQuota;
        user.planExpiredAt = null;
        dirty = true;
    }

    const today = new Date().toISOString().slice(0, 10);
    if (user.quotaResetDate !== today) {
        user.dailyQuotaUsed = 0;
        user.quotaResetDate = today;
        dirty = true;
    }

    if (dirty) {
        await user.save();
    }
}

async function requireUser(req, res, next) {
    try {
        const token = req.cookies?.axp_session || (req.headers.authorization || '').replace('Bearer ', '');
        if (!token) return res.status(401).json({ status: false, message: 'Sesi tidak valid. Silakan login.' });

        const decoded = jwt.verify(token, config.jwtSecret);
        const user = await User.findById(decoded.uid);
        if (!user) return res.status(401).json({ status: false, message: 'Akun tidak ditemukan.' });

        await syncUserQuotaAndPlan(user);
        req.user = user;
        next();
    } catch {
        res.status(401).json({ status: false, message: 'Sesi kedaluwarsa. Silakan login kembali.' });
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

const isUnlimitedAdmin = (user) => user?.role === 'admin' && String(user?.email || '').toLowerCase() === config.adminEmail;
async function chargeSingleApiQuotaAndLog(user, req, statusCode, startTime) {
    if (isUnlimitedAdmin(user)) {
        await ApiLog.create({ userId:user._id, endpoint:req.originalUrl.split('?')[0], method:req.method,
            statusCode, latencyMs:Math.max(1, Date.now()-startTime), ip:req.ip || '' }).catch(()=>{});
        return true;
    }
    const quotaUpdate = await User.findOneAndUpdate(
        { _id: user._id, dailyQuotaUsed: { $lt: user.dailyQuotaLimit } },
        { $inc: { dailyQuotaUsed: 1 } },
        { new: true }
    );
    if (!quotaUpdate) return false;
    user.dailyQuotaUsed = quotaUpdate.dailyQuotaUsed;
    await ApiLog.create({
        userId: user._id,
        endpoint: req.originalUrl.split('?')[0],
        method: req.method,
        statusCode,
        latencyMs: Math.max(1, Date.now() - startTime),
        ip: req.ip || ''
    }).catch(() => {});
    return true;
}

async function requireApiKey(req, res, next) {
    const startTime = Date.now();
    req.apiStartTime = startTime;
    const apiKey = req.headers['x-api-key'];
    if (!apiKey || !String(apiKey).trim()) {
        return sendApiError(
            res,
            401,
            'MISSING_API_KEY',
            'Header X-API-Key wajib disertakan pada setiap permintaan API ArulzXD Pay.',
            { hint: 'Sertakan header X-API-Key: axp_live_xxx dari Dashboard Anda.' }
        );
    }

    const user = await User.findOne({ apiKey: String(apiKey).trim() });
    if (!user) {
        return sendApiError(
            res,
            401,
            'INVALID_API_KEY',
            'API Key ArulzXD Pay tidak valid atau sudah di-reset. Silakan periksa kembali API Key di Dashboard Anda.',
            { hint: 'Pastikan format API Key diawali axp_live_ tanpa spasi tambahan.' }
        );
    }

    await syncUserQuotaAndPlan(user);
    req.merchantUser = user;

    const cleanPath = req.originalUrl.split('?')[0];
    const isInvoiceStatusRoute = req.method === 'GET' && (
        cleanPath.startsWith('/api/v1/qris/invoice/') ||
        cleanPath.startsWith('/api/v1/qris/status/')
    );

    const isCreateRoute = req.method === 'POST' && cleanPath === '/api/v1/qris/create';
    const isInvoiceCancelRoute = req.method === 'POST' && cleanPath.startsWith('/api/v1/qris/invoice/') && cleanPath.endsWith('/cancel');

    // Kedua endpoint ini melakukan charge di handler setelah transaksi valid dibuat/
    // ditemukan. Status memakai marker idempotensi per invoice.
    if (isInvoiceStatusRoute || isInvoiceCancelRoute) {
        // Handler memutuskan berdasarkan marker invoice. Invoice yang sudah pernah
        // ditagih tetap boleh dicek walaupun kuota harian akun telah habis.
        return next();
    }
    if (isCreateRoute) {
        if (!isUnlimitedAdmin(user) && user.dailyQuotaUsed >= user.dailyQuotaLimit) {
            return sendApiError(res, 429, 'QUOTA_EXCEEDED',
                `Kuota API harian ArulzXD Pay Anda (${user.dailyQuotaLimit} request/hari) telah habis.`,
                { quota: { used: user.dailyQuotaUsed, limit: user.dailyQuotaLimit, plan: user.plan }, upgrade_url: '/plans' });
        }
        req.deferApiQuotaCharge = true;
        return next();
    }

    if (!isUnlimitedAdmin(user) && user.dailyQuotaUsed >= user.dailyQuotaLimit) {
        return sendApiError(
            res,
            429,
            'QUOTA_EXCEEDED',
            `Kuota API harian ArulzXD Pay Anda (${user.dailyQuotaLimit} request/hari) telah habis. Silakan upgrade ke paket PRO atau BIZ untuk menambah kuota.`,
            {
                quota: {
                    used: user.dailyQuotaUsed,
                    limit: user.dailyQuotaLimit,
                    plan: user.plan,
                    reset_info: 'Reset otomatis setiap pukul 00:00 UTC'
                },
                upgrade_url: '/plans'
            }
        );
    }

    const charged = await chargeSingleApiQuotaAndLog(user, req, 200, startTime);
    if (!charged) {
        return sendApiError(
            res,
            429,
            'QUOTA_EXCEEDED',
            `Kuota API harian ArulzXD Pay Anda (${user.dailyQuotaLimit} request/hari) telah habis.`,
            {
                quota: {
                    used: user.dailyQuotaUsed,
                    limit: user.dailyQuotaLimit,
                    plan: user.plan
                },
                upgrade_url: '/plans'
            }
        );
    }

    next();
}

async function dispatchMerchantWebhook(user, trx) {
    if (!user.webhookUrl || trx.webhookSent) return;
    const payload = {
        event: 'payment.paid',
        invoice_id: trx.invoiceId,
        reference_id: trx.referenceId,
        amount: trx.amount,
        unique_code: trx.uniqueCode,
        fee_amount: trx.feeAmount || 0,
        total_amount: trx.totalAmount,
        status: 'paid',
        gopay_trx_id: trx.gopayTrxId,
        customer_name: trx.customerName,
        paid_at: trx.paidAt
    };

    const rawBody = JSON.stringify(payload);
    const signature = crypto
        .createHmac('sha256', user.webhookSecret)
        .update(rawBody)
        .digest('hex');

    try {
        const safeWebhookUrl = await assertSafeWebhook(user.webhookUrl);
        const resp = await fetch(safeWebhookUrl, {
            method: 'POST',
            redirect: 'manual',
            signal: AbortSignal.timeout(5000),
            headers: {
                'Content-Type': 'application/json',
                'X-ArulzXD-Signature': signature,
                'X-ArulzXD-Event': 'payment.paid'
            },
            body: rawBody
        });
        trx.webhookSent = resp.ok;
        trx.webhookLastStatus = resp.status;
        await trx.save();
    } catch {
        trx.webhookLastStatus = 500;
        await trx.save();
    }
}

async function verifySingleTransaction(user, trx) {
    if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
        trx.status = 'expired';
        await trx.save();
        if (trx.referenceId?.startsWith('PLAN-')) {
            await PlanOrder.updateOne({orderId:trx.referenceId.replace(/^PLAN-/,''),status:'pending'},{$set:{status:'expired'}});
        }
        return trx;
    }

    if (trx.status === 'pending') {
        const matchResult = await checkGopayIncomingPayment(user, trx.totalAmount, trx.createdAt);
        if (matchResult.matched) {
            trx.status = 'paid';
            trx.gopayTrxId = matchResult.gopayTrxId;
            trx.customerName = matchResult.customerName;
            trx.paidAt = matchResult.paidAt;
            await trx.save();

            // Jika transaksi ini untuk pembelian paket plan otomatis, langsung aktifkan paketnya!
            if (trx.referenceId && trx.referenceId.startsWith('PLAN-')) {
                const orderId = trx.referenceId.replace(/^PLAN-/, '');
                await executePlanActivation(orderId, 'QRIS Otomatis').catch(() => {});
            }

            await dispatchMerchantWebhook(user, trx);
        }
    }
    return trx;
}


/* =========================================================================
   LIVE CHAT CUSTOMER SERVICE
   ========================================================================= */
async function requireAdmin(req, res, next) {
    await requireUser(req, res, async (err) => {
        if (err) return next(err);
        if (req.user?.role !== 'admin') return res.status(403).json({ status: false, message: 'Akses admin diperlukan.' });
        next();
    });
}
function chatPublic(session) {
    return { id: session._id, userName: session.userName, userEmail: session.userEmail,
        status: session.status, lastMessageAt: session.lastMessageAt, unreadAdmin: session.unreadAdmin,
        unreadUser: session.unreadUser, messages: session.messages };
}
async function saveChatMessage(user, role, text, imageUrl = '') {
    const cleanText = String(text || '').trim();
    if (!cleanText && !imageUrl) throw new Error('Pesan teks atau foto wajib diisi.');
    if (cleanText.length > 4000) throw new Error('Pesan maksimal 4.000 karakter.');
    let session = await ChatSession.findOne({ userId: user._id });
    if (!session) session = new ChatSession({ userId: user._id, userName: user.name, userEmail: user.email });
    session.userName = user.name; session.userEmail = user.email;
    session.messages.push({ senderRole: role, text: cleanText, imageUrl });
    session.lastMessageAt = new Date();
    if (role === 'user') session.unreadAdmin += 1;
    else session.unreadUser += 1;
    session.status = 'open';
    await session.save();
    return session;
}
async function compressedChatImage(req) {
    if (!req.file) return '';
    const output = await sharp(req.file.buffer).rotate().resize({ width: 1280, height: 1280, fit: 'inside', withoutEnlargement: true })
        .jpeg({ quality: 76, mozjpeg: true }).toBuffer();
    if (output.length > 900 * 1024) throw new Error('Foto terlalu besar setelah kompresi.');
    return `data:image/jpeg;base64,${output.toString('base64')}`;
}
app.get('/api/chat', requireUser, async (req, res) => {
    const session = await ChatSession.findOne({ userId: req.user._id });
    if (!session) return res.json({ status: true, session: null, messages: [] });
    session.unreadUser = 0; await session.save();
    res.json({ status: true, session: chatPublic(session), messages: session.messages });
});
app.post('/api/chat/messages', requireUser, uploadLimiter, imageUpload.single('image'), async (req, res) => {
    try {
        const imageUrl = await compressedChatImage(req);
        const session = await saveChatMessage(req.user, 'user', req.body.text, imageUrl);
        res.json({ status: true, session: chatPublic(session) });
    } catch (err) { res.status(400).json({ status: false, message: err.message }); }
});
app.get('/api/admin/chat/sessions', requireAdmin, async (_req, res) => {
    const sessions = await ChatSession.find({}).sort({ lastMessageAt: -1 }).select('-messages').lean();
    res.json({ status: true, sessions });
});
app.get('/api/admin/chat/:userId', requireAdmin, async (req, res) => {
    const session = await ChatSession.findOne({ userId: req.params.userId });
    if (!session) return res.status(404).json({ status: false, message: 'Percakapan tidak ditemukan.' });
    session.unreadAdmin = 0; await session.save();
    res.json({ status: true, session: chatPublic(session) });
});
app.post('/api/admin/chat/:userId/messages', requireAdmin, uploadLimiter, imageUpload.single('image'), async (req, res) => {
    try {
        const user = await User.findById(req.params.userId);
        if (!user) return res.status(404).json({ status: false, message: 'User tidak ditemukan.' });
        const imageUrl = await compressedChatImage(req);
        const session = await saveChatMessage(user, 'admin', req.body.text, imageUrl);
        res.json({ status: true, session: chatPublic(session) });
    } catch (err) { res.status(400).json({ status: false, message: err.message }); }
});
app.get('/admin', requireAdmin, (_req, res) => res.sendFile(path.join(publicDir, 'admin.html')));

/* =========================================================================
   1. AUTH ROUTES, OTP 6-DIGIT AURORA EMAIL, COOLDOWN 1 MENIT & ANTI-SPAM
   ========================================================================= */
const otpChallengeStore = new Map();
const otpSpamTracker = new Map();

const OTP_RESEND_COOLDOWN_MS = 60 * 1000; // Jeda kirim ulang 1 menit (60 detik)
const OTP_EXPIRY_MS = 10 * 60 * 1000; // Kode berlaku 10 menit
const OTP_MAX_ATTEMPTS = 5; // Maksimal salah input kode OTP sebelum dikunci
const SPAM_WINDOW_MS = 15 * 60 * 1000; // Jendela deteksi spam 15 menit
const SPAM_MAX_REQUESTS = 5; // Maksimal 5x permintaan OTP per 15 menit
const SPAM_BLOCK_MS = 30 * 60 * 1000; // Blokir spam selama 30 menit

function escapeHtmlEmail(str) {
    return String(str || '').replace(/[&<>"']/g, (c) => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[c]));
}

function getClientIp(req) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    return fwd || req.ip || 'unknown';
}

function checkAndRecordOtpSpam(email, ip, purpose) {
    const now = Date.now();
    const keys = [`email:${purpose}:${email}`, `ip:${ip}`];

    for (const key of keys) {
        const entry = otpSpamTracker.get(key);
        if (entry?.blockedUntil && entry.blockedUntil > now) {
            const waitMinutes = Math.ceil((entry.blockedUntil - now) / 60000);
            throw Object.assign(
                new Error(`Aktivitas spam terdeteksi. Permintaan OTP diblokir sementara selama ${waitMinutes} menit.`),
                { statusCode: 429, isSpam: true }
            );
        }
    }

    const challengeKey = `${purpose}:${email}`;
    const existingChallenge = otpChallengeStore.get(challengeKey);
    if (existingChallenge && existingChallenge.resendAvailableAt > now) {
        const retryAfter = Math.ceil((existingChallenge.resendAvailableAt - now) / 1000);
        throw Object.assign(
            new Error(`Tunggu ${retryAfter} detik sebelum meminta kode OTP baru.`),
            { statusCode: 429, retryAfter }
        );
    }

    for (const key of keys) {
        const entry = otpSpamTracker.get(key) || { timestamps: [], blockedUntil: 0 };
        entry.timestamps = entry.timestamps.filter((ts) => now - ts < SPAM_WINDOW_MS);
        entry.timestamps.push(now);

        const limit = key.startsWith('ip:') ? SPAM_MAX_REQUESTS * 2 : SPAM_MAX_REQUESTS;
        if (entry.timestamps.length > limit) {
            entry.blockedUntil = now + SPAM_BLOCK_MS;
            otpSpamTracker.set(key, entry);
            throw Object.assign(
                new Error('Terlalu banyak permintaan kode OTP beruntun (terdeteksi spam). Coba lagi dalam 30 menit.'),
                { statusCode: 429, isSpam: true }
            );
        }
        otpSpamTracker.set(key, entry);
    }
}

function buildAuroraOtpEmailHtml({ recipientName, otpCode, purposeLabel, headline, description }) {
    const safeName = escapeHtmlEmail(recipientName || 'Merchant');
    const digits = String(otpCode).split('');

    const digitBoxes = digits.map((d) => `
        <td style="padding:0 4px;">
            <div style="width:44px;height:54px;line-height:54px;text-align:center;font-family:'JetBrains Mono',Consolas,monospace;font-size:26px;font-weight:900;color:#14223f;background:linear-gradient(145deg,#ffffff,#eef6ff);border:1.5px solid #93b4e8;border-radius:14px;box-shadow:0 6px 16px rgba(46,73,119,0.10);">
                ${escapeHtmlEmail(d)}
            </div>
        </td>
    `).join('');

    return `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Kode Verifikasi OTP — ArulzXD Pay</title>
</head>
<body style="margin:0;padding:24px 12px;background:linear-gradient(135deg,#eaf6ff 0%,#f3efff 48%,#e8fbf7 100%);font-family:'Plus Jakarta Sans',Arial,Helvetica,sans-serif;color:#192f50;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;">
    <tr>
      <td style="background:linear-gradient(145deg,rgba(255,255,255,0.97),rgba(240,247,255,0.95));border:1px solid #c7d9f2;border-radius:26px;padding:30px 26px;box-shadow:0 18px 46px rgba(37,64,108,0.12);">
        
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin-bottom:22px;">
          <tr>
            <td>
              <span style="display:inline-block;width:36px;height:36px;line-height:36px;text-align:center;border-radius:11px;background:linear-gradient(135deg,#7165e9,#3bbdce);color:#ffffff;font-weight:900;font-size:18px;vertical-align:middle;">A</span>
              <span style="font-size:18px;font-weight:900;color:#162541;vertical-align:middle;margin-left:8px;">ArulzXD <span style="color:#238f9e;">Pay</span></span>
            </td>
            <td align="right">
              <span style="display:inline-block;padding:6px 12px;border-radius:999px;background:linear-gradient(100deg,#e9f1ff,#e6faf6);border:1px solid #bfd7f4;color:#2c568c;font-size:10px;font-weight:800;letter-spacing:0.08em;text-transform:uppercase;">
                ${escapeHtmlEmail(purposeLabel)}
              </span>
            </td>
          </tr>
        </table>

        <div style="height:4px;border-radius:99px;background:linear-gradient(90deg,#4eb7ff,#a97eff,#4bdab9);margin-bottom:22px;"></div>

        <h1 style="margin:0 0 10px;font-size:22px;line-height:1.3;font-weight:900;color:#152746;">
          ${escapeHtmlEmail(headline)}
        </h1>

        <p style="margin:0 0 18px;font-size:14px;line-height:1.65;color:#405671;">
          Halo <strong>${safeName}</strong>, ${escapeHtmlEmail(description)}
        </p>

        <div style="margin:22px 0;padding:20px 12px;border-radius:20px;background:linear-gradient(135deg,#eef6ff 0%,#f5f0ff 50%,#eafbf7 100%);border:1px solid #c9dcf5;text-align:center;">
          <div style="font-size:11px;font-weight:800;letter-spacing:0.12em;text-transform:uppercase;color:#536b8c;margin-bottom:12px;">
            KODE VERIFIKASI 6 DIGIT
          </div>
          <table role="presentation" cellspacing="0" cellpadding="0" style="margin:0 auto;">
            <tr>${digitBoxes}</tr>
          </table>
          <div style="margin-top:12px;font-size:12px;font-weight:700;color:#087653;">
            Berlaku selama 10 menit · Jangan bagikan kode ini kepada siapa pun
          </div>
        </div>

        <div style="padding:13px 15px;border-radius:14px;background:#f4f8ff;border:1px solid #d7e5f8;font-size:12px;line-height:1.6;color:#5c708b;">
          Jika Anda tidak merasa melakukan permintaan ini, abaikan email ini. Akun ArulzXD Pay Anda tetap aman dan tidak mengalami perubahan.
        </div>

        <p style="margin:22px 0 0;padding-top:16px;border-top:1px solid #e1ebf7;font-size:11px;color:#788aa2;text-align:center;">
          © ${new Date().getFullYear()} ArulzXD Pay · Automated QRIS Payment Gateway
        </p>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

async function sendAuroraOtpEmail({ to, recipientName, otpCode, purpose }) {
    if (!config.smtpHost || !config.smtpUser || !config.smtpPass) {
        throw new Error('Layanan pengiriman email OTP (SMTP) belum dikonfigurasi di server.');
    }

    const metaMap = {
        register: {
            subject: `[${otpCode}] Kode Verifikasi Pendaftaran ArulzXD Pay`,
            purposeLabel: 'PENDAFTARAN AKUN',
            headline: 'Verifikasi Email Pendaftaran Anda',
            description: 'masukkan kode OTP 6 digit di bawah ini untuk menyelesaikan pembuatan akun merchant ArulzXD Pay Anda.'
        },
        login: {
            subject: `[${otpCode}] Kode OTP Masuk Akun ArulzXD Pay`,
            purposeLabel: 'VERIFIKASI LOGIN',
            headline: 'Konfirmasi Masuk ke Workspace',
            description: 'kami mendeteksi percobaan masuk ke akun Anda. Masukkan kode OTP 6 digit di bawah ini untuk melanjutkan.'
        },
        reset: {
            subject: `[${otpCode}] Kode OTP Reset Password ArulzXD Pay`,
            purposeLabel: 'LUPA PASSWORD',
            headline: 'Reset Password Akun Anda',
            description: 'gunakan kode OTP 6 digit berikut untuk mengatur ulang password akun ArulzXD Pay Anda.'
        }
    };

    const meta = metaMap[purpose] || metaMap.login;
    const transporter = nodemailer.createTransport({
        host: config.smtpHost,
        port: config.smtpPort,
        secure: config.smtpPort === 465,
        auth: {
            user: config.smtpUser,
            pass: config.smtpPass
        }
    });

    await transporter.sendMail({
        from: config.smtpFrom,
        to,
        subject: meta.subject,
        text: `Halo ${recipientName || 'Merchant'}, kode OTP 6 digit ArulzXD Pay Anda adalah: ${otpCode}. Berlaku selama 10 menit.`,
        html: buildAuroraOtpEmailHtml({
            recipientName,
            otpCode,
            purposeLabel: meta.purposeLabel,
            headline: meta.headline,
            description: meta.description
        })
    });
}

function issueOtpChallenge({ email, purpose, payload = {} }) {
    const otpCode = String(crypto.randomInt(100000, 1000000));
    const now = Date.now();
    const challengeKey = `${purpose}:${email}`;

    otpChallengeStore.set(challengeKey, {
        otpCode,
        payload,
        attempts: 0,
        expiresAt: now + OTP_EXPIRY_MS,
        resendAvailableAt: now + OTP_RESEND_COOLDOWN_MS
    });

    return otpCode;
}

function consumeOtpChallenge({ email, purpose, otpCode }) {
    const challengeKey = `${purpose}:${email}`;
    const record = otpChallengeStore.get(challengeKey);
    const now = Date.now();

    if (!record) {
        throw Object.assign(new Error('Sesi OTP tidak ditemukan atau sudah digunakan. Silakan kirim ulang kode OTP.'), { statusCode: 400 });
    }
    if (record.expiresAt <= now) {
        otpChallengeStore.delete(challengeKey);
        throw Object.assign(new Error('Kode OTP telah kedaluwarsa (lebih dari 10 menit). Silakan kirim ulang kode baru.'), { statusCode: 400 });
    }
    if (record.attempts >= OTP_MAX_ATTEMPTS) {
        otpChallengeStore.delete(challengeKey);
        otpSpamTracker.set(`email:${purpose}:${email}`, {
            timestamps: [],
            blockedUntil: now + SPAM_BLOCK_MS
        });
        throw Object.assign(
            new Error('Terlalu banyak percobaan kode OTP salah (spam terdeteksi). Akun dikunci sementara 30 menit.'),
            { statusCode: 429, isSpam: true }
        );
    }

    const cleanCode = String(otpCode || '').replace(/\D/g, '');
    if (cleanCode.length !== 6 || cleanCode !== record.otpCode) {
        record.attempts += 1;
        const sisa = Math.max(0, OTP_MAX_ATTEMPTS - record.attempts);
        if (sisa === 0) {
            otpChallengeStore.delete(challengeKey);
            otpSpamTracker.set(`email:${purpose}:${email}`, {
                timestamps: [],
                blockedUntil: now + SPAM_BLOCK_MS
            });
            throw Object.assign(
                new Error('Terlalu banyak percobaan kode OTP salah. Akses OTP diblokir 30 menit.'),
                { statusCode: 429, isSpam: true }
            );
        }
        throw Object.assign(new Error(`Kode OTP 6 digit salah. Sisa percobaan: ${sisa}x.`), { statusCode: 400 });
    }

    otpChallengeStore.delete(challengeKey);
    return record.payload;
}

app.get('/api/auth/me', async (req, res) => {
    try {
        const token = req.cookies?.axp_session || (req.headers.authorization || '').replace('Bearer ', '');
        if (!token) return res.json({ status: true, authenticated: false });

        const decoded = jwt.verify(token, config.jwtSecret);
        const user = await User.findById(decoded.uid);
        if (!user) return res.json({ status: true, authenticated: false });

        await syncUserQuotaAndPlan(user);
        return res.json({
            status: true,
            authenticated: true,
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                avatar: user.avatar,
                role: user.role,
                plan: user.plan,
                planInfo: PLANS[user.plan],
                planExpiredAt: user.planExpiredAt,
                dailyQuotaLimit: user.dailyQuotaLimit,
                dailyQuotaUsed: user.dailyQuotaUsed
            }
        });
    } catch {
        return res.json({ status: true, authenticated: false });
    }
});

app.get('/api/auth/config', (req, res) => {
    res.json({
        status: true,
        googleEnabled: Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET)
    });
});

// 1A. REGISTER — KIRIM OTP 6 DIGIT KE EMAIL
app.post('/api/auth/register/request-otp', async (req, res) => {
    try {
        const name = String(req.body.name || '').trim();
        const email = String(req.body.email || '').toLowerCase().trim();
        const password = String(req.body.password || '');

        if (name.length < 2 || !email || !email.includes('@') || password.length < 6) {
            return res.status(400).json({
                status: false,
                message: 'Nama merchant, email valid, dan password minimal 6 karakter wajib diisi.'
            });
        }

        const exists = await User.findOne({ email });
        if (exists) {
            return res.status(400).json({ status: false, message: 'Email sudah terdaftar. Silakan masuk akun.' });
        }

        checkAndRecordOtpSpam(email, getClientIp(req), 'register');

        const passwordHash = await bcrypt.hash(password, 10);
        const otpCode = issueOtpChallenge({
            email,
            purpose: 'register',
            payload: { name, email, passwordHash }
        });

        await sendAuroraOtpEmail({
            to: email,
            recipientName: name,
            otpCode,
            purpose: 'register'
        });

        return res.json({
            status: true,
            cooldownSeconds: 60,
            message: `Kode OTP 6 digit telah dikirim ke ${email}.`
        });
    } catch (err) {
        return res.status(err.statusCode || 500).json({
            status: false,
            retryAfter: err.retryAfter || 0,
            isSpam: Boolean(err.isSpam),
            message: err.message
        });
    }
});

// 1B. REGISTER — VERIFIKASI OTP & BUAT AKUN
app.post('/api/auth/register/verify-otp', async (req, res) => {
    try {
        const email = String(req.body.email || '').toLowerCase().trim();
        const otpCode = String(req.body.otpCode || '').trim();

        const regData = consumeOtpChallenge({ email, purpose: 'register', otpCode });
        const exists = await User.findOne({ email: regData.email });
        if (exists) {
            return res.status(400).json({ status: false, message: 'Email sudah terdaftar.' });
        }

        const totalUsers = await User.countDocuments();
        const user = await User.create({
            name: regData.name,
            email: regData.email,
            passwordHash: regData.passwordHash,
            role: totalUsers === 0 ? 'admin' : 'user'
        });

        setAuthCookie(res, user._id);
        return res.json({ status: true, message: 'Verifikasi berhasil! Akun telah aktif.' });
    } catch (err) {
        return res.status(err.statusCode || 400).json({
            status: false,
            isSpam: Boolean(err.isSpam),
            message: err.message
        });
    }
});

// 2A. LOGIN — CEK PASSWORD & KIRIM OTP 6 DIGIT KE EMAIL
app.post('/api/auth/login/request-otp', async (req, res) => {
    try {
        const email = String(req.body.email || '').toLowerCase().trim();
        const password = String(req.body.password || '');

        const user = await User.findOne({ email });
        if (!user || !user.passwordHash) {
            return res.status(401).json({ status: false, message: 'Email atau password salah.' });
        }

        const valid = await bcrypt.compare(password, user.passwordHash);
        if (!valid) {
            return res.status(401).json({ status: false, message: 'Email atau password salah.' });
        }

        checkAndRecordOtpSpam(email, getClientIp(req), 'login');

        const otpCode = issueOtpChallenge({
            email,
            purpose: 'login',
            payload: { userId: String(user._id) }
        });

        await sendAuroraOtpEmail({
            to: email,
            recipientName: user.name,
            otpCode,
            purpose: 'login'
        });

        return res.json({
            status: true,
            cooldownSeconds: 60,
            message: `Kode OTP 6 digit telah dikirim ke ${email}.`
        });
    } catch (err) {
        return res.status(err.statusCode || 500).json({
            status: false,
            retryAfter: err.retryAfter || 0,
            isSpam: Boolean(err.isSpam),
            message: err.message
        });
    }
});

// 2B. LOGIN — VERIFIKASI OTP & BUAT SESI
app.post('/api/auth/login/verify-otp', async (req, res) => {
    try {
        const email = String(req.body.email || '').toLowerCase().trim();
        const otpCode = String(req.body.otpCode || '').trim();

        const loginData = consumeOtpChallenge({ email, purpose: 'login', otpCode });
        const user = await User.findById(loginData.userId);
        if (!user) {
            return res.status(404).json({ status: false, message: 'Akun tidak ditemukan.' });
        }

        setAuthCookie(res, user._id);
        return res.json({ status: true, message: 'Verifikasi OTP berhasil! Mengalihkan...' });
    } catch (err) {
        return res.status(err.statusCode || 400).json({
            status: false,
            isSpam: Boolean(err.isSpam),
            message: err.message
        });
    }
});

// 3A. LUPA PASSWORD — KIRIM OTP 6 DIGIT KE EMAIL
app.post('/api/auth/forgot-password/request-otp', async (req, res) => {
    try {
        const email = String(req.body.email || '').toLowerCase().trim();
        if (!email || !email.includes('@')) {
            return res.status(400).json({ status: false, message: 'Masukkan alamat email yang valid.' });
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(404).json({ status: false, message: 'Email tidak terdaftar pada sistem ArulzXD Pay.' });
        }

        checkAndRecordOtpSpam(email, getClientIp(req), 'reset');

        const otpCode = issueOtpChallenge({
            email,
            purpose: 'reset',
            payload: { userId: String(user._id) }
        });

        await sendAuroraOtpEmail({
            to: email,
            recipientName: user.name,
            otpCode,
            purpose: 'reset'
        });

        return res.json({
            status: true,
            cooldownSeconds: 60,
            message: `Kode OTP reset password 6 digit dikirim ke ${email}.`
        });
    } catch (err) {
        return res.status(err.statusCode || 500).json({
            status: false,
            retryAfter: err.retryAfter || 0,
            isSpam: Boolean(err.isSpam),
            message: err.message
        });
    }
});

// 3B. LUPA PASSWORD — VERIFIKASI OTP & SIMPAN PASSWORD BARU
app.post('/api/auth/forgot-password/verify-otp', async (req, res) => {
    try {
        const email = String(req.body.email || '').toLowerCase().trim();
        const otpCode = String(req.body.otpCode || '').trim();
        const newPassword = String(req.body.newPassword || '');

        if (newPassword.length < 6) {
            return res.status(400).json({ status: false, message: 'Password baru minimal 6 karakter.' });
        }

        const resetData = consumeOtpChallenge({ email, purpose: 'reset', otpCode });
        const user = await User.findById(resetData.userId);
        if (!user) {
            return res.status(404).json({ status: false, message: 'Akun tidak ditemukan.' });
        }

        user.passwordHash = await bcrypt.hash(newPassword, 10);
        await user.save();

        setAuthCookie(res, user._id);
        return res.json({ status: true, message: 'Password berhasil diperbarui dan Anda telah masuk!' });
    } catch (err) {
        return res.status(err.statusCode || 400).json({
            status: false,
            isSpam: Boolean(err.isSpam),
            message: err.message
        });
    }
});

app.post('/api/auth/register', (_req, res) => {
    return res.status(400).json({ status: false, message: 'Verifikasi OTP email wajib dilakukan saat pendaftaran.' });
});

app.post('/api/auth/login', (_req, res) => {
    return res.status(400).json({ status: false, message: 'Verifikasi OTP email wajib dilakukan saat masuk akun.' });
});

app.get('/auth/google', (req, res) => {
    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
        return res.redirect('/login?error=' + encodeURIComponent('GOOGLE_CLIENT_ID atau GOOGLE_CLIENT_SECRET belum dikonfigurasi di server.'));
    }

    const returnTo = sanitizeReturnTo(req.query.returnTo, '');
    const isSecure = Boolean(config.isProd || process.env.VERCEL || process.env.NODE_ENV === 'production');

    if (returnTo) {
        res.cookie('oauth_return_to', returnTo, {
            maxAge: 10 * 60 * 1000,
            httpOnly: true,
            secure: isSecure,
            sameSite: 'lax'
        });
    }

    const state = returnTo ? JSON.stringify({ returnTo }) : '';
    const callbackUrl = getGoogleCallbackUrl(req);
    const params = new URLSearchParams({
        client_id: GOOGLE_CLIENT_ID,
        redirect_uri: callbackUrl,
        response_type: 'code',
        scope: 'profile email'
    });
    if (state) params.set('state', state);

    return res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

app.get('/auth/google/callback', async (req, res) => {
    const { code, state } = req.query;
    let returnTo = sanitizeReturnTo(req.cookies?.oauth_return_to, '/dashboard');
    res.clearCookie('oauth_return_to');

    if (state) {
        try {
            const parsedState = JSON.parse(decodeURIComponent(state));
            if (parsedState.returnTo) returnTo = sanitizeReturnTo(parsedState.returnTo, returnTo);
        } catch {}
    }

    if (!code) {
        return res.redirect('/login?error=' + encodeURIComponent('Autentikasi Google gagal: kode otorisasi tidak ditemukan.'));
    }

    try {
        const callbackUrl = getGoogleCallbackUrl(req);
        const tokenParams = new URLSearchParams({
            client_id: GOOGLE_CLIENT_ID,
            client_secret: GOOGLE_CLIENT_SECRET,
            code: String(code),
            grant_type: 'authorization_code',
            redirect_uri: callbackUrl
        });

        const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: tokenParams.toString()
        });
        const tokenData = await tokenResponse.json();

        if (!tokenResponse.ok || !tokenData.access_token) {
            throw new Error(tokenData.error_description || tokenData.error || 'Gagal mendapatkan access token Google.');
        }

        const userResponse = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
            headers: { Authorization: `Bearer ${tokenData.access_token}` }
        });
        const userData = await userResponse.json();

        if (!userResponse.ok || !userData.email) {
            throw new Error('Gagal mengambil profil akun Google.');
        }

        const email = userData.email.toLowerCase().trim();
        const displayName = (userData.name || email.split('@')[0]).trim();

        let user = await User.findOne({ email });
        if (!user) {
            const totalUsers = await User.countDocuments();
            user = await User.create({
                name: displayName,
                email,
                googleId: String(userData.id),
                avatar: userData.picture || '',
                role: totalUsers === 0 ? 'admin' : 'user'
            });
        } else {
            let dirty = false;
            if (!user.googleId) {
                user.googleId = String(userData.id);
                dirty = true;
            }
            if (userData.picture && user.avatar !== userData.picture) {
                user.avatar = userData.picture;
                dirty = true;
            }
            if (dirty) await user.save();
        }

        setAuthCookie(res, user._id);
        return res.redirect(returnTo);
    } catch (err) {
        console.error('Google Auth Callback Error:', err.message);
        return res.redirect('/login?error=' + encodeURIComponent('Login Google gagal: ' + err.message));
    }
});

app.post('/api/auth/logout', (req, res) => {
    res.clearCookie('axp_session');
    res.json({ status: true });
});

/* =========================================================================
   2. PLAN CATALOG & PEMBELIAN OTOMATIS MELALUI QRIS
   ========================================================================= */
app.get('/api/plans', (req, res) => {
    res.json({
        status: true,
        contacts: {
            whatsapp: config.adminWhatsapp,
            telegram: config.adminTelegram
        },
        plans: PLANS
    });
});

app.post('/api/plans/order', requireUser, async (req, res) => {
    try {
        const plan = String(req.body.plan || '').toLowerCase();
        if (!PLANS[plan] || plan === 'free') return res.status(400).json({status:false,message:'Pilih paket berbayar yang valid.'});
        const selectedPlan = PLANS[plan];
        let order = await PlanOrder.findOne({userId:req.user._id, plan, status:'pending'}).sort({createdAt:-1});
        if (!order) {
            order = await PlanOrder.create({
                orderId:'PLN-'+Date.now()+'-'+crypto.randomBytes(3).toString('hex').toUpperCase(),
                userId:req.user._id, userEmail:req.user.email, userName:req.user.name,
                plan, planName:selectedPlan.name, amount:selectedPlan.price,
                dailyQuota:selectedPlan.dailyQuota, durationDays:selectedPlan.durationDays,
                paymentChannel:'qris', status:'pending'
            });
        }
        const adminMerchant = await User.findOne({
            email:config.adminEmail, role:'admin',
            'gopayMerchant.isConnected':true, 'gopayMerchant.staticQris':{$ne:''}
        });
        if (!adminMerchant) return res.status(503).json({status:false,error_code:'ADMIN_PAYMENT_NOT_READY',
            message:'Payment gateway admin belum siap. Admin perlu menghubungkan GoPay Merchant dan menyimpan QRIS statis.'});
        let payment = await Transaction.findOne({userId:adminMerchant._id, referenceId:'PLAN-'+order.orderId, status:'pending', expiredAt:{$gt:new Date()}});
        if (!payment) {
            const uniqueCode = Math.floor(Math.random()*89)+11;
            const totalAmount = selectedPlan.price + uniqueCode;
            const qrisString = convertStaticToDynamicQris(adminMerchant.gopayMerchant.staticQris,totalAmount);
            payment = await Transaction.create({
                invoiceId:'INV-'+Date.now()+'-'+crypto.randomBytes(2).toString('hex').toUpperCase(),
                userId:adminMerchant._id, referenceId:'PLAN-'+order.orderId,
                amount:selectedPlan.price, uniqueCode, totalAmount, qrisString,
                status:'pending', expiredAt:new Date(Date.now()+15*60*1000)
            });
        }
        order.paymentInvoiceId = payment.invoiceId;
        await order.save();
        res.json({status:true,message:'Invoice pembayaran paket berhasil dibuat. Paket aktif otomatis setelah pembayaran terverifikasi.',
            order:{orderId:order.orderId,plan:order.plan,planName:order.planName,amount:order.amount,status:order.status,createdAt:order.createdAt},
            autoQris:{invoiceId:payment.invoiceId,merchantName:adminMerchant.gopayMerchant.merchantName||'ADMIN ARULZXD PAY',
                amount:payment.amount,uniqueCode:payment.uniqueCode,totalAmount:payment.totalAmount,qrisString:payment.qrisString,qrImageData:await QRCode.toDataURL(payment.qrisString,{width:320,margin:2}),expiredAt:payment.expiredAt}});
    } catch(err) { res.status(500).json({status:false,message:err.message}); }
});

app.post('/api/plans/order/:orderId/cancel', requireUser, async (req,res) => {
    try {
        const order = await PlanOrder.findOne({orderId:req.params.orderId,userId:req.user._id,status:'pending'});
        if (!order) return res.status(404).json({status:false,message:'Order pending tidak ditemukan.'});
        order.status='cancelled'; await order.save();
        if (order.paymentInvoiceId) await Transaction.updateOne({invoiceId:order.paymentInvoiceId,userId:(await User.findOne({email:config.adminEmail}))?._id,status:'pending'},{$set:{status:'cancelled'}});
        res.json({status:true,message:'Pesanan paket dibatalkan.'});
    } catch(err) {res.status(500).json({status:false,message:err.message});}
});

app.get('/api/plans/orders', requireUser, async (req, res) => {
    const orders = await PlanOrder.find({ userId: req.user._id }).sort({ createdAt: -1 }).limit(15);
    res.json({ status: true, orders });
});

async function executePlanActivation(orderId, activatedBy = 'Admin') {
    const order = await PlanOrder.findOne({ orderId: String(orderId || '').trim() });
    if (!order) throw new Error('Order ID tidak ditemukan.');

    const planSpec = PLANS[order.plan];
    if (!planSpec) throw new Error('Paket pada order tidak valid.');

    const user = await User.findById(order.userId);
    if (!user) throw new Error('User pemilik order tidak ditemukan.');

    if (order.status !== 'paid') {
        order.status = 'paid';
        order.activatedBy = activatedBy;
        order.paidAt = new Date();
        await order.save();
    }

    const currentExpiry = user.plan === order.plan && user.planExpiredAt && new Date(user.planExpiredAt).getTime() > Date.now()
        ? new Date(user.planExpiredAt).getTime()
        : Date.now();

    user.plan = order.plan;
    user.dailyQuotaLimit = planSpec.dailyQuota;
    user.planExpiredAt = new Date(currentExpiry + (planSpec.durationDays || 30) * 24 * 60 * 60 * 1000);
    await user.save();

    return { order, user, planSpec };
}

app.get('/api/admin/plans/activate', (_req, res) => res.status(405).send('Gunakan POST dengan header X-Admin-Key.'));

app.post('/api/admin/plans/activate', async (req, res) => {
    try {
        const adminKey = req.headers['x-admin-key'] || req.body.adminKey;
        if (!adminKey || adminKey !== config.adminSecretKey) {
            return res.status(403).json({ status: false, message: 'Admin Secret Key tidak valid.' });
        }
        const { orderId, activatedBy } = req.body;
        const { order, user, planSpec } = await executePlanActivation(orderId, activatedBy || 'Admin API');
        res.json({
            status: true,
            message: `Paket ${planSpec.name} otomatis diaktifkan untuk ${user.email}.`,
            order,
            userPlan: {
                plan: user.plan,
                dailyQuotaLimit: user.dailyQuotaLimit,
                planExpiredAt: user.planExpiredAt
            }
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

/* =========================================================================
   3. DASHBOARD, PROFILE, MERCHANT LINKING (OTP / PASSWORD / TOKEN)
   ========================================================================= */
app.get('/api/dashboard/me', requireUser, async (req, res) => {
    const u = req.user;

    // Otomatis cek transaksi pending milik user saat dashboard dibuka/di-refresh
    if (u.gopayMerchant?.isConnected) {
        const pendingList = await Transaction.find({ userId: u._id, status: 'pending' }).limit(5);
        for (const pTrx of pendingList) {
            await verifySingleTransaction(u, pTrx).catch(() => {});
        }
    }

    const recentTransactions = await Transaction.find({ userId: u._id }).sort({ createdAt: -1 }).limit(15);
    const planOrders = await PlanOrder.find({ userId: u._id }).sort({ createdAt: -1 }).limit(10);

    const totalPaidAgg = await Transaction.aggregate([
        { $match: { userId: u._id, status: 'paid' } },
        { $group: { _id: null, totalVolume: { $sum: '$totalAmount' }, count: { $sum: 1 } } }
    ]);

    const sevenDaysAgo = new Date(Date.now() - 6 * 24 * 60 * 60 * 1000);
    sevenDaysAgo.setHours(0, 0, 0, 0);
    const dailyLogs = await ApiLog.aggregate([
        { $match: { userId: u._id, createdAt: { $gte: sevenDaysAgo } } },
        {
            $group: {
                _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } },
                requests: { $sum: 1 },
                avgLatency: { $avg: '$latencyMs' },
                errors: { $sum: { $cond: [{ $gte: ['$statusCode', 400] }, 1, 0] } }
            }
        },
        { $sort: { _id: 1 } }
    ]);

    const recentLogs = await ApiLog.find({ userId: u._id }).sort({ createdAt: -1 }).limit(20);

    res.json({
        status: true,
        user: {
            id: u._id,
            name: u.name,
            email: u.email,
            avatar: u.avatar,
            role: u.role,
            plan: u.plan,
            planInfo: PLANS[u.plan],
            planExpiredAt: u.planExpiredAt,
            premiumFeatures: { customQrisBackground: isPremiumActive(u) },
            premiumQrisBackground: u.premiumQrisBackground || '',
            premiumQrisTheme: u.premiumQrisTheme || 1,
            integrationFeePercent: u.integrationFeePercent || 0,
            dailyQuotaLimit: u.dailyQuotaLimit,
            unlimitedQuota: isUnlimitedAdmin(u),
            dailyQuotaUsed: u.dailyQuotaUsed,
            apiKey: u.apiKey,
            webhookUrl: u.webhookUrl,
            webhookSecret: u.webhookSecret,
            createdAt: u.createdAt,
            gopayMerchant: {
                isConnected: u.gopayMerchant.isConnected,
                phoneNumber: u.gopayMerchant.phoneNumber,
                merchantId: u.gopayMerchant.merchantId,
                merchantName: u.gopayMerchant.merchantName,
                hasStaticQris: Boolean(u.gopayMerchant.staticQris)
            }
        },
        plans: PLANS,
        planContacts: {
            whatsapp: config.adminWhatsapp,
            telegram: config.adminTelegram
        },
        planOrders,
        summary: {
            totalVolume: totalPaidAgg[0]?.totalVolume || 0,
            totalPaidCount: totalPaidAgg[0]?.count || 0
        },
        recentTransactions,
        dailyLogs,
        recentLogs
    });
});

app.post('/api/dashboard/transactions/:invoiceId/check', requireUser, async (req, res) => {
    try {
        const trx = await Transaction.findOne({ invoiceId: req.params.invoiceId, userId: req.user._id });
        if (!trx) return res.status(404).json({ status: false, message: 'Transaksi tidak ditemukan.' });

        await verifySingleTransaction(req.user, trx);
        res.json({
            status: true,
            transaction: trx,
            message: trx.status === 'paid' ? 'Pembayaran ditemukan & LUNAS!' : `Status saat ini: ${trx.status.toUpperCase()}`
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/transactions/:invoiceId/cancel', requireUser, async (req,res) => {
    try {
        const trx=await Transaction.findOne({invoiceId:req.params.invoiceId,userId:req.user._id,status:'pending'});
        if(!trx) return res.status(404).json({status:false,message:'Transaksi pending tidak ditemukan.'});
        trx.status='cancelled'; await trx.save();
        res.json({status:true,message:'Transaksi berhasil dibatalkan.',transaction:trx});
    } catch(err){res.status(500).json({status:false,message:err.message});}
});

app.get('/api/transactions', requireUser, async (req, res) => {
    const page = Math.max(1, Math.min(10000, Number(req.query.page) || 1));
    const limit = Math.max(1, Math.min(50, Number(req.query.limit) || 20));
    const [items, total] = await Promise.all([
        Transaction.find({ userId: req.user._id }).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).select('-qrisString'),
        Transaction.countDocuments({ userId: req.user._id })
    ]);
    res.json({ status: true, page, limit, total, transactions: items });
});

app.post('/api/profile/update', requireUser, async (req, res) => {
    try {
        const { name, newPassword } = req.body;
        if (name && String(name).trim().length >= 2) {
            req.user.name = String(name).trim();
        }
        if (newPassword) {
            if (String(newPassword).length < 6) {
                return res.status(400).json({ status: false, message: 'Password baru minimal 6 karakter.' });
            }
            req.user.passwordHash = await bcrypt.hash(String(newPassword), 10);
        }
        await req.user.save();
        res.json({ status: true, message: 'Profil berhasil diperbarui.' });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});


app.post('/api/profile/integration', requireUser, async (req, res) => {
    try {
        const fee = Number(req.body.feePercent ?? 0);
        if (!Number.isFinite(fee) || fee < 0 || fee > 20) return res.status(400).json({ status: false, message: 'Fee integrasi harus 0 sampai 20 persen.' });
        const webhook = String(req.body.webhookUrl || '').trim();
        if (webhook) await assertSafeWebhook(webhook);
        req.user.integrationFeePercent = fee;
        req.user.webhookUrl = webhook;
        await req.user.save();
        res.json({ status: true, message: 'Pengaturan integrasi tersimpan.' });
    } catch (err) { res.status(400).json({ status: false, message: err.message }); }
});

const isPremiumActive = (user) => user.plan !== 'free' && (!user.planExpiredAt || new Date(user.planExpiredAt).getTime() > Date.now());

// Upload foto QRIS Merchant -> decode QR -> simpan sebagai string QRIS tervalidasi.
app.post('/api/profile/qris-image', requireUser, uploadLimiter, imageUpload.single('image'), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ status: false, message: 'Pilih gambar QRIS terlebih dahulu.' });
        const { data, info } = await sharp(req.file.buffer).rotate().resize({ width: 1800, height: 1800, fit: 'inside', withoutEnlargement: true }).toColourspace('srgb').ensureAlpha().raw().toBuffer({ resolveWithObject: true });
        const decoded = jsQR(new Uint8ClampedArray(data), info.width, info.height, { inversionAttempts: 'attemptBoth' });
        if (!decoded?.data) return res.status(422).json({ status: false, message: 'QR tidak terbaca. Unggah foto QRIS yang jelas dan tidak terpotong.' });
        const qr = decoded.data.trim();
        if (!qr.startsWith('000201')) return res.status(422).json({ status: false, message: 'QR yang ditemukan bukan QRIS EMVCo.' });
        const details = decodeQrisPayload(qr);
        if (!details.isValidCrc) return res.status(422).json({ status: false, message: 'Checksum QRIS tidak valid. Pastikan gambar QR asli.' });
        req.user.gopayMerchant.staticQris = qr;
        if (details.merchantName && details.merchantName !== 'MERCHANT') req.user.gopayMerchant.merchantName = details.merchantName;
        await req.user.save();
        res.json({ status: true, message: 'QRIS berhasil dibaca dan disimpan.', qrisString: qr, merchantName: details.merchantName, merchantCity: details.merchantCity });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message || 'Gagal membaca gambar QRIS.' });
    }
});

// Background QRIS premium: image disimpan terkompresi, bukan URL eksternal.
app.post('/api/profile/qris-background', requireUser, uploadLimiter, imageUpload.single('image'), async (req, res) => {
    try {
        if (!isPremiumActive(req.user)) return res.status(403).json({ status: false, requiresPurchase: true, message: 'Custom background QRIS hanya tersedia untuk pelanggan Pro/Business aktif.' });
        if (!req.file) return res.status(400).json({ status: false, message: 'Pilih gambar background.' });
        const optimized = await sharp(req.file.buffer).rotate().resize({ width: 1400, height: 1400, fit: 'inside', withoutEnlargement: true }).webp({ quality: 78 }).toBuffer();
        if (optimized.length > 700 * 1024) return res.status(413).json({ status: false, message: 'Ukuran hasil gambar terlalu besar.' });
        req.user.premiumQrisBackground = `data:image/webp;base64,${optimized.toString('base64')}`;
        await req.user.save();
        res.json({ status: true, message: 'Custom background QRIS berhasil disimpan.' });
    } catch (err) { res.status(400).json({ status: false, message: err.message }); }
});
const QRIS_CANVAS_THEMES = {
    1: { name: 'Deposit Original', bg: '#FAF9F2', accent: '#FFDF4F', secondary: '#1AE5FF', tertiary: '#FF4D6D', ink: '#111111', pattern: 'grid' },
    2: { name: 'Emerald Grid', bg: '#E8F5EF', accent: '#087653', secondary: '#B7E4D1', tertiary: '#063F32', ink: '#082B22', pattern: 'grid' },
    3: { name: 'Cyber Neon', bg: '#101827', accent: '#1AE5FF', secondary: '#D896FF', tertiary: '#FF4D6D', ink: '#FFFFFF', pattern: 'dots' },
    4: { name: 'Sunset Pop', bg: '#FFF0E8', accent: '#FF704D', secondary: '#FFCF5A', tertiary: '#FF4D8D', ink: '#24120F', pattern: 'diagonal' },
    5: { name: 'Lavender', bg: '#F5E9FF', accent: '#B68AE8', secondary: '#E2C8FF', tertiary: '#7953B8', ink: '#251A35', pattern: 'dots' },
    6: { name: 'Ocean Blue', bg: '#EAF8FF', accent: '#1477B8', secondary: '#65C7E8', tertiary: '#063970', ink: '#09263B', pattern: 'waves' },
    7: { name: 'Mono Editorial', bg: '#F4F4F1', accent: '#111111', secondary: '#D7D7D2', tertiary: '#777777', ink: '#111111', pattern: 'grid' },
    8: { name: 'Tropical', bg: '#F0FFE5', accent: '#8BD34A', secondary: '#54D6B0', tertiary: '#167B64', ink: '#102D22', pattern: 'dots' },
    9: { name: 'Royal Gold', bg: '#F8F1DE', accent: '#C49A3A', secondary: '#E8D08A', tertiary: '#101D3B', ink: '#101D3B', pattern: 'diagonal' },
    10: { name: 'Paper Craft', bg: '#F4EAD5', accent: '#FFDF4F', secondary: '#D896FF', tertiary: '#FF4D6D', ink: '#171717', pattern: 'grid' }
};

function qrisThemeSvg(themeId, merchantName) {
    const t = QRIS_CANVAS_THEMES[themeId] || QRIS_CANVAS_THEMES[1];
    const escapedName = String(merchantName || 'ARULZXD PAY').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])).slice(0, 48);
    const pattern = t.pattern === 'dots'
        ? `<pattern id="p" width="34" height="34" patternUnits="userSpaceOnUse"><circle cx="5" cy="5" r="3" fill="${t.ink}" opacity=".13"/></pattern>`
        : t.pattern === 'diagonal'
            ? `<pattern id="p" width="36" height="36" patternUnits="userSpaceOnUse" patternTransform="rotate(35)"><path d="M0 0V36" stroke="${t.ink}" stroke-width="5" opacity=".09"/></pattern>`
            : `<pattern id="p" width="42" height="42" patternUnits="userSpaceOnUse"><path d="M42 0H0V42" fill="none" stroke="${t.ink}" stroke-width="2" opacity=".08"/></pattern>`;
    const decorations = themeId === 1
        ? `<path d="M0 0H470L0 470Z" fill="${t.secondary}" stroke="${t.ink}" stroke-width="10"/><path d="M0 0H240L0 240Z" fill="${t.accent}" stroke="${t.ink}" stroke-width="10"/><path d="M1200 1700H730L1200 1230Z" fill="${t.tertiary}" stroke="${t.ink}" stroke-width="10"/><path d="M1200 1700H960L1200 1460Z" fill="#2CE875" stroke="${t.ink}" stroke-width="10"/>`
        : themeId === 2 ? `<circle cx="1080" cy="180" r="300" fill="${t.secondary}"/><path d="M0 1300L420 1700H0Z" fill="${t.accent}"/>`
        : themeId === 3 ? `<circle cx="1020" cy="260" r="230" fill="none" stroke="${t.accent}" stroke-width="28"/><path d="M0 1320L420 1700H0Z" fill="${t.secondary}"/>`
        : themeId === 4 ? `<circle cx="1050" cy="170" r="300" fill="${t.secondary}"/><path d="M0 1450L400 1700H0Z" fill="${t.tertiary}"/>`
        : themeId === 5 ? `<circle cx="1050" cy="190" r="280" fill="${t.secondary}"/><path d="M0 1360L360 1700H0Z" fill="${t.accent}"/>`
        : themeId === 6 ? `<path d="M0 300Q300 120 600 300T1200 300V0H0Z" fill="${t.secondary}"/><path d="M0 1500Q300 1320 600 1500T1200 1500V1700H0Z" fill="${t.tertiary}"/>`
        : themeId === 7 ? `<rect x="0" y="0" width="1200" height="210" fill="${t.accent}"/><rect x="0" y="1490" width="1200" height="210" fill="${t.accent}"/>`
        : themeId === 8 ? `<circle cx="1040" cy="190" r="270" fill="${t.secondary}"/><circle cx="100" cy="1550" r="280" fill="${t.accent}"/>`
        : themeId === 9 ? `<path d="M0 0H1200V260H0Z" fill="${t.tertiary}"/><path d="M0 1440H1200V1700H0Z" fill="${t.accent}"/>`
        : `<path d="M0 0H480L0 480Z" fill="${t.accent}"/><path d="M1200 1700H720L1200 1220Z" fill="${t.secondary}"/><rect x="820" y="0" width="380" height="180" fill="${t.tertiary}"/>`;
    return Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="1700" viewBox="0 0 1200 1700"><defs>${pattern}</defs><rect width="1200" height="1700" fill="${t.bg}"/><rect width="1200" height="1700" fill="url(#p)"/>${decorations}<rect x="58" y="58" width="1084" height="1584" fill="${t.bg}" stroke="${t.ink}" stroke-width="12"/><rect x="58" y="58" width="1084" height="230" fill="${t.accent}" stroke="${t.ink}" stroke-width="12"/><text x="600" y="145" text-anchor="middle" font-family="Arial,sans-serif" font-size="58" font-weight="900" fill="${t.ink}">QRIS PEMBAYARAN</text><text x="600" y="215" text-anchor="middle" font-family="Arial,sans-serif" font-size="26" font-weight="800" fill="${t.ink}">SCAN &amp; PAY · ${t.name.toUpperCase()}</text><rect x="125" y="330" width="950" height="120" fill="#FFFFFF" stroke="${t.ink}" stroke-width="8"/><text x="165" y="382" font-family="Arial,sans-serif" font-size="22" font-weight="800" fill="#555">MERCHANT</text><text x="165" y="420" font-family="Arial,sans-serif" font-size="34" font-weight="900" fill="#111">${escapedName}</text><rect x="300" y="510" width="600" height="600" fill="#FFFFFF" stroke="${t.ink}" stroke-width="12"/><text x="600" y="1180" text-anchor="middle" font-family="Arial,sans-serif" font-size="34" font-weight="900" fill="${t.ink}">SCAN QR CODE UNTUK MEMBAYAR</text><path d="M130 1250H1070" stroke="${t.ink}" stroke-width="6" stroke-dasharray="18 14"/><text x="600" y="1340" text-anchor="middle" font-family="Arial,sans-serif" font-size="25" font-weight="800" fill="${t.ink}">MENDUKUNG E-WALLET &amp; MOBILE BANKING</text><text x="600" y="1510" text-anchor="middle" font-family="Arial,sans-serif" font-size="25" font-weight="900" fill="${t.ink}">ARULZXD PAY · PEMBAYARAN DIGITAL</text><text x="600" y="1570" text-anchor="middle" font-family="Arial,sans-serif" font-size="18" font-weight="700" fill="${t.ink}">Simpan bukti pembayaran setelah transaksi berhasil</text></svg>`);
}

app.post('/api/profile/qris-canvas', requireUser, async (req, res) => {
    try {
        if (!isPremiumActive(req.user)) return res.status(403).json({ status: false, requiresPurchase: true, message: 'Canvas QRIS hanya tersedia untuk Pro/Business aktif.' });
        const qris = req.user.gopayMerchant?.staticQris;
        if (!qris) return res.status(400).json({ status: false, message: 'QRIS Merchant belum tersedia. Upload gambar QRIS terlebih dahulu.' });
        if (!decodeQrisPayload(qris).isValidCrc) return res.status(400).json({ status: false, message: 'Checksum QRIS Merchant tidak valid.' });
        const themeId = Math.max(1, Math.min(10, Number.parseInt(req.body?.themeId, 10) || 1));
        const theme = QRIS_CANVAS_THEMES[themeId];
        req.user.premiumQrisTheme = themeId;
        await req.user.save();
        const qrBuffer = await QRCode.toBuffer(qris, { type: 'png', errorCorrectionLevel: 'H', margin: 2, width: 560, color: { dark: '#111111', light: '#FFFFFFFF' } });
        const backgroundBuffer = await sharp(qrisThemeSvg(themeId, req.user.gopayMerchant?.merchantName)).png().toBuffer();
        const result = await sharp(backgroundBuffer).composite([{ input: qrBuffer, left: 320, top: 510 }]).png().toBuffer();
        res.json({ status: true, themeId, themeName: theme.name, image: `data:image/png;base64,${result.toString('base64')}` });
    } catch (err) { res.status(400).json({ status: false, message: err.message || 'Gagal membuat canvas QRIS.' }); }
});
app.delete('/api/profile/qris-background', requireUser, async (req, res) => {
    req.user.premiumQrisBackground = '';
    await req.user.save();
    res.json({ status: true, message: 'Background QRIS dihapus.' });
});

// Mode 1: Request & Verify OTP Nomor HP GoBiz
app.post('/api/merchant/request-otp', requireUser, async (req, res) => {
    try {
        const { phoneNumber } = req.body;
        if (!phoneNumber) return res.status(400).json({ status: false, message: 'Nomor HP GoBiz wajib diisi.' });

        const result = await gobizRequestOtp(phoneNumber);
        req.user.gopayMerchant.phoneNumber = result.phoneNumber;
        req.user.gopayMerchant.otpToken = result.otpToken;
        await req.user.save();

        res.json({ status: true, message: 'Kode OTP berhasil dikirim ke SMS/WhatsApp GoBiz Anda.' });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/verify-otp', requireUser, async (req, res) => {
    try {
        const { otpCode, staticQris } = req.body;
        const gm = req.user.gopayMerchant;
        if (!gm.phoneNumber) {
            return res.status(400).json({ status: false, message: 'Silakan isi nomor HP dan minta kode OTP terlebih dahulu.' });
        }
        if (!otpCode || String(otpCode).trim().length < 4) {
            return res.status(400).json({ status: false, message: 'Masukkan kode OTP GoBiz yang valid.' });
        }
        if (!staticQris || !String(staticQris).trim().startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant tidak valid.' });
        }

        const decodedQr = decodeQrisPayload(staticQris);
        if (!decodedQr.isValidCrc) throw new Error(`Checksum CRC16 QRIS tidak cocok (terbaca ${decodedQr.providedCrc}, seharusnya ${decodedQr.computedCrc}). Pastikan QRIS asli tidak terpotong atau diedit.`);
        const verified = await gobizVerifyOtp(gm.phoneNumber, gm.otpToken, otpCode);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: gm.phoneNumber,
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName !== 'MERCHANT' ? decodedQr.merchantName : verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: decodedQr.normalizedQris,
            otpToken: ''
        };
        await req.user.save();

        res.json({
            status: true,
            message: `Berhasil terhubung ke merchant ${req.user.gopayMerchant.merchantName}!`
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

// Mode 2: Login Langsung Email & Password GoBiz (Tanpa OTP)
app.post('/api/merchant/login-password', requireUser, async (req, res) => {
    try {
        const { email, password, staticQris } = req.body;
        if (!email || !password) {
            return res.status(400).json({ status: false, message: 'Email dan password akun GoBiz wajib diisi.' });
        }
        if (!staticQris || !String(staticQris).trim().startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant wajib diisi atau di-scan.' });
        }

        const decodedQr = decodeQrisPayload(staticQris);
        if (!decodedQr.isValidCrc) throw new Error(`Checksum CRC16 QRIS tidak cocok (terbaca ${decodedQr.providedCrc}, seharusnya ${decodedQr.computedCrc}). Pastikan QRIS asli tidak terpotong atau diedit.`);
        const verified = await gobizLoginWithPassword(email, password);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: String(email).trim(),
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName !== 'MERCHANT' ? decodedQr.merchantName : verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: decodedQr.normalizedQris,
            otpToken: ''
        };
        await req.user.save();

        res.json({
            status: true,
            message: `Berhasil terhubung ke merchant ${req.user.gopayMerchant.merchantName}!`
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

// Mode 3: Koneksi Langsung via Access/Refresh Token GoBiz
app.post('/api/merchant/connect-token', requireUser, async (req, res) => {
    try {
        const { accessToken, refreshToken, staticQris } = req.body;
        if (!staticQris || !String(staticQris).trim().startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant wajib diisi atau di-scan.' });
        }

        const decodedQr = decodeQrisPayload(staticQris);
        if (!decodedQr.isValidCrc) throw new Error(`Checksum CRC16 QRIS tidak cocok (terbaca ${decodedQr.providedCrc}, seharusnya ${decodedQr.computedCrc}). Pastikan QRIS asli tidak terpotong atau diedit.`);
        const verified = await gobizConnectWithToken(accessToken, refreshToken);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: 'Token Session',
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName !== 'MERCHANT' ? decodedQr.merchantName : verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: decodedQr.normalizedQris,
            otpToken: ''
        };
        await req.user.save();

        res.json({
            status: true,
            message: `Token valid! Terhubung ke merchant ${req.user.gopayMerchant.merchantName}.`
        });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
    }
});

app.post('/api/merchant/disconnect', requireUser, async (req, res) => {
    req.user.gopayMerchant = {
        isConnected: false,
        phoneNumber: '',
        merchantId: '',
        merchantName: '',
        accessToken: '',
        refreshToken: '',
        tokenExpiresAt: null,
        staticQris: '',
        otpToken: ''
    };
    await req.user.save();
    res.json({ status: true, message: 'Koneksi GoPay Merchant diputuskan.' });
});

app.post('/api/dashboard/settings', requireUser, async (req, res) => {
    const { webhookUrl, regenerateApiKey } = req.body;
    if (typeof webhookUrl === 'string') {
        req.user.webhookUrl = webhookUrl.trim();
    }
    if (regenerateApiKey) {
        req.user.apiKey = 'axp_live_' + crypto.randomBytes(24).toString('hex');
    }
    await req.user.save();
    res.json({
        status: true,
        apiKey: req.user.apiKey,
        webhookUrl: req.user.webhookUrl,
        message: 'Pengaturan berhasil disimpan.'
    });
});

app.post('/api/dashboard/plan', requireUser, async (req, res) => {
    const { plan } = req.body;
    if (!PLANS[plan]) {
        return res.status(400).json({ status: false, message: 'Paket tidak ditemukan.' });
    }

    if (plan === 'free') {
        req.user.plan = 'free';
        req.user.dailyQuotaLimit = PLANS.free.dailyQuota;
        req.user.planExpiredAt = null;
        await req.user.save();
        return res.json({ status: true, message: 'Paket berhasil diubah kembali ke Starter Free.' });
    }

    const activePaidOrder = await PlanOrder.findOne({
        userId: req.user._id,
        plan,
        status: 'paid'
    }).sort({ paidAt: -1 });

    if (!activePaidOrder) {
        return res.status(402).json({
            status: false,
            requiresPurchase: true,
            message: `Paket ${PLANS[plan].name} harus dibeli terlebih dahulu sebelum digunakan.`
        });
    }

    req.user.plan = plan;
    req.user.dailyQuotaLimit = PLANS[plan].dailyQuota;
    await req.user.save();
    res.json({ status: true, message: `Paket ${PLANS[plan].name} aktif digunakan!` });
});

/* =========================================================================
   4. PUBLIC PAYMENT GATEWAY API (/api/v1/qris/*) & BACKGROUND CRON
   ========================================================================= */
app.post('/api/v1/qris/create', requireApiKey, async (req, res) => {
    try {
        const user = req.merchantUser;
        if (!user.gopayMerchant.isConnected || !user.gopayMerchant.staticQris) {
            return sendApiError(
                res,
                400,
                'MERCHANT_NOT_CONNECTED',
                'Akun GoPay Merchant (GoBiz) belum terhubung di Dashboard ArulzXD Pay.',
                { hint: 'Hubungkan akun GoBiz dan QRIS Statis di menu Dashboard terlebih dahulu.' }
            );
        }

        const amount = Math.round(Number(req.body.amount || 0));
        const referenceId = String(req.body.reference_id || '').trim().slice(0, 100);
        const useUniqueCode = req.body.unique_code !== false && req.body.unique_code !== 'false';
        const requestedExpiry = req.body.expiry_minutes == null ? 15 : Number(req.body.expiry_minutes);
        if (!Number.isInteger(requestedExpiry) || requestedExpiry < 1 || requestedExpiry > 1440) {
            return sendApiError(
                res,
                400,
                'INVALID_EXPIRY',
                'Masa berlaku invoice harus berupa bilangan bulat antara 1 hingga 1440 menit.'
            );
        }
        const expiryMinutes = requestedExpiry;

        if (!Number.isSafeInteger(amount) || amount < 100 || amount > 100000000) {
            return sendApiError(res, 400, 'INVALID_AMOUNT', 'Nominal transaksi harus berupa bilangan bulat antara Rp100 dan Rp100.000.000.');
        }

        let uniqueCode = 0;
        if (useUniqueCode) {
            const activePending = await Transaction.find({
                userId: user._id,
                status: 'pending',
                amount,
                expiredAt: { $gt: new Date() }
            }).select('uniqueCode');
            const usedCodes = new Set(activePending.map((t) => t.uniqueCode));
            for (let c = 1; c <= 99; c++) {
                if (!usedCodes.has(c)) {
                    uniqueCode = c;
                    break;
                }
            }
        }

        const feeAmount = Math.ceil(amount * (Number(user.integrationFeePercent || 0) / 100));
        const totalAmount = amount + feeAmount + uniqueCode;
        const qrisString = convertStaticToDynamicQris(user.gopayMerchant.staticQris, totalAmount);
        const decodedInfo = decodeQrisPayload(qrisString);
        const resolvedMerchantName = user.gopayMerchant.merchantName || decodedInfo.merchantName || 'ARULZXD PAY';
        const invoiceId = 'INV-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
        const expiredAt = new Date(Date.now() + expiryMinutes * 60 * 1000);

        const trx = await Transaction.create({
            invoiceId,
            userId: user._id,
            referenceId,
            amount,
            uniqueCode,
            feeAmount,
            totalAmount,
            qrisString,
            status: 'pending',
            expiredAt
        });

        const createCharged = await chargeSingleApiQuotaAndLog(user, req, 200, req.apiStartTime || Date.now());
        if (!createCharged) {
            await Transaction.deleteOne({ _id: trx._id }).catch(() => {});
            return sendApiError(res, 429, 'QUOTA_EXCEEDED',
                `Kuota API harian ArulzXD Pay Anda (${user.dailyQuotaLimit} request/hari) telah habis.`,
                { quota: { used: user.dailyQuotaUsed, limit: user.dailyQuotaLimit, plan: user.plan }, upgrade_url: '/plans' });
        }

        const responseData = {
            invoice_id: trx.invoiceId,
            invoiceId: trx.invoiceId,
            reference_id: trx.referenceId,
            merchant_name: resolvedMerchantName,
            amount: trx.amount,
            unique_code: trx.uniqueCode,
            fee_amount: trx.feeAmount || 0,
            fee_percent: user.integrationFeePercent || 0,
            total_amount: trx.totalAmount,
            status: trx.status,
            qris_string: trx.qrisString,
            qris: trx.qrisString,
            qr_string: trx.qrisString,
            expired_at: trx.expiredAt
        };

        res.json({
            status: true,
            ...responseData,
            data: responseData
        });
    } catch (err) {
        sendApiError(res, 500, 'INVOICE_CREATE_FAILED', 'Gagal membuat invoice QRIS. Silakan coba kembali.');
    }
});

async function handleInvoiceStatus(req, res) {
    try {
        const user = req.merchantUser;
        const trx = await Transaction.findOne({
            invoiceId: req.params.invoiceId,
            userId: user._id
        });

        if (!trx) {
            return sendApiError(res, 404, 'INVOICE_NOT_FOUND',
                `Invoice ID "${req.params.invoiceId}" tidak ditemukan atau bukan milik akun API Key ini.`);
        }

        // Satu invoice hanya dapat menagih satu kuota dan menghasilkan satu log,
        // meskipun client melakukan polling berulang. Marker disimpan di schema MongoDB.
        let quotaChargedNow = false;
        const firstHit = await Transaction.findOneAndUpdate(
            { _id: trx._id, invoiceApiQuotaCharged: { $ne: true } },
            { $set: { invoiceApiQuotaCharged: true } },
            { new: true }
        );

        if (firstHit) {
            const charged = await chargeSingleApiQuotaAndLog(user, req, 200, req.apiStartTime || Date.now());
            if (!charged) {
                await Transaction.updateOne(
                    { _id: trx._id, invoiceApiQuotaCharged: true },
                    { $set: { invoiceApiQuotaCharged: false } }
                ).catch(() => {});
                return sendApiError(res, 429, 'QUOTA_EXCEEDED',
                    `Kuota API harian ArulzXD Pay Anda (${user.dailyQuotaLimit} request/hari) telah habis.`,
                    { quota: { used: user.dailyQuotaUsed, limit: user.dailyQuotaLimit, plan: user.plan }, upgrade_url: '/plans' });
            }
            quotaChargedNow = true;
        }

        // Verifikasi mutasi tetap berjalan di server; pengulangan status tidak menagih kuota.
        await verifySingleTransaction(user, trx);
        const responseData = {
            invoice_id: trx.invoiceId,
            invoiceId: trx.invoiceId,
            reference_id: trx.referenceId,
            merchant_name: user.gopayMerchant?.merchantName || 'ARULZXD PAY',
            amount: trx.amount,
            unique_code: trx.uniqueCode,
            fee_amount: trx.feeAmount || 0,
            total_amount: trx.totalAmount,
            status: trx.status,
            gopay_trx_id: trx.gopayTrxId || null,
            customer_name: trx.customerName || null,
            paid_at: trx.paidAt,
            expired_at: trx.expiredAt,
            qris_string: trx.qrisString,
            qris: trx.qrisString,
            qr_string: trx.qrisString,
            quota_charged: quotaChargedNow,
            quota_policy: '1 request per invoice'
        };
        return res.json({ status: true, ...responseData, data: responseData });
    } catch (err) {
        return sendApiError(res, 500, 'INTERNAL_SERVER_ERROR', 'Terjadi kesalahan saat memeriksa status invoice.');
    }
}

app.post('/api/v1/qris/invoice/:invoiceId/cancel', requireApiKey, async (req, res) => {
    try {
        const trx = await Transaction.findOne({ invoiceId: req.params.invoiceId, userId: req.merchantUser._id, status: 'pending' });
        if (!trx) return sendApiError(res, 404, 'INVOICE_NOT_FOUND', 'Invoice pending tidak ditemukan atau sudah diproses.');
        trx.status = 'cancelled';
        await trx.save();
        return res.json({ status: true, invoice_id: trx.invoiceId, invoice_status: 'cancelled', message: 'Invoice berhasil dibatalkan.' });
    } catch {
        return sendApiError(res, 500, 'CANCEL_INVOICE_FAILED', 'Gagal membatalkan invoice.');
    }
});

app.get('/api/v1/qris/invoice/:invoiceId', requireApiKey, handleInvoiceStatus);
app.get('/api/v1/qris/status/:invoiceId', requireApiKey, handleInvoiceStatus);

// Endpoint background polling otomatis per user login (0 kuota API, 0 spam ApiLog)
app.get('/api/dashboard/invoices/poll-background', requireUser, async (req, res) => {
    try {
        const pendingTrxs = await Transaction.find({
            userId: req.user._id,
            status: 'pending'
        }).sort({ createdAt: -1 }).limit(10);

        const updates = [];
        for (const trx of pendingTrxs) {
            await verifySingleTransaction(req.user, trx);
            updates.push({
                invoiceId: trx.invoiceId,
                status: trx.status,
                paidAt: trx.paidAt || null
            });
        }
        res.json({ status: true, checked: updates.length, updates });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/v1/qris/decode', requireApiKey, (req, res) => {
    try {
        const { qris_string } = req.body;
        if (!qris_string) {
            return sendApiError(res, 400, 'INVALID_QRIS_PAYLOAD', 'Parameter qris_string wajib diisi.');
        }
        const decoded = decodeQrisPayload(qris_string);
        res.json({ status: true, data: decoded });
    } catch (err) {
        return sendApiError(res, 400, 'INVALID_QRIS_PAYLOAD', err.message);
    }
});

// Cron / Auto-Worker Endpoint untuk cek semua mutasi pending secara massal & otomatis
async function runBackgroundPaymentScanner() {
    await connectDB();
    const pendingTrxs = await Transaction.find({ status: 'pending' }).sort({ createdAt: -1 }).limit(30);
    let checked = 0;
    let paid = 0;

    for (const trx of pendingTrxs) {
        const user = await User.findById(trx.userId);
        if (!user) continue;
        checked++;
        await verifySingleTransaction(user, trx);
        if (trx.status === 'paid') paid++;
    }
    return { checked, paid };
}

async function sendPlanExpiryReminders() {
    if (!config.smtpHost || !config.smtpUser || !config.smtpPass) return {skipped:true,reason:'SMTP belum dikonfigurasi'};
    const transporter=nodemailer.createTransport({host:config.smtpHost,port:config.smtpPort,secure:config.smtpPort===465,
        auth:{user:config.smtpUser,pass:config.smtpPass}});
    const now=new Date(), until=new Date(now.getTime()+3*24*60*60*1000);
    const users=await User.find({plan:{$ne:'free'},planExpiredAt:{$gte:now,$lte:until},planExpiryReminderSentAt:null});
    let sent=0;
    for(const user of users){
        try {
            await transporter.sendMail({from:config.smtpFrom,to:user.email,subject:'Pengingat: Paket ArulzXD Pay berakhir dalam 3 hari',
                text:`Halo ${user.name}, paket ${PLANS[user.plan]?.name||user.plan} Anda akan berakhir pada ${new Date(user.planExpiredAt).toLocaleString('id-ID')}. Silakan perpanjang melalui ${config.appUrl}/plans.`,
                html:`<div style="font-family:Arial,sans-serif;line-height:1.6"><h2>Pengingat masa aktif paket</h2><p>Halo ${String(user.name).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}, paket <b>${PLANS[user.plan]?.name||user.plan}</b> Anda akan berakhir dalam 3 hari atau kurang.</p><p>Berakhir: <b>${new Date(user.planExpiredAt).toLocaleString('id-ID')}</b></p><p>Perpanjang paket melalui <a href="${config.appUrl}/plans">halaman paket ArulzXD Pay</a>.</p></div>`});
            user.planExpiryReminderSentAt=now; await user.save(); sent++;
        } catch(err){console.error('Plan reminder email failed:',err.message);}
    }
    return {sent};
}

app.get('/api/cron/check-payments', async (req, res) => {
    if (!process.env.CRON_SECRET || req.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return res.status(403).json({ status: false, message: 'Forbidden' });
    try {
        const result = await runBackgroundPaymentScanner();
        res.json({ status: true, ...result });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.use((err, req, res, _next) => {
    const status = Number(err.statusCode || err.status) || 500;
    const safeStatus = status >= 400 && status < 600 ? status : 500;
    if (req.originalUrl.startsWith('/api/')) {
        return res.status(safeStatus).json({ status: false, message: safeStatus >= 500 ? 'Terjadi kesalahan server.' : (err.message || 'Request tidak valid.') });
    }
    return res.status(safeStatus).send('Terjadi kesalahan saat memproses permintaan.');
});

app.get('/', (req, res) => res.sendFile(path.join(publicDir, 'index.html')));
app.get('/login', (req, res) => res.sendFile(path.join(publicDir, 'login.html')));
app.get('/profile', (req, res) => res.sendFile(path.join(publicDir, 'profile.html')));
app.get('/transactions', (req, res) => res.sendFile(path.join(publicDir, 'transactions.html')));
app.get('/qris', (req, res) => res.sendFile(path.join(publicDir, 'qris.html')));
app.get('/payout', (req, res) => res.sendFile(path.join(publicDir, 'payout.html')));
app.get('/plans', (req, res) => res.sendFile(path.join(publicDir, 'plans.html')));
app.get('/dashboard', (req, res) => res.sendFile(path.join(publicDir, 'dashboard.html')));
app.get('/console', (req, res) => res.sendFile(path.join(publicDir, 'console.html')));
app.get('/docs', (req, res) => res.sendFile(path.join(publicDir, 'docs.html')));
app.get('/privacy', (req,res)=>res.sendFile(path.join(publicDir,'privacy.html')));
app.get('/terms', (req,res)=>res.sendFile(path.join(publicDir,'terms.html')));

if (config.isProd && (!config.jwtSecret || config.jwtSecret.length < 32 || !config.adminSecretKey || config.adminSecretKey.length < 24)) throw new Error('JWT_SECRET (min 32 karakter) dan ADMIN_SECRET_KEY (min 24 karakter) wajib disetel di production.');

/* =========================================================================
   5. SERVER STATUS MONITOR (NODE.JS OS MODULE)
   ========================================================================= */
function formatUptimeSeconds(totalSeconds) {
    const sec = Math.floor(Number(totalSeconds) || 0);
    const days = Math.floor(sec / 86400);
    const hours = Math.floor((sec % 86400) / 3600);
    const minutes = Math.floor((sec % 3600) / 60);
    const seconds = sec % 60;

    const parts = [];
    if (days > 0) parts.push(`${days}h`);
    if (hours > 0 || days > 0) parts.push(`${hours}j`);
    parts.push(`${minutes}m`);
    parts.push(`${seconds}d`);
    return parts.join(' ');
}

app.get('/api/server/status', (_req, res) => {
    try {
        const cpus = os.cpus() || [];
        const totalMem = os.totalmem();
        const freeMem = os.freemem();
        const usedMem = Math.max(0, totalMem - freeMem);
        const memPercent = totalMem > 0 ? Number(((usedMem / totalMem) * 100).toFixed(1)) : 0;

        const loadAvg = os.loadavg();
        const cores = cpus.length || 1;
        const cpuLoadPercent = Math.min(100, Math.max(0, Number(((loadAvg[0] / cores) * 100).toFixed(1))));

        const netInterfaces = os.networkInterfaces() || {};
        const activeInterfaces = Object.entries(netInterfaces)
            .flatMap(([name, items]) => (items || []).filter((i) => !i.internal).map((i) => ({
                name,
                family: i.family,
                address: i.address
            })));

        res.set('Cache-Control', 'no-store');
        return res.json({
            status: true,
            server: {
                online: true,
                hostname: os.hostname(),
                platform: os.platform(),
                osType: os.type(),
                release: os.release(),
                arch: os.arch(),
                nodeVersion: process.version,
                pid: process.pid,
                uptimeSeconds: Math.floor(os.uptime()),
                uptimeFormatted: formatUptimeSeconds(os.uptime()),
                processUptimeFormatted: formatUptimeSeconds(process.uptime()),
                cpu: {
                    model: cpus[0]?.model?.trim() || 'Unknown CPU',
                    cores,
                    speedMhz: cpus[0]?.speed || 0,
                    loadAvg: loadAvg.map((v) => Number(v.toFixed(2))),
                    usagePercent: cpuLoadPercent
                },
                memory: {
                    totalBytes: totalMem,
                    usedBytes: usedMem,
                    freeBytes: freeMem,
                    usagePercent: memPercent
                },
                networkCount: activeInterfaces.length,
                timestamp: new Date().toISOString()
            }
        });
    } catch (err) {
        return res.status(500).json({
            status: false,
            message: 'Gagal membaca status server.'
        });
    }
});

if (!process.env.VERCEL) {
    // Jalankan auto-checker setiap 15 detik otomatis di server VPS/Node
    setInterval(() => {
        runBackgroundPaymentScanner().catch(() => {});
    }, 15000);

    app.listen(config.port, () => {
        console.log(`ArulzXD Pay Gateway berjalan di http://localhost:${config.port}`);
    });
}

export default app;
