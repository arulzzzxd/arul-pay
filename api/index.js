import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';

import { config, PLANS } from '../lib/config.js';
import { connectDB } from '../lib/db.js';
import { User, PlanOrder, Transaction, ApiLog } from '../lib/models.js';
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

const GOOGLE_CLIENT_ID = config.googleClientId || process.env.GOOGLE_CLIENT_ID || '';
const GOOGLE_CLIENT_SECRET = config.googleClientSecret || process.env.GOOGLE_CLIENT_SECRET || '';

/* =========================================================================
   EMVCo QRIS DINAMIS & CRC16-CCITT (IDENTIK DENGAN index2.js — 100% SCANNABLE)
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
    const raw = String(qrisPayload || '').trim().replace(/\s+/g, '');
    const tags = [];
    let idx = 0;
    while (idx + 4 <= raw.length) {
        const tag = raw.slice(idx, idx + 2);
        const len = parseInt(raw.slice(idx + 2, idx + 4), 10);
        if (isNaN(len) || len < 0 || idx + 4 + len > raw.length) break;
        const value = raw.slice(idx + 4, idx + 4 + len);
        tags.push({ tag, value, start: idx, end: idx + 4 + len });
        idx += 4 + len;
    }
    return tags;
}

function decodeQrisPayload(qrisString) {
    const raw = String(qrisString || '').trim().replace(/\s+/g, '');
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

function generateDynamicQris(staticQris, nominal) {
    const raw = String(staticQris || '').trim().replace(/\s+/g, '');
    if (!raw.startsWith('000201') || raw.length < 20) {
        throw new Error('String QRIS statis tidak valid.');
    }

    const amountInt = Math.floor(Number(nominal));
    if (!amountInt || amountInt <= 0) {
        throw new Error('Nominal QRIS harus lebih besar dari 0.');
    }

    // 1. Hapus 4 karakter CRC lama di akhir (setelah tag 6304)
    let qrisWithoutCrc = raw.slice(0, -4);

    // 2. Hapus Tag 54 lama jika input QRIS sudah memiliki nominal sebelumnya
    const existingTags = parseEmvTlvTags(raw);
    const oldTag54 = existingTags.find((t) => t.tag === '54');
    if (oldTag54) {
        qrisWithoutCrc =
            qrisWithoutCrc.slice(0, oldTag54.start) +
            qrisWithoutCrc.slice(oldTag54.end);
    }

    // 3. Ubah Point of Initiation Method dari Statis (010211) menjadi Dinamis (010212)
    if (qrisWithoutCrc.startsWith('000201010211')) {
        qrisWithoutCrc = '000201010212' + qrisWithoutCrc.slice(12);
    } else {
        qrisWithoutCrc = qrisWithoutCrc.replace('010211', '010212');
    }

    // 4. Buat Tag 54 (Transaction Amount)
    const amountStr = String(amountInt);
    const amountLen = String(amountStr.length).padStart(2, '0');
    const tag54 = `54${amountLen}${amountStr}`;

    // 5. Sisipkan Tag 54 tepat sebelum Tag 5802ID (Country Code) identik index2.js
    const countryTagIndex = qrisWithoutCrc.indexOf('5802ID');
    if (countryTagIndex !== -1) {
        qrisWithoutCrc =
            qrisWithoutCrc.slice(0, countryTagIndex) +
            tag54 +
            qrisWithoutCrc.slice(countryTagIndex);
    } else {
        const crcTagIndex = qrisWithoutCrc.lastIndexOf('6304');
        if (crcTagIndex !== -1) {
            qrisWithoutCrc =
                qrisWithoutCrc.slice(0, crcTagIndex) +
                tag54 +
                qrisWithoutCrc.slice(crcTagIndex);
        } else {
            qrisWithoutCrc = qrisWithoutCrc + tag54 + '6304';
        }
    }

    // 6. Hitung ulang CRC16-CCITT dan tempelkan di akhir
    const newCrc = calcCRC16(qrisWithoutCrc);
    return qrisWithoutCrc + newCrc;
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

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(publicDir));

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
        res.status(500).json({ status: false, message: 'Database connection error: ' + err.message });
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

async function requireApiKey(req, res, next) {
    const startTime = Date.now();
    const apiKey = req.headers['x-api-key'] || req.query.api_key;
    if (!apiKey) {
        return res.status(401).json({ status: false, message: 'Header x-api-key wajib disertakan.' });
    }

    const user = await User.findOne({ apiKey: String(apiKey).trim() });
    if (!user) {
        return res.status(403).json({ status: false, message: 'API Key tidak valid.' });
    }

    await syncUserQuotaAndPlan(user);

    if (user.dailyQuotaUsed >= user.dailyQuotaLimit) {
        await ApiLog.create({
            userId: user._id,
            endpoint: req.originalUrl.split('?')[0],
            method: req.method,
            statusCode: 429,
            latencyMs: Date.now() - startTime,
            ip: req.ip || ''
        });
        return res.status(429).json({
            status: false,
            message: `Kuota API harian (${user.dailyQuotaLimit} request/hari) telah habis. Beli upgrade paket untuk menambah kuota.`
        });
    }

    user.dailyQuotaUsed += 1;
    await user.save();

    req.merchantUser = user;
    res.on('finish', () => {
        ApiLog.create({
            userId: user._id,
            endpoint: req.originalUrl.split('?')[0],
            method: req.method,
            statusCode: res.statusCode,
            latencyMs: Date.now() - startTime,
            ip: req.ip || ''
        }).catch(() => {});
    });

    next();
}

async function dispatchMerchantWebhook(user, trx) {
    if (!user.webhookUrl || trx.webhookSent) return;
    const payload = {
        event: 'payment.paid',
        invoice_id: trx.invoiceId,
        reference_id: trx.referenceId,
        amount: trx.amount,
        fee: 0,
        unique_code: trx.uniqueCode || 0,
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
        const resp = await fetch(user.webhookUrl, {
            method: 'POST',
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

// Throttle pengecekan mutasi GoPay minimal 8 detik per invoice (anti spam & anti rate-limit)
const GOPAY_MIN_CHECK_INTERVAL_MS = 8000;

async function verifySingleTransaction(user, trx, forceBypassThrottle = false) {
    if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
        trx.status = 'expired';
        await trx.save();
        return trx;
    }

    if (trx.status === 'pending') {
        if (!forceBypassThrottle) {
            const minAllowedTime = new Date(Date.now() - GOPAY_MIN_CHECK_INTERVAL_MS);
            const locked = await Transaction.findOneAndUpdate(
                {
                    _id: trx._id,
                    status: 'pending',
                    $or: [
                        { updatedAt: { $lte: minAllowedTime } },
                        { updatedAt: { $exists: false } }
                    ]
                },
                { $set: { updatedAt: new Date() } },
                { returnDocument: 'after' }
            );
            if (!locked) {
                return trx;
            }
        }

        try {
            const matchResult = await checkGopayIncomingPayment(user, trx.totalAmount, trx.createdAt);
            if (matchResult && matchResult.matched) {
                trx.status = 'paid';
                trx.gopayTrxId = matchResult.gopayTrxId;
                trx.customerName = matchResult.customerName;
                trx.paidAt = matchResult.paidAt;
                await trx.save();

                if (trx.referenceId && trx.referenceId.startsWith('PLAN-')) {
                    const orderId = trx.referenceId.replace(/^PLAN-/, '');
                    await executePlanActivation(orderId, 'QRIS Otomatis').catch(() => {});
                }

                await dispatchMerchantWebhook(user, trx);
            }
        } catch (err) {
            console.warn(`⚠️ Gagal cek mutasi GoPay untuk ${trx.invoiceId}:`, err.message);
        }
    }
    return trx;
}

/* =========================================================================
   1. AUTH ROUTES & SESSION CHECK
   ========================================================================= */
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

app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;
        if (!name || !email || !password || password.length < 6) {
            return res.status(400).json({ status: false, message: 'Nama, email, dan password minimal 6 karakter wajib diisi.' });
        }
        const exists = await User.findOne({ email: email.toLowerCase().trim() });
        if (exists) {
            return res.status(400).json({ status: false, message: 'Email sudah terdaftar. Silakan login.' });
        }

        const passwordHash = await bcrypt.hash(password, 10);
        const totalUsers = await User.countDocuments();
        const user = await User.create({
            name: name.trim(),
            email: email.toLowerCase().trim(),
            passwordHash,
            role: totalUsers === 0 ? 'admin' : 'user'
        });

        setAuthCookie(res, user._id);
        res.json({ status: true, message: 'Registrasi berhasil!' });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email: String(email || '').toLowerCase().trim() });
        if (!user || !user.passwordHash) {
            return res.status(401).json({ status: false, message: 'Email atau password salah.' });
        }

        const valid = await bcrypt.compare(String(password || ''), user.passwordHash);
        if (!valid) {
            return res.status(401).json({ status: false, message: 'Email atau password salah.' });
        }

        setAuthCookie(res, user._id);
        res.json({ status: true, message: 'Login berhasil!' });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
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
   2. PLAN CATALOG & PEMBELIAN OTOMATIS QRIS (TANPA FEE) / MANUAL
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
        const { plan, channel } = req.body;
        if (!plan || !PLANS[plan] || plan === 'free') {
            return res.status(400).json({ status: false, message: 'Pilih paket berbayar yang valid (Pro Merchant atau Business Scale).' });
        }

        const selectedPlan = PLANS[plan];
        const chosenChannel = channel === 'telegram' ? 'telegram' : 'whatsapp';

        let order = await PlanOrder.findOne({
            userId: req.user._id,
            plan,
            status: 'pending'
        }).sort({ createdAt: -1 });

        if (!order) {
            const orderId = 'PLN-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
            order = await PlanOrder.create({
                orderId,
                userId: req.user._id,
                userEmail: req.user.email,
                userName: req.user.name,
                plan,
                planName: selectedPlan.name,
                amount: selectedPlan.price,
                channel: chosenChannel,
                status: 'pending'
            });
        }

        // Cek apakah ada Admin dengan GoPay Merchant aktif untuk auto-QRIS (0 Fee)
        let autoQris = null;
        const adminMerchant = await User.findOne({
            role: 'admin',
            'gopayMerchant.isConnected': true,
            'gopayMerchant.staticQris': { $ne: '' }
        });

        if (adminMerchant) {
            let existingTrx = await Transaction.findOne({
                userId: adminMerchant._id,
                referenceId: `PLAN-${order.orderId}`,
                status: 'pending',
                expiredAt: { $gt: new Date() }
            });

            if (!existingTrx) {
                // Gunakan kode unik kecil hanya jika sudah ada order pending dengan nominal yang persis sama
                const samePending = await Transaction.find({
                    userId: adminMerchant._id,
                    status: 'pending',
                    totalAmount: selectedPlan.price,
                    expiredAt: { $gt: new Date() }
                }).countDocuments();

                const uniqueCode = samePending > 0 ? Math.floor(Math.random() * 89) + 11 : 0;
                const totalAmount = selectedPlan.price + uniqueCode;
                const qrisString = generateDynamicQris(adminMerchant.gopayMerchant.staticQris, totalAmount);
                existingTrx = await Transaction.create({
                    invoiceId: 'INV-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase(),
                    userId: adminMerchant._id,
                    referenceId: `PLAN-${order.orderId}`,
                    amount: selectedPlan.price,
                    uniqueCode,
                    totalAmount,
                    qrisString,
                    status: 'pending',
                    expiredAt: new Date(Date.now() + 30 * 60 * 1000)
                });
            }

            autoQris = {
                invoiceId: existingTrx.invoiceId,
                merchantName: adminMerchant.gopayMerchant.merchantName || 'ARULZXD PAY',
                amount: existingTrx.amount,
                fee: 0,
                uniqueCode: existingTrx.uniqueCode || 0,
                totalAmount: existingTrx.totalAmount,
                qrisString: existingTrx.qrisString,
                expiredAt: existingTrx.expiredAt
            };
        }

        const baseUrl = getBaseUrl(req);
        const activateLink = `${baseUrl}/api/admin/plans/activate?orderId=${encodeURIComponent(order.orderId)}&key=${encodeURIComponent(config.adminSecretKey)}`;

        const messageText = [
            `Halo Admin ArulzXD Pay, saya ingin membeli paket plan:`,
            ``,
            `• Order ID: ${order.orderId}`,
            `• Nama Akun: ${req.user.name}`,
            `• Email Akun: ${req.user.email}`,
            `• Paket Dipilih: ${selectedPlan.name} (${selectedPlan.dailyQuota.toLocaleString('id-ID')} req/hari)`,
            `• Total Harga: Rp ${selectedPlan.price.toLocaleString('id-ID')}`,
            ``,
            `Mohon konfirmasi agar paket otomatis aktif di akun saya.`
        ].join('\n');

        const waUrl = `https://wa.me/${config.adminWhatsapp}?text=${encodeURIComponent(messageText)}`;
        const tgUrl = `https://t.me/${config.adminTelegram}?text=${encodeURIComponent(messageText)}`;

        res.json({
            status: true,
            message: 'Pesanan pembelian paket berhasil dibuat.',
            order: {
                orderId: order.orderId,
                plan: order.plan,
                planName: order.planName,
                amount: order.amount,
                status: order.status,
                createdAt: order.createdAt
            },
            autoQris,
            checkoutLinks: {
                whatsapp: waUrl,
                telegram: tgUrl,
                messageText
            },
            adminActivateUrl: req.user.role === 'admin' ? activateLink : undefined
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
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

app.get('/api/admin/plans/activate', async (req, res) => {
    try {
        const { orderId, key } = req.query;
        if (!key || key !== config.adminSecretKey) {
            return res.status(403).send('<h3>Akses Ditolak: Admin Secret Key tidak valid.</h3>');
        }
        const { order, user, planSpec } = await executePlanActivation(orderId, 'Admin Link');
        return res.send(`
            <div style="font-family:sans-serif;max-width:480px;margin:40px auto;padding:24px;border:3px solid #000;background:#FAF9F2;box-shadow:6px 6px 0 #000;">
                <h2 style="margin-top:0;color:#059669;">Paket Berhasil Diaktifkan!</h2>
                <p><strong>Order ID:</strong> ${order.orderId}</p>
                <p><strong>Akun:</strong> ${user.name} (${user.email})</p>
                <p><strong>Paket Aktif:</strong> ${planSpec.name} (${planSpec.dailyQuota.toLocaleString('id-ID')} req/hari)</p>
                <p><strong>Berlaku Sampai:</strong> ${new Date(user.planExpiredAt).toLocaleDateString('id-ID')}</p>
            </div>
        `);
    } catch (err) {
        return res.status(400).send(`<h3>Gagal Aktivasi: ${err.message}</h3>`);
    }
});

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

    if (u.gopayMerchant?.isConnected) {
        const pendingList = await Transaction.find({ userId: u._id, status: 'pending' }).sort({ createdAt: -1 }).limit(3);
        for (const pTrx of pendingList) {
            await verifySingleTransaction(u, pTrx, false).catch(() => {});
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
            dailyQuotaLimit: u.dailyQuotaLimit,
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

        await verifySingleTransaction(req.user, trx, true);
        res.json({
            status: true,
            transaction: trx,
            message: trx.status === 'paid' ? 'Pembayaran ditemukan & LUNAS!' : `Status saat ini: ${trx.status.toUpperCase()}`
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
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
        const cleanQris = String(staticQris || '').trim().replace(/\s+/g, '');
        if (!cleanQris.startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant tidak valid.' });
        }

        const verified = await gobizVerifyOtp(gm.phoneNumber, gm.otpToken, otpCode);
        const decodedQr = decodeQrisPayload(cleanQris);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: gm.phoneNumber,
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName !== 'MERCHANT' ? decodedQr.merchantName : verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: cleanQris,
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
        const cleanQris = String(staticQris || '').trim().replace(/\s+/g, '');
        if (!cleanQris.startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant wajib diisi atau di-scan.' });
        }

        const verified = await gobizLoginWithPassword(email, password);
        const decodedQr = decodeQrisPayload(cleanQris);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: String(email).trim(),
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName !== 'MERCHANT' ? decodedQr.merchantName : verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: cleanQris,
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
        const cleanQris = String(staticQris || '').trim().replace(/\s+/g, '');
        if (!cleanQris.startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant wajib diisi atau di-scan.' });
        }

        const verified = await gobizConnectWithToken(accessToken, refreshToken);
        const decodedQr = decodeQrisPayload(cleanQris);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: 'Token Session',
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName !== 'MERCHANT' ? decodedQr.merchantName : verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: cleanQris,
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
   4. PUBLIC PAYMENT GATEWAY API (/api/v1/qris/*) — TANPA FEE & SCANNABLE
   ========================================================================= */
async function handleCreateDynamicQris(req, res) {
    try {
        const user = req.merchantUser;
        const inputStaticQr = String(req.body?.static_qr || req.query?.static_qr || user.gopayMerchant?.staticQris || '').trim();

        if (!inputStaticQr) {
            return res.status(400).json({
                status: false,
                message: 'Akun GoPay Merchant belum terhubung di dashboard.'
            });
        }

        const rawAmount = req.body?.amount ?? req.query?.amount ?? 0;
        const amount = Math.round(Number(rawAmount));
        const referenceId = String(req.body?.reference_id || req.query?.reference_id || '').trim();
        // Default TANPA fee & TANPA kode unik kecuali eksplisit diminta unique_code: true
        const useUniqueCode = req.body?.unique_code === true || req.query?.unique_code === 'true';
        const expiryMinutes = Math.min(Math.max(Number(req.body?.expiry_minutes || req.query?.expiry_minutes || 15), 5), 60);

        if (!amount || amount < 100) {
            return res.status(400).json({ status: false, message: 'Minimal nominal transaksi adalah Rp 100.' });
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

        const totalAmount = amount + uniqueCode;
        const qrisString = generateDynamicQris(inputStaticQr, totalAmount);
        const decodedInfo = decodeQrisPayload(qrisString);
        const resolvedMerchantName = user.gopayMerchant?.merchantName || decodedInfo.merchantName || 'ARULZXD PAY';
        const invoiceId = 'INV-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
        const expiredAt = new Date(Date.now() + expiryMinutes * 60 * 1000);

        const trx = await Transaction.create({
            invoiceId,
            userId: user._id,
            referenceId,
            amount,
            uniqueCode,
            totalAmount,
            qrisString,
            status: 'pending',
            expiredAt
        });

        const responseData = {
            invoice_id: trx.invoiceId,
            invoiceId: trx.invoiceId,
            reference_id: trx.referenceId,
            merchant_name: resolvedMerchantName,
            amount: trx.amount,
            fee: 0,
            unique_code: trx.uniqueCode,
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
        res.status(500).json({ status: false, message: err.message });
    }
}

// Mendukung POST dan GET (kompatibel penuh dengan format Gorekk / QRIS V3)
app.post('/api/v1/qris/create', requireApiKey, handleCreateDynamicQris);
app.get('/api/v1/qris/create', requireApiKey, handleCreateDynamicQris);

async function handleCheckInvoiceStatus(req, res) {
    try {
        const user = req.merchantUser;
        const invoiceId = String(req.params.invoiceId || req.query.invoice_id || req.query.invoiceId || '').trim();
        if (!invoiceId) {
            return res.status(400).json({ status: false, message: 'Parameter invoice_id wajib diisi.' });
        }

        const trx = await Transaction.findOne({
            invoiceId,
            userId: user._id
        });

        if (!trx) {
            return res.status(404).json({ status: false, message: 'Invoice tidak ditemukan.' });
        }

        await verifySingleTransaction(user, trx, false);

        const responseData = {
            invoice_id: trx.invoiceId,
            invoiceId: trx.invoiceId,
            reference_id: trx.referenceId,
            merchant_name: user.gopayMerchant?.merchantName || 'ARULZXD PAY',
            amount: trx.amount,
            fee: 0,
            unique_code: trx.uniqueCode || 0,
            total_amount: trx.totalAmount,
            status: trx.status,
            is_paid: trx.status === 'paid',
            gopay_trx_id: trx.gopayTrxId || null,
            customer_name: trx.customerName || null,
            paid_at: trx.paidAt,
            expired_at: trx.expiredAt,
            qris_string: trx.qrisString,
            qris: trx.qrisString,
            qr_string: trx.qrisString
        };

        res.json({
            status: true,
            ...responseData,
            data: responseData
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
}

app.get('/api/v1/qris/invoice/:invoiceId', requireApiKey, handleCheckInvoiceStatus);
app.get('/api/v1/qris/invoice', requireApiKey, handleCheckInvoiceStatus);

app.post('/api/v1/qris/decode', requireApiKey, (req, res) => {
    try {
        const { qris_string } = req.body;
        if (!qris_string) {
            return res.status(400).json({ status: false, message: 'Parameter qris_string wajib diisi.' });
        }
        const decoded = decodeQrisPayload(qris_string);
        res.json({ status: true, data: decoded });
    } catch (err) {
        res.status(400).json({ status: false, message: err.message });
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
        await verifySingleTransaction(user, trx, false);
        if (trx.status === 'paid') paid++;
    }
    return { checked, paid };
}

app.get('/api/cron/check-payments', async (req, res) => {
    try {
        const result = await runBackgroundPaymentScanner();
        res.json({ status: true, ...result });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.get('/', (req, res) => res.sendFile(path.join(publicDir, 'index.html')));
app.get('/login', (req, res) => res.sendFile(path.join(publicDir, 'login.html')));
app.get('/profile', (req, res) => res.sendFile(path.join(publicDir, 'profile.html')));
app.get('/dashboard', (req, res) => res.sendFile(path.join(publicDir, 'dashboard.html')));
app.get('/console', (req, res) => res.sendFile(path.join(publicDir, 'console.html')));
app.get('/docs', (req, res) => res.sendFile(path.join(publicDir, 'docs.html')));

if (!process.env.VERCEL) {
    setInterval(() => {
        runBackgroundPaymentScanner().catch(() => {});
    }, 15000);

    app.listen(config.port, () => {
        console.log(`ArulzXD Pay Gateway berjalan di http://localhost:${config.port}`);
    });
}

export default app;
