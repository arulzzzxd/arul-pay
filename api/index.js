import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';

import { config, PLANS } from '../lib/config.js';
import { connectDB } from '../lib/db.js';
import { User, Transaction, PlanOrder, ApiLog } from '../lib/models.js';
import {
    convertStaticToDynamicQris,
    decodeQrisPayload,
    gobizRequestOtp,
    gobizVerifyOtp,
    checkGopayIncomingPayment
} from '../lib/gopay.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.join(__dirname, '..', 'public');

const app = express();
app.set('trust proxy', 1);

const GOOGLE_CLIENT_ID = config.googleClientId || '';
const GOOGLE_CLIENT_SECRET = config.googleClientSecret || '';

function getAppBaseUrl(req) {
    if (process.env.BASE_URL) return process.env.BASE_URL.replace(/\/$/, '');
    const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
    const host = req.headers['x-forwarded-host'] || req.get('host');
    return `${proto}://${host}`;
}

function getGoogleCallbackUrl(req) {
    return (config.googleCallbackUrl || `${getAppBaseUrl(req)}/auth/google/callback`).trim();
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
    const isSecure = Boolean(config.isProd);
    res.cookie('axp_session', token, {
        httpOnly: true,
        secure: isSecure,
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000
    });
    return token;
}

async function syncUserSubscriptionAndQuota(user) {
    let dirty = false;
    const now = new Date();

    // Cek masa aktif plan berbayar
    if (user.plan !== 'free' && user.planExpiredAt && new Date(user.planExpiredAt).getTime() <= now.getTime()) {
        user.plan = 'free';
        user.planExpiredAt = null;
        user.dailyQuotaLimit = PLANS.free.dailyQuota;
        dirty = true;
    }

    // Pastikan dailyQuotaLimit sesuai plan aktif
    const expectedLimit = PLANS[user.plan]?.dailyQuota || PLANS.free.dailyQuota;
    if (user.dailyQuotaLimit !== expectedLimit) {
        user.dailyQuotaLimit = expectedLimit;
        dirty = true;
    }

    // Reset kuota harian tiap ganti tanggal UTC
    const today = now.toISOString().slice(0, 10);
    if (user.quotaResetDate !== today) {
        user.dailyQuotaUsed = 0;
        user.quotaResetDate = today;
        dirty = true;
    }

    if (dirty) await user.save();
}

async function requireUser(req, res, next) {
    try {
        const token = req.cookies?.axp_session || (req.headers.authorization || '').replace('Bearer ', '');
        if (!token) return res.status(401).json({ status: false, message: 'Sesi tidak valid. Silakan login.' });

        const decoded = jwt.verify(token, config.jwtSecret);
        const user = await User.findById(decoded.uid);
        if (!user) return res.status(401).json({ status: false, message: 'Akun tidak ditemukan.' });

        await syncUserSubscriptionAndQuota(user);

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

    await syncUserSubscriptionAndQuota(user);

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
            message: `Kuota API harian (${user.dailyQuotaLimit} request/hari) telah habis. Upgrade paket untuk menambah kuota.`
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
        unique_code: trx.uniqueCode,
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

/* =========================================================================
   1. AUTH ROUTES (EMAIL+PASSWORD & GOOGLE OAUTH)
   ========================================================================= */
app.get('/api/auth/config', (req, res) => {
    res.json({
        status: true,
        googleEnabled: Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET),
        plans: PLANS,
        contacts: {
            whatsapp: config.whatsappAdmin,
            telegram: config.telegramAdmin
        }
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
        const user = await User.create({
            name: name.trim(),
            email: email.toLowerCase().trim(),
            passwordHash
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
    const isSecure = Boolean(config.isProd);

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
            user = await User.create({
                name: displayName,
                email,
                googleId: String(userData.id),
                avatar: userData.picture || ''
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
   2. DASHBOARD, PROFILE, MERCHANT LINKING & MANUAL PLAN ORDER
   ========================================================================= */
app.get('/api/dashboard/me', requireUser, async (req, res) => {
    const u = req.user;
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
            createdAt: u.createdAt,
            plan: u.plan,
            planExpiredAt: u.planExpiredAt,
            planInfo: PLANS[u.plan],
            dailyQuotaLimit: u.dailyQuotaLimit,
            dailyQuotaUsed: u.dailyQuotaUsed,
            apiKey: u.apiKey,
            webhookUrl: u.webhookUrl,
            webhookSecret: u.webhookSecret,
            gopayMerchant: {
                isConnected: u.gopayMerchant.isConnected,
                phoneNumber: u.gopayMerchant.phoneNumber,
                merchantId: u.gopayMerchant.merchantId,
                merchantName: u.gopayMerchant.merchantName,
                hasStaticQris: Boolean(u.gopayMerchant.staticQris)
            }
        },
        plans: PLANS,
        contacts: {
            whatsapp: config.whatsappAdmin,
            telegram: config.telegramAdmin
        },
        summary: {
            totalVolume: totalPaidAgg[0]?.totalVolume || 0,
            totalPaidCount: totalPaidAgg[0]?.count || 0
        },
        recentTransactions,
        planOrders,
        dailyLogs,
        recentLogs
    });
});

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
        if (!gm.otpToken || !gm.phoneNumber) {
            return res.status(400).json({ status: false, message: 'Silakan minta kode OTP terlebih dahulu.' });
        }
        if (!staticQris || !String(staticQris).trim().startsWith('000201')) {
            return res.status(400).json({ status: false, message: 'String QRIS Statis GoPay Merchant tidak valid.' });
        }

        const verified = await gobizVerifyOtp(gm.phoneNumber, gm.otpToken, otpCode);
        const decodedQr = decodeQrisPayload(staticQris);

        req.user.gopayMerchant = {
            isConnected: true,
            phoneNumber: gm.phoneNumber,
            merchantId: verified.merchantId,
            merchantName: decodedQr.merchantName || verified.merchantName,
            accessToken: verified.accessToken,
            refreshToken: verified.refreshToken,
            tokenExpiresAt: new Date(Date.now() + (verified.expiresIn - 120) * 1000),
            staticQris: String(staticQris).trim(),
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
    const { name, webhookUrl, regenerateApiKey } = req.body;
    if (typeof name === 'string' && name.trim().length >= 2) {
        req.user.name = name.trim();
    }
    if (typeof webhookUrl === 'string') {
        req.user.webhookUrl = webhookUrl.trim();
    }
    if (regenerateApiKey) {
        req.user.apiKey = 'axp_live_' + crypto.randomBytes(24).toString('hex');
    }
    await req.user.save();
    res.json({
        status: true,
        name: req.user.name,
        apiKey: req.user.apiKey,
        webhookUrl: req.user.webhookUrl,
        message: 'Pengaturan akun berhasil disimpan.'
    });
});

/* =========================================================================
   2B. PEMBELIAN PLAN (WAJIB BELI DULU -> MANUAL WA/TELEGRAM -> AKTIF OTOMATIS)
   ========================================================================= */
app.post('/api/dashboard/plan', requireUser, async (req, res) => {
    const { plan } = req.body;
    if (!PLANS[plan]) {
        return res.status(400).json({ status: false, message: 'Paket tidak ditemukan.' });
    }

    // Hanya paket gratis yang bisa langsung dipilih tanpa pembelian
    if (plan === 'free') {
        req.user.plan = 'free';
        req.user.dailyQuotaLimit = PLANS.free.dailyQuota;
        req.user.planExpiredAt = null;
        await req.user.save();
        return res.json({ status: true, message: 'Paket diubah ke Starter Free (100 request/hari).' });
    }

    // Untuk paket berbayar (pro / business), wajib melakukan pembelian terlebih dahulu
    return res.status(402).json({
        status: false,
        requiresPurchase: true,
        message: `Paket ${PLANS[plan].name} (Rp ${PLANS[plan].price.toLocaleString('id-ID')}) harus dibeli terlebih dahulu sebelum aktif.`
    });
});

app.post('/api/dashboard/plan/order', requireUser, async (req, res) => {
    try {
        const { plan, channel } = req.body;
        if (!plan || !PLANS[plan] || plan === 'free') {
            return res.status(400).json({ status: false, message: 'Pilih paket Pro Merchant atau Business Scale.' });
        }

        const planSpec = PLANS[plan];
        const paymentChannel = ['whatsapp', 'telegram'].includes(channel) ? channel : 'manual';

        // Cek apakah sudah ada order pending untuk plan yang sama dalam 24 jam terakhir
        let order = await PlanOrder.findOne({
            userId: req.user._id,
            plan,
            status: 'pending',
            createdAt: { $gte: new Date(Date.now() - 24 * 60 * 60 * 1000) }
        });

        if (!order) {
            const orderId = 'PLAN-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
            order = await PlanOrder.create({
                orderId,
                userId: req.user._id,
                userEmail: req.user.email,
                userName: req.user.name,
                plan,
                planName: planSpec.name,
                amount: planSpec.price,
                dailyQuota: planSpec.dailyQuota,
                durationDays: planSpec.durationDays || 30,
                paymentChannel,
                status: 'pending'
            });
        } else if (paymentChannel !== 'manual' && order.paymentChannel !== paymentChannel) {
            order.paymentChannel = paymentChannel;
            await order.save();
        }

        const orderMessage = [
            `Halo Admin ArulzXD Pay, saya ingin membeli paket langganan:`,
            ``,
            `• Order ID: ${order.orderId}`,
            `• Paket: ${order.planName} (${order.dailyQuota.toLocaleString('id-ID')} req/hari)`,
            `• Harga: Rp ${order.amount.toLocaleString('id-ID')} / 30 hari`,
            `• Nama Akun: ${req.user.name}`,
            `• Email Akun: ${req.user.email}`,
            ``,
            `Mohon info metode pembayaran agar paket segera aktif di akun saya. Terima kasih!`
        ].join('\n');

        const encodedMsg = encodeURIComponent(orderMessage);
        const whatsappUrl = `https://wa.me/${config.whatsappAdmin}?text=${encodedMsg}`;
        const telegramUrl = `https://t.me/${config.telegramAdmin}?text=${encodedMsg}`;

        res.json({
            status: true,
            order,
            orderMessage,
            whatsappUrl,
            telegramUrl,
            contacts: {
                whatsapp: config.whatsappAdmin,
                telegram: config.telegramAdmin
            }
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

/* Endpoint Aktivasi Plan oleh Admin setelah pembayaran manual WA/Telegram diterima */
app.post('/api/admin/activate-plan', async (req, res) => {
    try {
        const adminKey = req.headers['x-admin-key'] || req.body.adminSecret;
        if (!adminKey || adminKey !== config.adminSecret) {
            return res.status(401).json({ status: false, message: 'Unauthorized: ADMIN_SECRET tidak valid.' });
        }

        const { orderId, email, plan } = req.body;
        let targetUser = null;
        let targetPlanKey = plan;
        let orderDoc = null;

        if (orderId) {
            orderDoc = await PlanOrder.findOne({ orderId: String(orderId).trim() });
            if (!orderDoc) {
                return res.status(404).json({ status: false, message: 'Order ID tidak ditemukan.' });
            }
            targetUser = await User.findById(orderDoc.userId);
            targetPlanKey = orderDoc.plan;
        } else if (email && PLANS[plan] && plan !== 'free') {
            targetUser = await User.findOne({ email: String(email).toLowerCase().trim() });
            targetPlanKey = plan;
        } else {
            return res.status(400).json({
                status: false,
                message: 'Sertakan orderId atau kombinasi email + plan (pro/business).'
            });
        }

        if (!targetUser) {
            return res.status(404).json({ status: false, message: 'Akun user tidak ditemukan.' });
        }

        const planSpec = PLANS[targetPlanKey];
        const durationDays = planSpec.durationDays || 30;
        const baseTime =
            targetUser.plan === targetPlanKey && targetUser.planExpiredAt && new Date(targetUser.planExpiredAt) > new Date()
                ? new Date(targetUser.planExpiredAt).getTime()
                : Date.now();
        const expiredAt = new Date(baseTime + durationDays * 24 * 60 * 60 * 1000);

        targetUser.plan = targetPlanKey;
        targetUser.dailyQuotaLimit = planSpec.dailyQuota;
        targetUser.planExpiredAt = expiredAt;
        await targetUser.save();

        if (orderDoc) {
            orderDoc.status = 'paid';
            orderDoc.paidAt = new Date();
            orderDoc.expiredAt = expiredAt;
            orderDoc.activatedBy = 'admin';
            await orderDoc.save();
        } else {
            await PlanOrder.create({
                orderId: 'PLAN-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase(),
                userId: targetUser._id,
                userEmail: targetUser.email,
                userName: targetUser.name,
                plan: targetPlanKey,
                planName: planSpec.name,
                amount: planSpec.price,
                dailyQuota: planSpec.dailyQuota,
                durationDays,
                paymentChannel: 'manual',
                status: 'paid',
                activatedBy: 'admin',
                paidAt: new Date(),
                expiredAt
            });
        }

        return res.json({
            status: true,
            message: `Paket ${planSpec.name} berhasil diaktifkan untuk ${targetUser.email} hingga ${expiredAt.toLocaleDateString('id-ID')}.`,
            user: {
                email: targetUser.email,
                plan: targetUser.plan,
                dailyQuotaLimit: targetUser.dailyQuotaLimit,
                planExpiredAt: targetUser.planExpiredAt
            }
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

/* =========================================================================
   3. PUBLIC PAYMENT GATEWAY API (/api/v1/qris/*)
   ========================================================================= */
app.post('/api/v1/qris/create', requireApiKey, async (req, res) => {
    try {
        const user = req.merchantUser;
        if (!user.gopayMerchant.isConnected || !user.gopayMerchant.staticQris) {
            return res.status(400).json({
                status: false,
                message: 'Akun GoPay Merchant belum terhubung di dashboard.'
            });
        }

        const amount = Math.round(Number(req.body.amount || 0));
        const referenceId = String(req.body.reference_id || '').trim();
        const useUniqueCode = req.body.unique_code !== false;
        const expiryMinutes = Math.min(Math.max(Number(req.body.expiry_minutes || 15), 5), 60);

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
        const qrisString = convertStaticToDynamicQris(user.gopayMerchant.staticQris, totalAmount);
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

        res.json({
            status: true,
            data: {
                invoice_id: trx.invoiceId,
                reference_id: trx.referenceId,
                merchant_name: user.gopayMerchant.merchantName,
                amount: trx.amount,
                unique_code: trx.uniqueCode,
                total_amount: trx.totalAmount,
                status: trx.status,
                qris_string: trx.qrisString,
                expired_at: trx.expiredAt
            }
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

app.get('/api/v1/qris/invoice/:invoiceId', requireApiKey, async (req, res) => {
    try {
        const user = req.merchantUser;
        const trx = await Transaction.findOne({
            invoiceId: req.params.invoiceId,
            userId: user._id
        });

        if (!trx) {
            return res.status(404).json({ status: false, message: 'Invoice tidak ditemukan.' });
        }

        if (trx.status === 'pending' && new Date(trx.expiredAt).getTime() <= Date.now()) {
            trx.status = 'expired';
            await trx.save();
        }

        if (trx.status === 'pending') {
            const matchResult = await checkGopayIncomingPayment(user, trx.totalAmount, trx.createdAt);
            if (matchResult.matched) {
                trx.status = 'paid';
                trx.gopayTrxId = matchResult.gopayTrxId;
                trx.customerName = matchResult.customerName;
                trx.paidAt = matchResult.paidAt;
                await trx.save();

                await dispatchMerchantWebhook(user, trx);
            }
        }

        res.json({
            status: true,
            data: {
                invoice_id: trx.invoiceId,
                reference_id: trx.referenceId,
                amount: trx.amount,
                unique_code: trx.uniqueCode,
                total_amount: trx.totalAmount,
                status: trx.status,
                gopay_trx_id: trx.gopayTrxId || null,
                customer_name: trx.customerName || null,
                paid_at: trx.paidAt,
                expired_at: trx.expiredAt,
                qris_string: trx.qrisString
            }
        });
    } catch (err) {
        res.status(500).json({ status: false, message: err.message });
    }
});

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

app.get('/', (req, res) => res.sendFile(path.join(publicDir, 'index.html')));
app.get('/login', (req, res) => res.sendFile(path.join(publicDir, 'login.html')));
app.get('/dashboard', (req, res) => res.sendFile(path.join(publicDir, 'dashboard.html')));
app.get('/console', (req, res) => res.sendFile(path.join(publicDir, 'console.html')));
app.get('/docs', (req, res) => res.sendFile(path.join(publicDir, 'docs.html')));
app.get('/profile', (req, res) => res.sendFile(path.join(publicDir, 'profile.html')));

if (!process.env.VERCEL) {
    app.listen(config.port, () => {
        console.log(`ArulzXD Pay Gateway berjalan di http://localhost:${config.port}`);
    });
}

export default app;
