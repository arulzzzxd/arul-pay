import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import { OAuth2Client } from 'google-auth-library';

import { config, PLANS } from '../lib/config.js';
import { connectDB } from '../lib/db.js';
import { User, Transaction, ApiLog } from '../lib/models.js';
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
const googleClient = new OAuth2Client(config.googleClientId);

app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(publicDir));

app.use('/api', async (req, res, next) => {
    try {
        await connectDB();
        next();
    } catch (err) {
        res.status(500).json({ status: false, message: 'Database connection error: ' + err.message });
    }
});

function setAuthCookie(res, userId) {
    const token = jwt.sign({ uid: userId }, config.jwtSecret, { expiresIn: '7d' });
    res.cookie('axp_session', token, {
        httpOnly: true,
        secure: config.isProd,
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000
    });
    return token;
}

async function requireUser(req, res, next) {
    try {
        const token = req.cookies?.axp_session || (req.headers.authorization || '').replace('Bearer ', '');
        if (!token) return res.status(401).json({ status: false, message: 'Sesi tidak valid. Silakan login.' });

        const decoded = jwt.verify(token, config.jwtSecret);
        const user = await User.findById(decoded.uid);
        if (!user) return res.status(401).json({ status: false, message: 'Akun tidak ditemukan.' });

        const today = new Date().toISOString().slice(0, 10);
        if (user.quotaResetDate !== today) {
            user.dailyQuotaUsed = 0;
            user.quotaResetDate = today;
            await user.save();
        }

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

    const today = new Date().toISOString().slice(0, 10);
    if (user.quotaResetDate !== today) {
        user.dailyQuotaUsed = 0;
        user.quotaResetDate = today;
    }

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
    res.json({ status: true, googleClientId: config.googleClientId });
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

app.post('/api/auth/google', async (req, res) => {
    try {
        const { credential } = req.body;
        if (!credential || !config.googleClientId) {
            return res.status(400).json({ status: false, message: 'Google Client ID belum dikonfigurasi.' });
        }

        const ticket = await googleClient.verifyIdToken({
            idToken: credential,
            audience: config.googleClientId
        });
        const payload = ticket.getPayload();
        const email = payload.email.toLowerCase();

        let user = await User.findOne({ email });
        if (!user) {
            user = await User.create({
                name: payload.name || email.split('@')[0],
                email,
                googleId: payload.sub,
                avatar: payload.picture || ''
            });
        } else if (!user.googleId) {
            user.googleId = payload.sub;
            if (payload.picture) user.avatar = payload.picture;
            await user.save();
        }

        setAuthCookie(res, user._id);
        res.json({ status: true, message: 'Login Google berhasil!' });
    } catch (err) {
        res.status(401).json({ status: false, message: 'Verifikasi Google gagal: ' + err.message });
    }
});

app.post('/api/auth/logout', (req, res) => {
    res.clearCookie('axp_session');
    res.json({ status: true });
});

/* =========================================================================
   2. DASHBOARD, MERCHANT LINKING, STATISTIK & PRICE PLAN
   ========================================================================= */
app.get('/api/dashboard/me', requireUser, async (req, res) => {
    const u = req.user;
    const recentTransactions = await Transaction.find({ userId: u._id }).sort({ createdAt: -1 }).limit(15);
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
            plan: u.plan,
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
        summary: {
            totalVolume: totalPaidAgg[0]?.totalVolume || 0,
            totalPaidCount: totalPaidAgg[0]?.count || 0
        },
        recentTransactions,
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
    req.user.plan = plan;
    req.user.dailyQuotaLimit = PLANS[plan].dailyQuota;
    req.user.planExpiredAt = plan === 'free' ? null : new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
    await req.user.save();
    res.json({ status: true, message: `Paket berhasil diubah ke ${PLANS[plan].name}.` });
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

if (!process.env.VERCEL) {
    app.listen(config.port, () => {
        console.log(`ArulzXD Pay Gateway berjalan di http://localhost:${config.port}`);
    });
}

export default app;
