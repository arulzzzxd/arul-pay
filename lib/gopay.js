import axios from 'axios';
import crypto from 'crypto';
import { User } from './models.js';

const GOBIZ_AUTH_BASE = 'https://accounts.go-jek.com';
const GOBIZ_API_BASE = 'https://api.gobiz.co.id';
const GOBIZ_CLIENT_ID = 'go-biz-web-dashboard';

const gobizHttp = axios.create({
    timeout: 8000,
    headers: {
        'Accept': 'application/json, text/plain, */*',
        'Content-Type': 'application/json',
        'Origin': 'https://portal.gofoodmerchant.co.id',
        'Referer': 'https://portal.gofoodmerchant.co.id/',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'x-appid': 'go-biz-web-dashboard',
        'x-platform': 'Web',
        'x-deviceos': 'Web'
    }
});

function normalizePhone(phone) {
    let p = String(phone || '').replace(/[^0-9]/g, '');
    if (p.startsWith('0')) p = '62' + p.slice(1);
    if (!p.startsWith('62')) p = '62' + p;
    return p;
}

export async function gobizRequestOtp(phoneNumber) {
    const phone = normalizePhone(phoneNumber);
    if (phone.length < 10) {
        throw new Error('Nomor HP GoBiz tidak valid.');
    }
    const uuid = crypto.randomUUID();
    const res = await gobizHttp.post(`${GOBIZ_AUTH_BASE}/goid/login/request`, {
        client_id: GOBIZ_CLIENT_ID,
        client_secret: '',
        data: {
            phone_number: '+' + phone,
            country_code: 'ID'
        }
    }, {
        headers: { 'x-uniqueid': uuid }
    });

    const otpToken = res.data?.data?.otp_token || res.data?.otp_token || '';
    if (!otpToken) {
        throw new Error(res.data?.errors?.[0]?.message || 'Gagal meminta OTP dari server GoBiz.');
    }
    return { phoneNumber: phone, otpToken };
}

export async function gobizVerifyOtp(otpToken, otpCode) {
    if (!otpToken) throw new Error('Sesi OTP tidak ditemukan. Klik Kirim OTP ulang.');
    const res = await gobizHttp.post(`${GOBIZ_AUTH_BASE}/goid/token`, {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: 'otp',
        data: {
            otp_token: otpToken,
            otp: String(otpCode || '').trim()
        }
    });
    const accessToken = res.data?.access_token || res.data?.data?.access_token || '';
    const refreshToken = res.data?.refresh_token || res.data?.data?.refresh_token || '';
    if (!accessToken) {
        throw new Error(res.data?.errors?.[0]?.message || 'Kode OTP salah atau kedaluwarsa.');
    }
    const profile = await fetchGobizMerchantProfile(accessToken).catch(() => ({}));
    return { accessToken, refreshToken, ...profile };
}

export async function gobizLoginWithPassword(email, password) {
    const res = await gobizHttp.post(`${GOBIZ_AUTH_BASE}/goid/token`, {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: 'password',
        data: {
            email: String(email || '').trim(),
            password: String(password || '')
        }
    });
    const accessToken = res.data?.access_token || res.data?.data?.access_token || '';
    const refreshToken = res.data?.refresh_token || res.data?.data?.refresh_token || '';
    if (!accessToken) {
        throw new Error(res.data?.errors?.[0]?.message || 'Email atau password GoBiz salah.');
    }
    const profile = await fetchGobizMerchantProfile(accessToken).catch(() => ({}));
    return { accessToken, refreshToken, ...profile };
}

export async function refreshGobizAccessToken(refreshToken) {
    if (!refreshToken) return null;
    const res = await gobizHttp.post(`${GOBIZ_AUTH_BASE}/goid/token`, {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: 'refresh_token',
        data: { refresh_token: refreshToken }
    });
    const accessToken = res.data?.access_token || res.data?.data?.access_token || '';
    const newRefresh = res.data?.refresh_token || res.data?.data?.refresh_token || refreshToken;
    if (!accessToken) return null;
    return { accessToken, refreshToken: newRefresh };
}

export async function gobizConnectWithToken(rawAccess, rawRefresh = '') {
    let accessToken = String(rawAccess || '').trim();
    let refreshToken = String(rawRefresh || '').trim();

    if (accessToken.startsWith('{')) {
        try {
            const parsed = JSON.parse(accessToken);
            accessToken = parsed.access_token || parsed.data?.access_token || '';
            if (!refreshToken) {
                refreshToken = parsed.refresh_token || parsed.data?.refresh_token || '';
            }
        } catch {
            throw new Error('Format JSON Token GoBiz tidak valid.');
        }
    }

    if (!accessToken && refreshToken) {
        const refreshed = await refreshGobizAccessToken(refreshToken);
        if (refreshed) {
            accessToken = refreshed.accessToken;
            refreshToken = refreshed.refreshToken;
        }
    }

    if (!accessToken) {
        throw new Error('Access Token GoBiz tidak valid.');
    }

    const profile = await fetchGobizMerchantProfile(accessToken).catch(() => ({}));
    return { accessToken, refreshToken, ...profile };
}

export async function fetchGobizMerchantProfile(accessToken) {
    const res = await gobizHttp.get(`${GOBIZ_API_BASE}/v1/users/me`, {
        headers: { Authorization: `Bearer ${accessToken}` }
    });
    const user = res.data?.user || res.data?.data || res.data || {};
    const merchant = user.merchant || (Array.isArray(user.merchants) ? user.merchants[0] : {}) || {};
    return {
        merchantId: String(merchant.id || user.merchant_id || ''),
        merchantName: String(merchant.name || user.name || ''),
        phoneNumber: normalizePhone(user.phone_number || user.phone || '')
    };
}

// Cache hasil mutasi per user selama 4 detik agar polling bersamaan tidak menembak GoBiz berulang kali
const recentJournalCache = new Map();
const inflightJournalPromises = new Map();

async function fetchRecentGobizJournals(user) {
    const uid = String(user._id);
    const cached = recentJournalCache.get(uid);
    if (cached && Date.now() - cached.ts < 4000) {
        return cached.items;
    }

    if (inflightJournalPromises.has(uid)) {
        return inflightJournalPromises.get(uid);
    }

    const task = (async () => {
        let token = user.gopayMerchant?.accessToken || '';
        const refresh = user.gopayMerchant?.refreshToken || '';
        if (!token && !refresh) return [];

        const fromIso = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const toIso = new Date(Date.now() + 5 * 60 * 1000).toISOString();

        const queryJournals = async (bearer) => {
            const res = await gobizHttp.post(
                `${GOBIZ_API_BASE}/journals/search`,
                {
                    from: 0,
                    size: 30,
                    sort: { time: { order: 'desc' } },
                    included_categories: { incoming: ['transaction_share', 'action'] },
                    query: [
                        {
                            clauses: [
                                {
                                    op: 'not',
                                    clauses: [{ field: 'metadata.source', op: 'in', value: ['GOSAVE_ONLINE', 'GoSave', 'GODEALS_ONLINE'] }]
                                },
                                {
                                    op: 'or',
                                    clauses: [
                                        { field: 'metadata.transaction.status', op: 'in', value: ['settlement', 'capture', 'success'] },
                                        { field: 'status', op: 'in', value: ['settlement', 'SUCCESS', 'COMPLETED'] }
                                    ]
                                },
                                {
                                    field: 'time',
                                    op: 'gte',
                                    value: fromIso
                                },
                                {
                                    field: 'time',
                                    op: 'lte',
                                    value: toIso
                                }
                            ],
                            op: 'and'
                        }
                    ]
                },
                { headers: { Authorization: `Bearer ${bearer}` } }
            );
            return res.data?.hits || res.data?.data?.hits || res.data?.journals || [];
        };

        try {
            const hits = await queryJournals(token);
            recentJournalCache.set(uid, { ts: Date.now(), items: hits });
            return hits;
        } catch (err) {
            if (err.response?.status === 401 && refresh) {
                const refreshed = await refreshGobizAccessToken(refresh).catch(() => null);
                if (refreshed?.accessToken) {
                    user.gopayMerchant.accessToken = refreshed.accessToken;
                    user.gopayMerchant.refreshToken = refreshed.refreshToken;
                    user.gopayMerchant.tokenUpdatedAt = new Date();
                    // Update token secara atomik tanpa full user.save()
                    await User.updateOne(
                        { _id: user._id },
                        {
                            $set: {
                                'gopayMerchant.accessToken': refreshed.accessToken,
                                'gopayMerchant.refreshToken': refreshed.refreshToken,
                                'gopayMerchant.tokenUpdatedAt': new Date()
                            }
                        }
                    );
                    const retryHits = await queryJournals(refreshed.accessToken).catch(() => []);
                    recentJournalCache.set(uid, { ts: Date.now(), items: retryHits });
                    return retryHits;
                }
            }
            return [];
        } finally {
            inflightJournalPromises.delete(uid);
        }
    })();

    inflightJournalPromises.set(uid, task);
    return task;
}

export async function checkGopayIncomingPayment(user, transaction) {
    if (!user?.gopayMerchant?.isConnected) {
        return { paid: false };
    }
    const hits = await fetchRecentGobizJournals(user);
    if (!Array.isArray(hits) || !hits.length) {
        return { paid: false };
    }

    const expectedAmount = Math.round(Number(transaction.totalAmount || transaction.amount || 0));
    const createdTs = new Date(transaction.createdAt).getTime() - 60 * 1000;

    for (const h of hits) {
        const rawAmt = Number(
            h.amount ??
            h.metadata?.transaction?.gross_amount ??
            h.metadata?.gross_amount ??
            0
        );
        const normalizedAmt = rawAmt >= 100 && Number.isInteger(rawAmt) && rawAmt % 100 === 0 && expectedAmount < rawAmt / 10
            ? Math.round(rawAmt / 100)
            : Math.round(rawAmt);

        const txTime = new Date(h.time || h.created_at || h.metadata?.transaction?.transaction_time || Date.now()).getTime();
        if (normalizedAmt === expectedAmount && txTime >= createdTs) {
            const refId = String(h.id || h.reference_id || h.metadata?.transaction?.order_id || '');
            return { paid: true, refId };
        }
    }

    return { paid: false };
}
