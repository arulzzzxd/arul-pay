import axios from 'axios';
import https from 'node:https';
import crypto from 'crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { config } from './config.js';
import { User, Transaction, PlanOrder } from './models.js';

const execFileAsync = promisify(execFile);

const GOBIZ_API_BASE = (config.gobizBaseUrl || process.env.GOBIZ_API_BASE || 'https://api.gobiz.co.id').replace(/\/$/, '');
const GOBIZ_AUTH_BASE = (config.gobizOauthUrl || GOBIZ_API_BASE).replace(/\/$/, '');
const GOBIZ_CLIENT_ID = config.gobizClientId || 'go-biz-web-new';
const GOBIZ_PORTAL_URL = (process.env.GOBIZ_PORTAL_URL || 'https://portal.gofoodmerchant.co.id').replace(/\/$/, '');
const GOBIZ_VERSION_RE = /platform-v\d+(?:\.\d+){1,3}-[0-9a-f]{6,12}/g;
let gobizAppVersion = config.gobizAppVersion || 'platform-v3.107.0-94ce5d57';
let gobizVersionCheckedAt = 0;
let gobizVersionPromise = null;

const GOBIZ_USER_AGENT = process.env.GOBIZ_USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';

const ipv4KeepAliveAgent = new https.Agent({
    keepAlive: true,
    family: 4,
    maxSockets: 50
});

function getGobizHeaders(uniqueId = crypto.randomUUID(), accessToken = '', extra = {}) {
    const headers = {
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7',
        'Authentication-Type': 'go-id',
        'Connection': 'keep-alive',
        'Content-Type': 'application/json',
        'Gojek-Country-Code': 'ID',
        'Gojek-Timezone': 'Asia/Jakarta',
        'Origin': 'https://portal.gofoodmerchant.co.id',
        'Referer': 'https://portal.gofoodmerchant.co.id/',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'cross-site',
        'User-Agent': GOBIZ_USER_AGENT,
        'X-AppVersion': gobizAppVersion,
        'X-PhoneMake': 'Windows 10 64-bit',
        'X-PhoneModel': 'Chrome 134.0.0.0 on Windows 10 64-bit',
        'X-Platform': 'Web',
        'X-User-Locale': 'id-ID',
        'X-User-Type': 'merchant',
        'sec-ch-ua': '"Chromium";v="134", "Not:A-Brand";v="24", "Google Chrome";v="134"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Windows"',
        'x-DeviceOS': 'Web',
        'x-appId': 'go-biz-web-dashboard',
        'x-uniqueid': uniqueId,
        ...extra
    };

    // Jangan kirim header Authorization kosong saat belum login
    if (accessToken) {
        headers['Authorization'] = `Bearer ${accessToken}`;
    } else {
        delete headers['Authorization'];
    }

    return headers;
}

function normalizePhone(phone) {
    let p = String(phone || '').replace(/[^0-9]/g, '');
    if (p.startsWith('0')) p = '62' + p.slice(1);
    else if (!p.startsWith('62') && p.length > 0) p = '62' + p;
    return p;
}

function stripCountryPrefix(phone) {
    let p = String(phone || '').replace(/[^0-9]/g, '');
    if (p.startsWith('62')) p = p.slice(2);
    else if (p.startsWith('0')) p = p.slice(1);
    return p;
}

function extractGobizError(data, status, fallbackMsg) {
    if (!data || typeof data !== 'object') {
        return fallbackMsg || `HTTP ${status || 500} dari server GoBiz.`;
    }
    const errMsg =
        data?.errors?.[0]?.message ||
        data?.errors?.[0]?.detail ||
        data?.error_description ||
        data?.message ||
        (typeof data?.error === 'string' ? data.error : '') ||
        '';
    const finalMsg = String(errMsg || fallbackMsg || 'Terjadi kesalahan pada server GoBiz.').trim();
    if (status === 401 && /perbarui|versi aplikasi/i.test(finalMsg)) {
        return `${finalMsg} (Admin: set GOBIZ_APP_VERSION di .env sesuai header X-AppVersion terbaru dari portal GoFood Merchant, lalu restart.)`;
    }
    return finalMsg;
}

function compareVersions(a, b) {
    const pa = (a.match(/v([\d.]+)/)?.[1] || '0').split('.').map(Number);
    const pb = (b.match(/v([\d.]+)/)?.[1] || '0').split('.').map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        const d = (pa[i] || 0) - (pb[i] || 0);
        if (d !== 0) return d;
    }
    return 0;
}

function pickNewestVersion(text) {
    const found = String(text || '').match(GOBIZ_VERSION_RE);
    if (!found || !found.length) return '';
    return [...new Set(found)].sort(compareVersions).pop();
}

async function fetchText(url) {
    const res = await axios.get(url, {
        timeout: 12000,
        httpsAgent: ipv4KeepAliveAgent,
        responseType: 'text',
        transformResponse: (d) => d,
        validateStatus: () => true,
        headers: {
            'User-Agent': GOBIZ_USER_AGENT,
            'Accept': 'text/html,application/javascript,*/*',
            'Accept-Language': 'id'
        }
    });
    return typeof res.data === 'string' ? res.data : '';
}

export async function refreshGobizAppVersion({ force = false } = {}) {
    if (!force && Date.now() - gobizVersionCheckedAt < 30 * 60 * 1000) return gobizAppVersion;
    if (gobizVersionPromise) return gobizVersionPromise;

    gobizVersionPromise = (async () => {
        try {
            const html = await fetchText(`${GOBIZ_PORTAL_URL}/`);
            let found = pickNewestVersion(html);

            if (!found) {
                const base = new URL(`${GOBIZ_PORTAL_URL}/`);
                const srcs = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)]
                    .map((m) => { try { return new URL(m[1], base).href; } catch { return ''; } })
                    .filter(Boolean)
                    .slice(0, 12);
                for (const src of srcs) {
                    const js = await fetchText(src).catch(() => '');
                    found = pickNewestVersion(js);
                    if (found) break;
                }
            }

            gobizVersionCheckedAt = Date.now();
            if (found && found !== gobizAppVersion) {
                console.log(`[GoBiz] X-AppVersion diperbarui: ${gobizAppVersion} -> ${found}`);
                gobizAppVersion = found;
            }
        } catch (err) {
            console.warn('[GoBiz] Gagal mengambil versi terbaru dari portal:', err.message);
        } finally {
            gobizVersionPromise = null;
        }
        return gobizAppVersion;
    })();

    return gobizVersionPromise;
}

function isOutdatedVersionResponse(status, data) {
    if (status !== 401 && status !== 426 && status !== 400) return false;
    const msg = extractGobizError(data, status, '');
    return /perbarui|update|versi|version/i.test(msg);
}

async function curlFallbackRequest(method, url, headers, bodyObj = null) {
    const args = ['-4', '-s', '--max-time', '12', '-X', method, url];
    Object.entries(headers || {}).forEach(([k, v]) => {
        if (v !== undefined && v !== null) args.push('-H', `${k}: ${v}`);
    });
    if (bodyObj !== null && method !== 'GET') {
        args.push('--data-raw', JSON.stringify(bodyObj));
    }
    const { stdout } = await execFileAsync('curl', args, { encoding: 'utf-8', maxBuffer: 2 * 1024 * 1024 });
    return JSON.parse(stdout);
}

async function gobizPostOnce(url, payload, headers) {
    try {
        const res = await axios.post(url, payload, {
            timeout: 12000,
            headers,
            httpsAgent: ipv4KeepAliveAgent,
            validateStatus: () => true
        });
        if (res.data && typeof res.data === 'object') {
            return { status: res.status, data: res.data };
        }
        const fallbackData = await curlFallbackRequest('POST', url, headers, payload);
        return { status: 200, data: fallbackData };
    } catch (err) {
        try {
            const fallbackData = await curlFallbackRequest('POST', url, headers, payload);
            return { status: 200, data: fallbackData };
        } catch {
            throw new Error(`Koneksi ke server GoBiz gagal (${err.code || err.message}). Silakan coba lagi.`);
        }
    }
}

async function gobizGetOnce(url, headers) {
    try {
        const res = await axios.get(url, {
            timeout: 12000,
            headers,
            httpsAgent: ipv4KeepAliveAgent,
            validateStatus: () => true
        });
        if (res.data && typeof res.data === 'object') {
            return { status: res.status, data: res.data };
        }
        const fallbackData = await curlFallbackRequest('GET', url, headers, null);
        return { status: 200, data: fallbackData };
    } catch (err) {
        try {
            const fallbackData = await curlFallbackRequest('GET', url, headers, null);
            return { status: 200, data: fallbackData };
        } catch {
            throw new Error(`Koneksi ke server GoBiz gagal (${err.code || err.message}).`);
        }
    }
}

async function gobizPost(url, payload, headers) {
    let result = await gobizPostOnce(url, payload, headers);
    if (isOutdatedVersionResponse(result.status, result.data)) {
        const before = gobizAppVersion;
        const now = await refreshGobizAppVersion({ force: true });
        if (now !== before) {
            result = await gobizPostOnce(url, payload, { ...headers, 'X-AppVersion': now });
        }
    }
    return result;
}

async function gobizGet(url, headers) {
    let result = await gobizGetOnce(url, headers);
    if (isOutdatedVersionResponse(result.status, result.data)) {
        const before = gobizAppVersion;
        const now = await refreshGobizAppVersion({ force: true });
        if (now !== before) {
            result = await gobizGetOnce(url, { ...headers, 'X-AppVersion': now });
        }
    }
    return result;
}

/* =========================================================================
   1. REQUEST OTP (NOMOR HP GOBIZ)
   ========================================================================= */
export async function gobizRequestOtp(phoneNumber) {
    const normalizedPhone = stripCountryPrefix(phoneNumber);
    const fullPhone = normalizePhone(phoneNumber);
    if (normalizedPhone.length < 9 || normalizedPhone.length > 14) {
        throw new Error('Nomor HP GoBiz tidak valid. Gunakan format 08xxxxxxxxxx.');
    }

    await refreshGobizAppVersion().catch(() => {});

    const uniqueId = crypto.randomUUID();
    const headers = getGobizHeaders(uniqueId);

    const payloads = [
        {
            client_id: GOBIZ_CLIENT_ID,
            phone_number: normalizedPhone,
            country_code: '62'
        },
        {
            client_id: GOBIZ_CLIENT_ID,
            phone_number: `+${fullPhone}`
        }
    ];

    let lastStatus = 500;
    let lastData = null;

    for (let i = 0; i < payloads.length; i++) {
        const { status, data } = await gobizPost(
            `${GOBIZ_AUTH_BASE}/goid/login/request`,
            payloads[i],
            headers
        );
        lastStatus = status;
        lastData = data;

        const payload = data?.data || data || {};
        const otpToken = String(payload.otp_token || payload.token || data?.otp_token || '').trim();
        if (status < 400 && !data?.errors?.length && (otpToken || payload.success !== false)) {
            return {
                phoneNumber: fullPhone,
                normalizedPhone,
                otpToken,
                uniqueId
            };
        }

        // Jika bukan error 5xx server GoID, langsung hentikan retry
        if (status < 500) break;
    }

    const rawErr = extractGobizError(lastData, lastStatus, 'Gagal meminta OTP dari server GoBiz.');
    if (/fixing this|try again/i.test(rawErr)) {
        throw new Error('Server OTP GoBiz sedang gangguan sementara. Gunakan tab "Email & Pass" atau "Token GoBiz" untuk koneksi instan.');
    }
    throw new Error(rawErr);
}

/* =========================================================================
   2. VERIFIKASI OTP -> ACCESS TOKEN + PROFIL MERCHANT
   ========================================================================= */
export async function gobizVerifyOtp(otpToken, otpCode, opts = {}) {
    const cleanOtp = String(otpCode || '').trim();
    if (!cleanOtp) {
        throw new Error('Kode OTP wajib diisi.');
    }

    const normalizedPhone = stripCountryPrefix(opts.phoneNumber || '');
    if (!otpToken && !normalizedPhone) {
        throw new Error('Sesi OTP tidak ditemukan. Masukkan nomor HP dan klik Kirim OTP ulang.');
    }

    const uniqueId = String(opts.uniqueId || '').trim() || crypto.randomUUID();
    const headers = getGobizHeaders(uniqueId);

    const tokenPayload = {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: 'otp',
        data: otpToken
            ? { otp: cleanOtp, otp_token: otpToken }
            : { otp: cleanOtp, phone_number: normalizedPhone, country_code: '62' }
    };

    const { status, data } = await gobizPost(`${GOBIZ_AUTH_BASE}/goid/token`, tokenPayload, headers);
    const accessToken = data?.access_token || data?.data?.access_token || '';
    const refreshToken = data?.refresh_token || data?.data?.refresh_token || '';

    if (!accessToken || data?.errors?.length > 0) {
        throw new Error(extractGobizError(data, status, 'Kode OTP salah atau sudah kedaluwarsa.'));
    }

    const profile = await fetchGobizMerchantProfile(accessToken, uniqueId).catch(() => ({}));
    return {
        accessToken,
        refreshToken,
        uniqueId,
        ...profile
    };
}

/* =========================================================================
   3. LOGIN EMAIL & PASSWORD (2-STEP GOBIZ WEB PORTAL FLOW)
   ========================================================================= */
export async function gobizLoginWithPassword(email, password) {
    const cleanEmail = String(email || '').trim();
    const cleanPassword = String(password || '');
    if (!cleanEmail || !cleanPassword) {
        throw new Error('Email dan password GoBiz wajib diisi.');
    }

    await refreshGobizAppVersion().catch(() => {});

    const uniqueId = crypto.randomUUID();
    const headers = getGobizHeaders(uniqueId);

    const reqRes = await gobizPost(
        `${GOBIZ_AUTH_BASE}/goid/login/request`,
        {
            email: cleanEmail,
            login_type: 'password',
            client_id: GOBIZ_CLIENT_ID
        },
        headers
    );

    const reqInner = reqRes.data?.data || reqRes.data || {};
    if (reqInner.otp_token && !reqInner.access_token) {
        return {
            requiresOtp: true,
            otpToken: String(reqInner.otp_token),
            uniqueId,
            phoneNumber: normalizePhone(reqInner.phone_number || ''),
            message: 'GoBiz mengirimkan kode OTP verifikasi ke nomor terdaftar Anda. Silakan masukkan kode OTP tersebut.'
        };
    }

    const { status, data } = await gobizPost(
        `${GOBIZ_AUTH_BASE}/goid/token`,
        {
            client_id: GOBIZ_CLIENT_ID,
            grant_type: 'password',
            data: {
                email: cleanEmail,
                password: cleanPassword
            }
        },
        headers
    );

    const inner = data?.data || data || {};
    if (inner.otp_token && !inner.access_token) {
        return {
            requiresOtp: true,
            otpToken: String(inner.otp_token),
            uniqueId,
            phoneNumber: normalizePhone(inner.phone_number || ''),
            message: 'Akun GoBiz memerlukan verifikasi OTP tambahan. Masukkan kode OTP yang dikirim ke HP Anda.'
        };
    }

    const accessToken = data?.access_token || inner.access_token || '';
    const refreshToken = data?.refresh_token || inner.refresh_token || '';

    if (!accessToken || data?.errors?.length > 0) {
        throw new Error(extractGobizError(data, status, 'Email atau password GoBiz salah.'));
    }

    const profile = await fetchGobizMerchantProfile(accessToken, uniqueId).catch(() => ({}));
    return {
        accessToken,
        refreshToken,
        uniqueId,
        ...profile
    };
}

/* =========================================================================
   4. REFRESH ACCESS TOKEN OTOMATIS (24 JAM ANTI-EXPIRED)
   ========================================================================= */
export async function refreshGobizAccessToken(refreshToken, uniqueId = '') {
    const cleanRefresh = String(refreshToken || '').trim();
    if (!cleanRefresh) return null;

    const uid = String(uniqueId || '').trim() || crypto.randomUUID();
    const headers = getGobizHeaders(uid);

    const { data } = await gobizPost(
        `${GOBIZ_AUTH_BASE}/goid/token`,
        {
            client_id: GOBIZ_CLIENT_ID,
            grant_type: 'refresh_token',
            data: { refresh_token: cleanRefresh }
        },
        headers
    );

    const accessToken = data?.access_token || data?.data?.access_token || '';
    const newRefresh = data?.refresh_token || data?.data?.refresh_token || cleanRefresh;
    if (!accessToken) return null;
    return { accessToken, refreshToken: newRefresh, uniqueId: uid };
}

/* =========================================================================
   5. KONEKSI LANGSUNG VIA ACCESS / REFRESH TOKEN GOBIZ
   ========================================================================= */
export async function gobizConnectWithToken(rawAccess, rawRefresh = '') {
    let accessToken = String(rawAccess || '').trim();
    let refreshToken = String(rawRefresh || '').trim();
    let uniqueId = crypto.randomUUID();

    if (accessToken.startsWith('{')) {
        try {
            const parsed = JSON.parse(accessToken);
            accessToken = parsed.access_token || parsed.data?.access_token || parsed.token || '';
            if (!refreshToken) {
                refreshToken = parsed.refresh_token || parsed.data?.refresh_token || '';
            }
            if (parsed.unique_id || parsed.device_id) {
                uniqueId = String(parsed.unique_id || parsed.device_id);
            }
        } catch {
            throw new Error('Format JSON Token GoBiz tidak valid.');
        }
    }

    accessToken = accessToken.replace(/^Bearer\s+/i, '').trim();
    refreshToken = refreshToken.replace(/^Bearer\s+/i, '').trim();

    if (!accessToken && refreshToken) {
        const refreshed = await refreshGobizAccessToken(refreshToken, uniqueId);
        if (refreshed) {
            accessToken = refreshed.accessToken;
            refreshToken = refreshed.refreshToken;
        }
    }

    if (!accessToken) {
        throw new Error('Access Token GoBiz tidak valid atau kosong.');
    }

    let profile;
    try {
        profile = await fetchGobizMerchantProfile(accessToken, uniqueId, { strict: true });
    } catch (err) {
        if (refreshToken) {
            const refreshed = await refreshGobizAccessToken(refreshToken, uniqueId);
            if (refreshed?.accessToken) {
                accessToken = refreshed.accessToken;
                refreshToken = refreshed.refreshToken;
                profile = await fetchGobizMerchantProfile(accessToken, uniqueId, { strict: true });
            } else {
                throw err;
            }
        } else {
            throw err;
        }
    }

    return {
        accessToken,
        refreshToken,
        uniqueId,
        ...profile
    };
}

/* =========================================================================
   6. AMBIL PROFIL & MERCHANT ID GOBIZ (DUAL ENDPOINT)
   ========================================================================= */
export async function fetchGobizMerchantProfile(accessToken, uniqueId = '', { strict = false } = {}) {
    const uid = String(uniqueId || '').trim() || crypto.randomUUID();
    const headers = getGobizHeaders(uid, accessToken);

    const [searchRes, meRes] = await Promise.allSettled([
        gobizPost(
            `${GOBIZ_API_BASE}/v1/merchants/search`,
            { from: 0, to: 50, _source: ['id', 'merchant_name', 'name'] },
            headers
        ),
        gobizGet(`${GOBIZ_API_BASE}/v1/users/me`, headers)
    ]);

    let merchantId = '';
    let merchantName = '';
    let phoneNumber = '';
    let unauthorizedCount = 0;

    if (searchRes.status === 'fulfilled') {
        const { status, data } = searchRes.value;
        if (status === 401) unauthorizedCount++;
        const list =
            (Array.isArray(data) ? data : null) ||
            (Array.isArray(data?.merchants) ? data.merchants : null) ||
            (Array.isArray(data?.hits?.hits) ? data.hits.hits.map((h) => h?._source || h) : null) ||
            (Array.isArray(data?.hits) ? data.hits : null) ||
            (Array.isArray(data?.data) ? data.data : null) ||
            [];
        if (list.length > 0 && list[0]) {
            merchantId = String(list[0].id || list[0].merchant_id || '');
            merchantName = String(list[0].merchant_name || list[0].name || '');
        }
    }

    if (meRes.status === 'fulfilled') {
        const { status, data } = meRes.value;
        if (status === 401) unauthorizedCount++;
        const u = data?.user || data?.data || data || {};
        const m = u.merchant || (Array.isArray(u.merchants) ? u.merchants[0] : {}) || {};
        if (!merchantId) merchantId = String(m.id || u.merchant_id || '');
        if (!merchantName) merchantName = String(m.name || m.merchant_name || u.name || '');
        phoneNumber = normalizePhone(u.phone_number || u.phone || '');
    }

    if (strict && unauthorizedCount >= 2 && !merchantId && !merchantName) {
        throw new Error('Access Token GoBiz sudah kedaluwarsa atau tidak valid. Silakan login ulang.');
    }

    return { merchantId, merchantName, phoneNumber };
}

/* =========================================================================
   7. DETEKSI MUTASI MASUK REAL-TIME (JOURNALS + ANALYTICS FALLBACK)
   ========================================================================= */
const recentJournalCache = new Map();
const inflightJournalPromises = new Map();

async function fetchRecentGobizJournals(user) {
    const uid = String(user._id);
    const cached = recentJournalCache.get(uid);
    if (cached && Date.now() - cached.ts < 3500) {
        return cached.items;
    }

    if (inflightJournalPromises.has(uid)) {
        return inflightJournalPromises.get(uid);
    }

    const task = (async () => {
        let token = user.gopayMerchant?.accessToken || '';
        const refresh = user.gopayMerchant?.refreshToken || '';
        const deviceId = user.gopayMerchant?.deviceId || crypto.randomUUID();
        const merchantId = String(user.gopayMerchant?.merchantId || '').trim();
        if (!token && !refresh) return [];

        const fromIso = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const toIso = new Date(Date.now() + 5 * 60 * 1000).toISOString();

        const queryJournals = async (bearer) => {
            const headers = getGobizHeaders(deviceId, bearer, {
                'Accept': 'application/json, text/plain, */*, application/vnd.journal.v1+json'
            });

            const baseClauses = [
                {
                    op: 'not',
                    clauses: [{
                        op: 'or',
                        clauses: [
                            { field: 'metadata.source', op: 'in', value: ['GOSAVE_ONLINE', 'GoSave', 'GODEALS_ONLINE'] },
                            { field: 'metadata.gopay.source', op: 'in', value: ['GOSAVE_ONLINE', 'GoSave', 'GODEALS_ONLINE'] }
                        ]
                    }]
                },
                {
                    op: 'or',
                    clauses: [
                        { field: 'metadata.transaction.status', op: 'in', value: ['settlement', 'capture', 'success'] },
                        { field: 'status', op: 'in', value: ['settlement', 'SUCCESS', 'COMPLETED'] }
                    ]
                },
                { field: 'time', op: 'gte', value: fromIso },
                { field: 'time', op: 'lte', value: toIso }
            ];

            const res = await gobizPost(
                `${GOBIZ_API_BASE}/journals/search`,
                {
                    from: 0,
                    size: 100,
                    sort: { time: { order: 'desc' } },
                    included_categories: { incoming: ['transaction_share', 'action'] },
                    query: [{ clauses: baseClauses, op: 'and' }]
                },
                headers
            );

            if (res.status === 401) {
                const err = new Error('UNAUTHORIZED');
                err.status = 401;
                throw err;
            }

            const payload = res.data?.data || res.data;
            const candidates = payload?.hits?.hits || payload?.hits || payload?.data?.hits ||
                payload?.journals || payload?.items || payload?.results || payload?.data || [];

            let items = [];
            if (Array.isArray(candidates)) {
                items = candidates.map((item) => item?._source || item?.source || item).filter(Boolean);
            } else if (Array.isArray(candidates?.items)) {
                items = candidates.items;
            } else if (Array.isArray(candidates?.hits)) {
                items = candidates.hits.map((item) => item?._source || item);
            }

            if (!items.length && merchantId) {
                const analyticsUrl = new URL('https://api.gojekapi.com/merchant-analytics/v2/merchants/transactions');
                analyticsUrl.searchParams.set('from', '0');
                analyticsUrl.searchParams.set('size', '50');
                analyticsUrl.searchParams.set('statuses', 'SETTLEMENT,CAPTURE');
                analyticsUrl.searchParams.set('payment_types', 'QRIS,GOPAY');
                analyticsUrl.searchParams.set('start_time', fromIso);
                analyticsUrl.searchParams.set('end_time', toIso);
                analyticsUrl.searchParams.set('merchant_ids', merchantId);

                const aRes = await gobizGet(analyticsUrl.toString(), getGobizHeaders(deviceId, bearer)).catch(() => null);
                const txList = aRes?.data?.transactions || aRes?.data?.data?.transactions || [];
                if (Array.isArray(txList) && txList.length) {
                    items = txList.map((tx) => ({
                        id: tx.transaction_id || tx.id || tx.order_id,
                        time: tx.transaction_time || tx.settlement_time,
                        status: tx.status || 'settlement',
                        metadata: { transaction: tx }
                    }));
                }
            }

            return items;
        };

        try {
            if (!token && refresh) {
                const initRefreshed = await refreshGobizAccessToken(refresh, deviceId);
                if (initRefreshed?.accessToken) {
                    token = initRefreshed.accessToken;
                    await User.updateOne(
                        { _id: user._id },
                        {
                            $set: {
                                'gopayMerchant.accessToken': initRefreshed.accessToken,
                                'gopayMerchant.refreshToken': initRefreshed.refreshToken,
                                'gopayMerchant.tokenUpdatedAt': new Date()
                            }
                        }
                    );
                }
            }
            const hits = await queryJournals(token);
            recentJournalCache.set(uid, { ts: Date.now(), items: hits });
            return hits;
        } catch (err) {
            if (err.status === 401 && refresh) {
                const refreshed = await refreshGobizAccessToken(refresh, deviceId).catch(() => null);
                if (refreshed?.accessToken) {
                    user.gopayMerchant.accessToken = refreshed.accessToken;
                    user.gopayMerchant.refreshToken = refreshed.refreshToken;
                    user.gopayMerchant.tokenUpdatedAt = new Date();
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
    if (!user?.gopayMerchant?.isConnected) return { paid: false };

    const hits = await fetchRecentGobizJournals(user);
    if (!Array.isArray(hits) || !hits.length) return { paid: false };

    const expectedAmount = Math.round(Number(transaction.totalAmount || transaction.amount || 0));
    const createdTs = new Date(transaction.createdAt || Date.now()).getTime() - 20 * 1000;
    if (!Number.isFinite(expectedAmount) || expectedAmount <= 0) return { paid: false };

    for (const item of hits) {
        const h = item?._source || item?.source || item || {};
        const tx = h.metadata?.transaction || h.transaction || h.metadata?.payment || {};
        const status = String(tx.status || h.status || h.transaction_status || '').toLowerCase();
        if (status && !['settlement', 'capture', 'success', 'paid', 'completed'].includes(status)) continue;

        const rawAmount = tx.gross_amount ?? tx.amount ?? h.gross_amount ??
            h.amount ?? h.metadata?.gross_amount ?? h.metadata?.amount ?? 0;
        const numericAmount = Number(rawAmount);
        if (!Number.isFinite(numericAmount) || numericAmount <= 0) continue;

        const amountCandidates = new Set([Math.round(numericAmount)]);
        if (String(rawAmount).match(/^\d+$/) && numericAmount >= 100) {
            amountCandidates.add(Math.round(numericAmount / 100));
        }
        if (![...amountCandidates].includes(expectedAmount)) continue;

        const timeValue = h.time || h.created_at || h.createdAt ||
            tx.transaction_time || tx.settlement_time || h.metadata?.time;
        const txTime = timeValue ? new Date(timeValue).getTime() : NaN;
        if (!Number.isFinite(txTime) || txTime < createdTs) continue;

        const refId = String(
            tx.transaction_id || tx.id || tx.order_id || h.id ||
            h.reference_id || h.journal_id || ''
        ).trim();

        if (refId) {
            const [usedInTrx, usedInOrder] = await Promise.all([
                Transaction.exists({ gopayRefId: refId, status: 'paid' }),
                PlanOrder.exists({ gopayRefId: refId, status: 'paid' })
            ]);
            if (usedInTrx || usedInOrder) continue;
        }

        const provider = String(
            tx.issuer || tx.bank_name || tx.wallet_name || tx.payment_provider ||
            h.issuer || h.bank_name || h.wallet_name || h.payment_provider || ''
        ).trim();
        const method = String(tx.payment_type || h.payment_type || 'QRIS').trim().toUpperCase();
        return { paid: true, refId, raw: h, paymentProvider: provider, paymentMethod: method || 'QRIS' };
    }
    return { paid: false };
}
