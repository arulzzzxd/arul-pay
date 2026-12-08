import crypto from 'crypto';
import { config } from './config.js';

const GOBIZ_BASE = config.gobizBaseUrl || 'https://api.gobiz.co.id';
const GOBIZ_OAUTH = config.gobizOauthUrl || 'https://accounts.go-jek.com';
const CLIENT_ID = 'go-biz-web-new';

function getDeviceId(seed) {
    const hash = crypto.createHash('sha256').update(String(seed || crypto.randomUUID())).digest('hex');
    return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

function getAuthHeaders(uniqueId, accessToken = null) {
    return {
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7',
        'Authentication-Type': 'go-id',
        'Authorization': accessToken ? `Bearer ${accessToken}` : 'Bearer',
        'Connection': 'keep-alive',
        'Content-Type': 'application/json',
        'Gojek-Country-Code': 'ID',
        'Gojek-Timezone': 'Asia/Jakarta',
        'Origin': 'https://portal.gofoodmerchant.co.id',
        'Referer': 'https://portal.gofoodmerchant.co.id/',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'cross-site',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36',
        'X-AppVersion': 'platform-v3.107.0-94ce5d57',
        'X-PhoneMake': 'Windows 10 64-bit',
        'X-PhoneModel': 'Chrome 149.0.0.0 on Windows 10 64-bit',
        'X-Platform': 'Web',
        'X-User-Locale': 'id-ID',
        'X-User-Type': 'merchant',
        'sec-ch-ua': '"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Windows"',
        'x-DeviceOS': 'Web',
        'x-appId': 'go-biz-web-dashboard',
        'x-uniqueid': uniqueId
    };
}

function normalizeLocalPhone(phoneNumber) {
    let digits = String(phoneNumber || '').trim().replace(/\D/g, '');
    if (digits.startsWith('62')) digits = digits.slice(2);
    if (digits.startsWith('0')) digits = digits.slice(1);
    return digits;
}

function extractGobizError(status, rawText, parsedJson, fallback) {
    if (parsedJson) {
        const msg =
            parsedJson?.errors?.[0]?.message ||
            parsedJson?.errors?.[0]?.detail ||
            parsedJson?.error_description ||
            parsedJson?.message ||
            parsedJson?.error;
        if (msg && typeof msg === 'string') return msg;
    }
    if (status === 403 || (rawText && rawText.includes('<!DOCTYPE html>'))) {
        return 'Server GoBiz menolak permintaan OTP dari IP server (403 WAF). Gunakan tab "Email & Password" atau "Token GoBiz" untuk koneksi instan tanpa OTP.';
    }
    if (status === 429) {
        return 'Terlalu banyak permintaan OTP ke GoBiz. Tunggu beberapa menit atau gunakan login Email & Password.';
    }
    return `${fallback} (HTTP ${status || 'ERR'})`;
}

export function computeCRC16(payload) {
    let crc = 0xFFFF;
    for (let i = 0; i < payload.length; i++) {
        crc ^= payload.charCodeAt(i) << 8;
        for (let j = 0; j < 8; j++) {
            if ((crc & 0x8000) !== 0) {
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
            } else {
                crc = (crc << 1) & 0xFFFF;
            }
        }
    }
    return crc.toString(16).toUpperCase().padStart(4, '0');
}

function parseRootTlv(qrisString) {
    const str = String(qrisString || '').trim();
    const list = [];
    let idx = 0;
    while (idx + 4 <= str.length) {
        const tag = str.slice(idx, idx + 2);
        const len = parseInt(str.slice(idx + 2, idx + 4), 10);
        if (isNaN(len) || len < 0 || idx + 4 + len > str.length) {
            throw new Error(`Struktur TLV QRIS rusak pada posisi ${idx} (tag ${tag}).`);
        }
        const value = str.slice(idx + 4, idx + 4 + len);
        list.push({ tag, value });
        idx += 4 + len;
    }
    if (idx !== str.length || list.length === 0) {
        throw new Error('Panjang data TLV QRIS tidak sesuai.');
    }
    return list;
}

export function convertStaticToDynamicQris(staticQris, amount) {
    const cleanQris = String(staticQris || '').trim().replace(/\s+/g, '');
    if (!cleanQris.startsWith('000201')) {
        throw new Error('Format QRIS statis tidak valid (harus diawali 000201).');
    }

    const amountInt = Math.round(Number(amount));
    if (!amountInt || amountInt <= 0) {
        throw new Error('Nominal transaksi QRIS tidak valid.');
    }

    const amountStr = String(amountInt);
    const tag54 = `54${String(amountStr.length).padStart(2, '0')}${amountStr}`;

    const tlvTags = parseRootTlv(cleanQris);
    const rebuilt = [];
    let insertedAmount = false;

    for (const item of tlvTags) {
        if (item.tag === '63') break;
        if (item.tag === '54') continue;

        if (item.tag === '01') {
            rebuilt.push('010212');
            continue;
        }

        if (item.tag === '58' && !insertedAmount) {
            rebuilt.push(tag54);
            insertedAmount = true;
        }

        const lenStr = String(item.value.length).padStart(2, '0');
        rebuilt.push(`${item.tag}${lenStr}${item.value}`);
    }

    if (!insertedAmount) {
        rebuilt.push(tag54);
    }

    const payloadWithCrcTag = rebuilt.join('') + '6304';
    const crc = computeCRC16(payloadWithCrcTag);
    return payloadWithCrcTag + crc;
}

export function decodeQrisPayload(qrisString) {
    const str = String(qrisString || '').trim().replace(/\s+/g, '');
    const tags = {};
    const tlvList = parseRootTlv(str);
    for (const item of tlvList) {
        tags[item.tag] = item.value;
    }
    return {
        isDynamic: tags['01'] === '12',
        merchantName: tags['59'] || 'MERCHANT',
        merchantCity: tags['60'] || 'INDONESIA',
        amount: tags['54'] ? Number(tags['54']) : null,
        countryCode: tags['58'] || 'ID',
        crcValid: str.length > 8 && computeCRC16(str.slice(0, -4)) === str.slice(-4).toUpperCase()
    };
}

async function exchangeTokenEndpoint(uniqueId, payload) {
    const endpoints = [
        `${GOBIZ_BASE}/goid/token`,
        `${GOBIZ_OAUTH}/oauth2/token`
    ];

    let lastStatus = 0;
    let lastRaw = '';
    let lastData = {};

    for (const url of endpoints) {
        try {
            const res = await fetch(url, {
                method: 'POST',
                headers: getAuthHeaders(uniqueId),
                body: JSON.stringify(payload)
            });
            lastStatus = res.status;
            lastRaw = await res.text();
            let data = {};
            try { data = JSON.parse(lastRaw); } catch {}
            lastData = data;

            if (res.ok && data?.access_token && !(data?.errors?.length > 0)) {
                return { ok: true, data };
            }
            if (res.status !== 404 && res.status !== 502 && res.status !== 503 && res.status !== 403) {
                break;
            }
        } catch (err) {
            lastData = { message: err.message };
        }
    }
    return { ok: false, status: lastStatus, raw: lastRaw, data: lastData };
}

async function fetchPrimaryMerchant(uniqueId, accessToken) {
    try {
        const res = await fetch(`${GOBIZ_BASE}/v1/merchants/search`, {
            method: 'POST',
            headers: getAuthHeaders(uniqueId, accessToken),
            body: JSON.stringify({
                from: 0,
                to: 50,
                _source: ['id', 'merchant_name']
            })
        });
        if (!res.ok) return { ok: false, merchantId: '', merchantName: 'GoPay Merchant' };
        const merchants = await res.json().catch(() => ({}));
        let merchantList = [];
        if (Array.isArray(merchants)) {
            merchantList = merchants;
        } else if (Array.isArray(merchants?.merchants)) {
            merchantList = merchants.merchants;
        } else if (Array.isArray(merchants?.hits)) {
            merchantList = merchants.hits;
        } else if (Array.isArray(merchants?.hits?.hits)) {
            merchantList = merchants.hits.hits.map((h) => h._source || h);
        } else if (Array.isArray(merchants?.data)) {
            merchantList = merchants.data;
        }

        if (merchantList.length > 0) {
            return {
                ok: true,
                merchantId: merchantList[0].id || merchantList[0].merchant_id || '',
                merchantName: merchantList[0].merchant_name || merchantList[0].name || 'GoPay Merchant'
            };
        }
        return { ok: true, merchantId: '', merchantName: 'GoPay Merchant' };
    } catch {
        return { ok: false, merchantId: '', merchantName: 'GoPay Merchant' };
    }
}

export async function gobizRequestOtp(phoneNumber) {
    const localPhone = normalizeLocalPhone(phoneNumber);
    if (!localPhone || localPhone.length < 8) {
        throw new Error('Nomor HP GoBiz tidak valid. Contoh: 081234567890');
    }

    const normalizedPhone = '62' + localPhone;
    const uniqueId = getDeviceId(normalizedPhone);

    const requestEndpoints = [
        `${GOBIZ_BASE}/goid/login/request`,
        `${GOBIZ_OAUTH}/goid/login/request`
    ];

    let lastStatus = 0;
    let lastRaw = '';
    let lastJson = null;

    for (const endpoint of requestEndpoints) {
        try {
            const res = await fetch(endpoint, {
                method: 'POST',
                headers: getAuthHeaders(uniqueId),
                body: JSON.stringify({
                    client_id: CLIENT_ID,
                    phone_number: localPhone,
                    country_code: '62',
                    login_type: 'otp'
                })
            });

            lastStatus = res.status;
            lastRaw = await res.text();
            lastJson = null;
            try { lastJson = JSON.parse(lastRaw); } catch {}

            if (res.ok && !(lastJson?.errors?.length > 0)) {
                const responseData = lastJson?.data || lastJson || {};
                const otpToken = responseData.otp_token || responseData.token || 'OTP_SENT_' + Date.now();
                return {
                    otpToken,
                    phoneNumber: normalizedPhone
                };
            }
        } catch (err) {
            lastJson = { message: err.message };
        }
    }

    throw new Error(extractGobizError(lastStatus, lastRaw, lastJson, 'Gagal meminta OTP GoBiz'));
}

export async function gobizVerifyOtp(phoneNumber, otpToken, otpCode) {
    if (!otpCode) {
        throw new Error('Kode OTP wajib diisi.');
    }

    const localPhone = normalizeLocalPhone(phoneNumber);
    const normalizedPhone = '62' + localPhone;
    const uniqueId = getDeviceId(normalizedPhone);

    const hasRealToken = otpToken && !String(otpToken).startsWith('OTP_SENT_');
    const tokenRes = await exchangeTokenEndpoint(uniqueId, {
        client_id: CLIENT_ID,
        grant_type: 'otp',
        data: {
            otp: String(otpCode).trim(),
            ...(hasRealToken ? { otp_token: String(otpToken).trim() } : { phone_number: localPhone, country_code: '62' })
        }
    });

    const tokenData = tokenRes.data;
    if (!tokenRes.ok || !tokenData?.access_token) {
        throw new Error(extractGobizError(tokenRes.status, tokenRes.raw, tokenData, 'Kode OTP salah atau kedaluwarsa'));
    }

    const merchant = await fetchPrimaryMerchant(uniqueId, tokenData.access_token);

    return {
        accessToken: tokenData.access_token,
        refreshToken: tokenData.refresh_token || '',
        expiresIn: Number(tokenData.expires_in || 3600),
        merchantId: merchant.merchantId,
        merchantName: merchant.merchantName
    };
}

export async function gobizLoginWithPassword(email, password) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !password) {
        throw new Error('Email dan password GoBiz wajib diisi.');
    }

    const uniqueId = getDeviceId(cleanEmail);
    const tokenRes = await exchangeTokenEndpoint(uniqueId, {
        client_id: CLIENT_ID,
        grant_type: 'password',
        data: {
            email: cleanEmail,
            password: String(password),
            user_type: 'merchant'
        }
    });

    const tokenData = tokenRes.data;
    if (!tokenRes.ok || !tokenData?.access_token) {
        throw new Error(extractGobizError(tokenRes.status, tokenRes.raw, tokenData, 'Login Email/Password GoBiz gagal'));
    }

    const merchant = await fetchPrimaryMerchant(uniqueId, tokenData.access_token);

    return {
        accessToken: tokenData.access_token,
        refreshToken: tokenData.refresh_token || '',
        expiresIn: Number(tokenData.expires_in || 3600),
        merchantId: merchant.merchantId,
        merchantName: merchant.merchantName
    };
}

export async function gobizConnectWithToken(rawAccessToken, rawRefreshToken = '') {
    let accessToken = String(rawAccessToken || '').trim().replace(/^Bearer\s+/i, '');
    let refreshToken = String(rawRefreshToken || '').trim();
    let expiresIn = 3600;

    if (accessToken.startsWith('{')) {
        try {
            const parsed = JSON.parse(accessToken);
            accessToken = parsed.access_token || parsed.data?.access_token || '';
            refreshToken = parsed.refresh_token || parsed.data?.refresh_token || refreshToken;
            expiresIn = Number(parsed.expires_in || 3600);
        } catch {}
    }

    const uniqueId = getDeviceId(accessToken || refreshToken);

    if (!accessToken && refreshToken) {
        const refreshed = await exchangeTokenEndpoint(uniqueId, {
            client_id: CLIENT_ID,
            grant_type: 'refresh_token',
            refresh_token: refreshToken
        });
        if (!refreshed.ok || !refreshed.data?.access_token) {
            throw new Error('Refresh token GoBiz tidak valid atau sudah kedaluwarsa.');
        }
        accessToken = refreshed.data.access_token;
        refreshToken = refreshed.data.refresh_token || refreshToken;
        expiresIn = Number(refreshed.data.expires_in || 3600);
    }

    if (!accessToken) {
        throw new Error('Access Token GoBiz wajib diisi.');
    }

    const merchant = await fetchPrimaryMerchant(uniqueId, accessToken);
    if (!merchant.ok) {
        throw new Error('Access Token GoBiz tidak valid atau sesi sudah kedaluwarsa.');
    }

    return {
        accessToken,
        refreshToken,
        expiresIn,
        merchantId: merchant.merchantId,
        merchantName: merchant.merchantName
    };
}

export async function gobizRefreshToken(userDoc) {
    const gm = userDoc.gopayMerchant;
    if (!gm.refreshToken) return gm.accessToken;

    const uniqueId = getDeviceId(gm.phoneNumber || gm.merchantId || userDoc.email);
    const tokenRes = await exchangeTokenEndpoint(uniqueId, {
        client_id: CLIENT_ID,
        grant_type: 'refresh_token',
        refresh_token: gm.refreshToken
    });

    const data = tokenRes.data;
    if (tokenRes.ok && data?.access_token) {
        userDoc.gopayMerchant.accessToken = data.access_token;
        if (data.refresh_token) userDoc.gopayMerchant.refreshToken = data.refresh_token;
        userDoc.gopayMerchant.tokenExpiresAt = new Date(Date.now() + (Number(data.expires_in || 3600) - 120) * 1000);
        await userDoc.save();
        return data.access_token;
    }
    return gm.accessToken;
}

function normalizeGobizMoneyToRupiah(rawValue, isCents = true) {
    const num = Number(rawValue);
    if (!Number.isFinite(num)) return null;
    return isCents ? Math.round(num / 100) : Math.round(num);
}

/**
 * Mengambil saldo resmi GoPay Merchant / GoBiz (Available Balance, Pending Settlement, Total Balance)
 * sesuai spesifikasi GoBiz API (https://developer.gobiz.com/docs/api/intro).
 */
export async function fetchGobizMerchantBalance(userDoc) {
    const gm = userDoc?.gopayMerchant;
    if (!gm || !gm.isConnected || !gm.accessToken) {
        return {
            connected: false,
            availableBalance: 0,
            pendingBalance: 0,
            totalBalance: 0,
            currency: 'IDR',
            source: 'disconnected',
            syncedAt: null
        };
    }

    let token = gm.accessToken;
    if (gm.tokenExpiresAt && new Date(gm.tokenExpiresAt).getTime() <= Date.now()) {
        token = await gobizRefreshToken(userDoc);
    }

    const uniqueId = getDeviceId(gm.phoneNumber || gm.merchantId || userDoc.email);
    let merchantId = gm.merchantId;
    if (!merchantId) {
        const fetched = await fetchPrimaryMerchant(uniqueId, token);
        if (fetched.merchantId) {
            merchantId = fetched.merchantId;
            userDoc.gopayMerchant.merchantId = merchantId;
            await userDoc.save();
        }
    }

    const headers = getAuthHeaders(uniqueId, token);
    const balanceEndpoints = merchantId ? [
        `${GOBIZ_BASE}/v1/merchants/${encodeURIComponent(merchantId)}/balance`,
        `${GOBIZ_BASE}/payouts/v1/merchants/${encodeURIComponent(merchantId)}/balance`,
        `${GOBIZ_BASE}/v1/wallets/merchants/${encodeURIComponent(merchantId)}`,
        `https://api.gojekapi.com/wallet/v1/merchants/${encodeURIComponent(merchantId)}/balance`
    ] : [];

    for (const url of balanceEndpoints) {
        try {
            const res = await fetch(url, { method: 'GET', headers });
            if (!res.ok) continue;

            const json = await res.json().catch(() => ({}));
            const payload = json?.data || json;

            // GoBiz / GoPay Merchant API mengembalikan nilai dalam satuan sen (minor unit IDR)
            // atau object { amount, currency } / { available_balance, pending_balance }
            const extractAmount = (field) => {
                if (field == null) return null;
                if (typeof field === 'object') {
                    const val = field.amount ?? field.value ?? field.balance;
                    const minorUnit = field.minor_unit ?? field.scale ?? 2;
                    if (val == null) return null;
                    return Math.round(Number(val) / Math.pow(10, minorUnit));
                }
                // Jika angka bulat >= 100 dan kelipatan 100 dengan field currency IDR, konversi dari sen
                const isMinor = payload?.currency === 'IDR' || payload?.unit === 'cents' || Number(field) >= 10000;
                return normalizeGobizMoneyToRupiah(field, isMinor);
            };

            const avail =
                extractAmount(payload?.available_balance) ??
                extractAmount(payload?.withdrawable_balance) ??
                extractAmount(payload?.settled_balance) ??
                extractAmount(payload?.balance) ??
                extractAmount(payload?.amount);

            const pending =
                extractAmount(payload?.pending_balance) ??
                extractAmount(payload?.unsettled_balance) ??
                extractAmount(payload?.on_hold_balance) ??
                0;

            if (avail !== null) {
                const total = extractAmount(payload?.total_balance) ?? (avail + pending);
                return {
                    connected: true,
                    availableBalance: Math.max(0, avail),
                    pendingBalance: Math.max(0, pending),
                    totalBalance: Math.max(0, total),
                    currency: 'IDR',
                    source: 'gobiz_wallet_api',
                    syncedAt: new Date().toISOString()
                };
            }
        } catch {}
    }

    // Fallback resmi melalui GoBiz Journals API (/journals/search) jika endpoint wallet dibatasi client scope:
    // Menghitung saldo bersih merchant dari mutasi masuk (transaction_share/action) dikurangi pencairan (payout)
    try {
        const clauses = [
            {
                field: 'metadata.transaction.status',
                op: 'in',
                value: ['settlement', 'capture', 'settled', 'completed']
            }
        ];

        if (merchantId) {
            clauses.push({
                field: 'metadata.transaction.merchant_id',
                op: 'equal',
                value: merchantId
            });
        }

        const journalRes = await fetch(`${GOBIZ_BASE}/journals/search`, {
            method: 'POST',
            headers: {
                ...headers,
                'Accept': 'application/json, text/plain, */*, application/vnd.journal.v1+json'
            },
            body: JSON.stringify({
                from: 0,
                size: 100,
                sort: { time: { order: 'desc' } },
                included_categories: {
                    incoming: ['transaction_share', 'action'],
                    outgoing: ['payout', 'disbursement']
                },
                query: [{ clauses, op: 'and' }]
            })
        });

        if (journalRes.ok) {
            const jJson = await journalRes.json().catch(() => ({}));
            const hits = Array.isArray(jJson?.hits) ? jJson.hits : (Array.isArray(jJson?.data) ? jJson.data : []);

            // Jika GoBiz menyertakan running_balance / ending_balance pada entri jurnal terbaru
            const latestEntry = hits[0];
            const runningRaw =
                latestEntry?.metadata?.balance?.ending_balance ??
                latestEntry?.metadata?.ending_balance ??
                latestEntry?.ending_balance;

            if (runningRaw != null && Number.isFinite(Number(runningRaw))) {
                const bal = typeof runningRaw === 'number' ? Math.round(runningRaw / 100) : Math.round(Number(runningRaw));
                return {
                    connected: true,
                    availableBalance: Math.max(0, bal),
                    pendingBalance: 0,
                    totalBalance: Math.max(0, bal),
                    currency: 'IDR',
                    source: 'gobiz_journal_balance',
                    syncedAt: new Date().toISOString()
                };
            }

            let netAvailable = 0;
            let pendingSettlement = 0;
            const todayStr = new Date().toISOString().slice(0, 10);

            for (const item of hits) {
                const trx = item?.metadata?.transaction || item;
                const category = String(item?.category || item?.type || '').toLowerCase();
                const rawNet = trx?.net_amount ?? trx?.gross_amount ?? trx?.amount ?? item?.amount ?? 0;
                const amtRp = typeof rawNet === 'number' ? Math.round(rawNet / 100) : Math.round(Number(rawNet) || 0);

                if (category === 'payout' || category === 'disbursement' || amtRp < 0) {
                    netAvailable -= Math.abs(amtRp);
                } else {
                    const trxDate = trx?.transaction_time ? new Date(trx.transaction_time).toISOString().slice(0, 10) : '';
                    const isSettled = String(trx?.settlement_status || trx?.status || '').toLowerCase() === 'settled';
                    if (isSettled || (trxDate && trxDate < todayStr)) {
                        netAvailable += amtRp;
                    } else {
                        pendingSettlement += amtRp;
                    }
                }
            }

            const safeAvail = Math.max(0, netAvailable);
            const safePending = Math.max(0, pendingSettlement);

            return {
                connected: true,
                availableBalance: safeAvail,
                pendingBalance: safePending,
                totalBalance: safeAvail + safePending,
                currency: 'IDR',
                source: 'gobiz_journals',
                syncedAt: new Date().toISOString()
            };
        }
    } catch {}

    return {
        connected: true,
        availableBalance: 0,
        pendingBalance: 0,
        totalBalance: 0,
        currency: 'IDR',
        source: 'gobiz_unavailable',
        syncedAt: new Date().toISOString()
    };
}

export async function checkGopayIncomingPayment(userDoc, expectedTotalAmount, createdAfterDate) {
    const gm = userDoc.gopayMerchant;
    if (!gm.isConnected || !gm.accessToken) {
        return { matched: false };
    }

    let token = gm.accessToken;
    if (gm.tokenExpiresAt && new Date(gm.tokenExpiresAt).getTime() <= Date.now()) {
        token = await gobizRefreshToken(userDoc);
    }

    const uniqueId = getDeviceId(gm.phoneNumber || gm.merchantId || userDoc.email);
    let merchantId = gm.merchantId;
    if (!merchantId) {
        const fetched = await fetchPrimaryMerchant(uniqueId, token);
        if (fetched.merchantId) {
            merchantId = fetched.merchantId;
            userDoc.gopayMerchant.merchantId = merchantId;
            await userDoc.save();
        }
    }

    const fromIso = new Date(new Date(createdAfterDate).getTime() - 60000).toISOString();
    const toIso = new Date().toISOString();

    if (merchantId) {
        try {
            const analyticsUrl = new URL('https://api.gojekapi.com/merchant-analytics/v2/merchants/transactions');
            analyticsUrl.searchParams.append('from', '0');
            analyticsUrl.searchParams.append('size', '30');
            analyticsUrl.searchParams.append('statuses', 'SETTLEMENT,CAPTURE');
            analyticsUrl.searchParams.append('payment_types', 'QRIS,GOPAY');
            analyticsUrl.searchParams.append('start_time', fromIso);
            analyticsUrl.searchParams.append('end_time', toIso);
            analyticsUrl.searchParams.append('merchant_ids', merchantId);

            const aRes = await fetch(analyticsUrl.toString(), {
                method: 'GET',
                headers: {
                    'accept': 'application/json, text/plain, */*',
                    'accept-language': 'id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7',
                    'authentication-type': 'go-id',
                    'authorization': `Bearer ${token}`,
                    'content-type': 'application/json'
                }
            });

            if (aRes.ok) {
                const aJson = await aRes.json().catch(() => ({}));
                const txs = Array.isArray(aJson?.transactions) ? aJson.transactions : [];
                for (const tx of txs) {
                    const rawAmt = Number(tx?.gross_amount || 0);
                    const amtRupiah = typeof tx?.gross_amount === 'number' ? Math.round(rawAmt / 100) : rawAmt;
                    if (amtRupiah === Number(expectedTotalAmount)) {
                        return {
                            matched: true,
                            gopayTrxId: tx?.transaction_id || tx?.order_id || tx?.id || '',
                            customerName: tx?.customer_name || tx?.payment_type || 'QRIS Customer',
                            paidAt: tx?.transaction_time ? new Date(tx.transaction_time) : new Date()
                        };
                    }
                }
            }
        } catch {}
    }

    const clauses = [
        {
            op: 'not',
            clauses: [
                {
                    clauses: [
                        { field: 'metadata.source', op: 'in', value: ['GOSAVE_ONLINE', 'GoSave', 'GODEALS_ONLINE'] },
                        { field: 'metadata.gopay.source', op: 'in', value: ['GOSAVE_ONLINE', 'GoSave', 'GODEALS_ONLINE'] }
                    ],
                    op: 'or'
                }
            ]
        },
        {
            field: 'metadata.transaction.status',
            op: 'in',
            value: ['settlement', 'capture']
        },
        {
            field: 'metadata.transaction.payment_type',
            op: 'in',
            value: ['qris', 'gopay']
        },
        {
            field: 'metadata.transaction.transaction_time',
            op: 'gte',
            value: fromIso
        },
        {
            field: 'metadata.transaction.transaction_time',
            op: 'lte',
            value: toIso
        }
    ];

    if (merchantId) {
        clauses.push({
            field: 'metadata.transaction.merchant_id',
            op: 'equal',
            value: merchantId
        });
    }

    const payload = {
        from: 0,
        size: 30,
        sort: { time: { order: 'desc' } },
        included_categories: { incoming: ['transaction_share', 'action'] },
        query: [{ clauses, op: 'and' }]
    };

    const res = await fetch(`${GOBIZ_BASE}/journals/search`, {
        method: 'POST',
        headers: {
            ...getAuthHeaders(uniqueId, token),
            'Accept': 'application/json, text/plain, */*, application/vnd.journal.v1+json'
        },
        body: JSON.stringify(payload)
    });

    if (!res.ok) return { matched: false };
    const json = await res.json().catch(() => ({}));
    const hits = json?.hits || json?.data || [];

    for (const item of hits) {
        const trx = item?.metadata?.transaction || item;
        const status = String(trx?.status || '').toLowerCase();
        const rawAmt = Number(trx?.gross_amount || trx?.amount || 0);
        const amtRupiah = typeof trx?.gross_amount === 'number' ? Math.round(rawAmt / 100) : rawAmt;

        if (['settlement', 'capture', 'success', 'settled', 'paid'].includes(status) && amtRupiah === Number(expectedTotalAmount)) {
            return {
                matched: true,
                gopayTrxId: trx?.transaction_id || trx?.order_id || trx?.id || item?.id || '',
                customerName: trx?.customer_name || trx?.payment_type || 'QRIS Customer',
                paidAt: trx?.transaction_time ? new Date(trx.transaction_time) : new Date()
            };
        }
    }

    return { matched: false };
}
