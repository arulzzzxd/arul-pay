import crypto from 'crypto';

const GOBIZ_BASE = 'https://api.gobiz.co.id';

function buildGobizHeaders(deviceId, extra = {}) {
    return {
        'Accept': 'application/json, text/plain, */*',
        'Content-Type': 'application/json',
        'Authentication-Type': 'go-id',
        'X-AppVersion': '3.50.0',
        'X-Platform': 'Web',
        'X-UniqueId': deviceId,
        'Origin': 'https://portal.gofoodmerchant.co.id',
        'Referer': 'https://portal.gofoodmerchant.co.id/',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        ...extra
    };
}

function getDeviceId(seed) {
    // Format UUID v4 deterministik (36 karakter) sesuai validasi /goid/token GoBiz
    const hex = crypto.createHash('sha256').update(String(seed)).digest('hex');
    return [
        hex.slice(0, 8),
        hex.slice(8, 12),
        '4' + hex.slice(13, 16),
        'a' + hex.slice(17, 20),
        hex.slice(20, 32)
    ].join('-');
}

function normalizeLocalPhone(phoneNumber) {
    let digits = String(phoneNumber || '').replace(/\D/g, '');
    if (digits.startsWith('62')) digits = digits.slice(2);
    if (digits.startsWith('0')) digits = digits.slice(1);
    return digits; // format lokal: "81234567890"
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

export function convertStaticToDynamicQris(staticQris, amount) {
    const cleanQris = String(staticQris || '').trim();
    if (!cleanQris.startsWith('000201')) {
        throw new Error('Format QRIS statis tidak valid (harus diawali 000201).');
    }

    const withoutCrc = cleanQris.replace(/6304[0-9A-Fa-f]{4}$/, '');
    let dynamicBody = withoutCrc.replace('010211', '010212');

    const amountStr = String(Math.round(Number(amount)));
    const amountLen = String(amountStr.length).padStart(2, '0');
    const tag54 = `54${amountLen}${amountStr}`;

    dynamicBody = dynamicBody.replace(/54\d{2}\d+/, '');
    const countryIdx = dynamicBody.indexOf('5802ID');
    if (countryIdx !== -1) {
        dynamicBody = dynamicBody.slice(0, countryIdx) + tag54 + dynamicBody.slice(countryIdx);
    } else {
        dynamicBody += tag54;
    }

    const payloadWithCrcTag = dynamicBody + '6304';
    const crc = computeCRC16(payloadWithCrcTag);
    return payloadWithCrcTag + crc;
}

export function decodeQrisPayload(qrisString) {
    const str = String(qrisString || '').trim();
    const tags = {};
    let idx = 0;
    while (idx + 4 <= str.length) {
        const tag = str.slice(idx, idx + 2);
        const len = parseInt(str.slice(idx + 2, idx + 4), 10);
        if (isNaN(len) || idx + 4 + len > str.length) break;
        tags[tag] = str.slice(idx + 4, idx + 4 + len);
        idx += 4 + len;
    }
    return {
        isDynamic: tags['01'] === '12',
        merchantName: tags['59'] || 'MERCHANT',
        merchantCity: tags['60'] || 'INDONESIA',
        amount: tags['54'] ? Number(tags['54']) : null,
        countryCode: tags['58'] || 'ID',
        crcValid: str.length >= 8 && computeCRC16(str.slice(0, -4)) === str.slice(-4).toUpperCase()
    };
}

function extractGobizError(data, fallbackMsg) {
    if (!data || typeof data !== 'object') return fallbackMsg;
    if (Array.isArray(data.errors) && data.errors.length > 0) {
        const err = data.errors[0];
        const detailStr = err.details
            ? ' (' + Object.entries(err.details).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('; ') + ')'
            : '';
        const baseMsg = err.message && err.message !== 'Validation Error'
            ? err.message
            : (err.message_title || err.message || fallbackMsg);
        return baseMsg + detailStr;
    }
    return data.error_description || data.message || fallbackMsg;
}

export async function gobizRequestOtp(phoneNumber) {
    const localPhone = normalizeLocalPhone(phoneNumber);
    if (!localPhone || localPhone.length < 8) {
        throw new Error('Nomor HP GoBiz tidak valid. Contoh: 081234567890');
    }

    const normalizedPhone = '62' + localPhone;
    const deviceId = getDeviceId(normalizedPhone);

    // Format utama GoBiz Web GoID login request
    const attempts = [
        {
            client_id: 'go-biz-web-new',
            country_code: '+62',
            phone_number: localPhone
        },
        {
            client_id: 'go-biz-web-new',
            country_code: '62',
            phone_number: localPhone
        }
    ];

    let lastError = 'Gagal meminta OTP GoBiz.';
    for (const bodyPayload of attempts) {
        const res = await fetch(`${GOBIZ_BASE}/goid/login/request`, {
            method: 'POST',
            headers: buildGobizHeaders(deviceId),
            body: JSON.stringify(bodyPayload)
        });

        const data = await res.json().catch(() => ({}));
        if (res.ok && data?.data?.otp_token) {
            return {
                otpToken: data.data.otp_token,
                phoneNumber: normalizedPhone
            };
        }
        lastError = extractGobizError(data, lastError);
        if (!String(lastError).toLowerCase().includes('parameter')) {
            break;
        }
    }

    throw new Error(lastError);
}

export async function gobizVerifyOtp(phoneNumber, otpToken, otpCode) {
    const cleanOtp = String(otpCode || '').trim();
    const cleanToken = String(otpToken || '').trim();
    if (!cleanOtp || !cleanToken) {
        throw new Error('Kode OTP dan token sesi OTP wajib diisi.');
    }

    const localPhone = normalizeLocalPhone(phoneNumber);
    const normalizedPhone = '62' + localPhone;
    const deviceId = getDeviceId(normalizedPhone);

    const attempts = [
        {
            client_id: 'go-biz-web-new',
            grant_type: 'otp',
            data: {
                otp: cleanOtp,
                otp_token: cleanToken
            }
        },
        {
            client_id: 'go-biz-web-new',
            client_secret: 'go-biz-web-new',
            grant_type: 'otp',
            data: {
                otp: cleanOtp,
                otp_token: cleanToken
            }
        }
    ];

    let tokenData = null;
    let lastError = 'Kode OTP salah atau kedaluwarsa.';

    for (const payload of attempts) {
        const res = await fetch(`${GOBIZ_BASE}/goid/token`, {
            method: 'POST',
            headers: buildGobizHeaders(deviceId),
            body: JSON.stringify(payload)
        });

        const parsed = await res.json().catch(() => ({}));
        if (res.ok && parsed?.access_token) {
            tokenData = parsed;
            break;
        }
        lastError = extractGobizError(parsed, lastError);
        if (!String(lastError).toLowerCase().includes('parameter')) {
            break;
        }
    }

    if (!tokenData?.access_token) {
        throw new Error(lastError);
    }

    const profileRes = await fetch(`${GOBIZ_BASE}/v1/users/me`, {
        headers: buildGobizHeaders(deviceId, {
            'Authorization': `Bearer ${tokenData.access_token}`
        })
    });
    const profile = await profileRes.json().catch(() => ({}));
    const merchant = profile?.user?.merchants?.[0] || profile?.merchants?.[0] || {};

    return {
        accessToken: tokenData.access_token,
        refreshToken: tokenData.refresh_token || '',
        expiresIn: Number(tokenData.expires_in || 3600),
        merchantId: merchant.id || profile?.user?.merchant_id || '',
        merchantName: merchant.name || profile?.user?.name || 'GoPay Merchant'
    };
}

export async function gobizRefreshToken(userDoc) {
    const gm = userDoc.gopayMerchant;
    if (!gm.refreshToken) return gm.accessToken;

    const deviceId = getDeviceId(gm.phoneNumber);
    const res = await fetch(`${GOBIZ_BASE}/goid/token`, {
        method: 'POST',
        headers: buildGobizHeaders(deviceId),
        body: JSON.stringify({
            client_id: 'go-biz-web-new',
            grant_type: 'refresh_token',
            refresh_token: gm.refreshToken
        })
    });

    const data = await res.json().catch(() => ({}));
    if (res.ok && data?.access_token) {
        userDoc.gopayMerchant.accessToken = data.access_token;
        if (data.refresh_token) userDoc.gopayMerchant.refreshToken = data.refresh_token;
        userDoc.gopayMerchant.tokenExpiresAt = new Date(Date.now() + (Number(data.expires_in || 3600) - 120) * 1000);
        await userDoc.save();
        return data.access_token;
    }
    return gm.accessToken;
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

    const deviceId = getDeviceId(gm.phoneNumber);
    const fromIso = new Date(new Date(createdAfterDate).getTime() - 60000).toISOString();
    const toIso = new Date().toISOString();

    const payload = {
        from: 0,
        size: 20,
        sort: { time: { order: 'desc' } },
        included_categories: { incoming: ['transaction_share', 'action'] },
        query: [
            {
                clauses: [
                    {
                        op: 'gte',
                        field: 'metadata.transaction.transaction_time',
                        value: fromIso
                    },
                    {
                        op: 'lte',
                        field: 'metadata.transaction.transaction_time',
                        value: toIso
                    }
                ],
                op: 'and'
            }
        ]
    };

    const res = await fetch(`${GOBIZ_BASE}/journals/search`, {
        method: 'POST',
        headers: buildGobizHeaders(deviceId, {
            'Authorization': `Bearer ${token}`
        }),
        body: JSON.stringify(payload)
    });

    if (!res.ok) return { matched: false };
    const json = await res.json().catch(() => ({}));
    const hits = json?.hits || json?.data || [];

    for (const item of hits) {
        const trx = item?.metadata?.transaction || item;
        const status = String(trx?.status || '').toLowerCase();
        const rawAmt = Number(trx?.gross_amount || trx?.amount || 0);
        const amtRupiah = rawAmt >= expectedTotalAmount * 100 ? Math.round(rawAmt / 100) : rawAmt;

        if (['settlement', 'success', 'settled', 'paid'].includes(status) && amtRupiah === Number(expectedTotalAmount)) {
            return {
                matched: true,
                gopayTrxId: trx?.order_id || trx?.id || item?.id || '',
                customerName: trx?.customer_name || trx?.payment_type || 'QRIS Customer',
                paidAt: trx?.transaction_time ? new Date(trx.transaction_time) : new Date()
            };
        }
    }

    return { matched: false };
}
