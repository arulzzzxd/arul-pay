import 'dotenv/config';

export const config = {
    port: Number(process.env.PORT) || 3000,
    mongoUri: process.env.MONGODB_URI || '',
    jwtSecret: process.env.JWT_SECRET || (process.env.NODE_ENV === 'production' ? '' : 'dev_only_change_me_with_32_random_chars_minimum'),
    googleClientId: process.env.GOOGLE_CLIENT_ID || '',
    googleClientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
    googleCallbackUrl: process.env.GOOGLE_CALLBACK_URL || '',
    baseUrl: process.env.BASE_URL || process.env.APP_URL || '',
    appUrl: process.env.APP_URL || process.env.BASE_URL || 'http://localhost:3000',
    gobizBaseUrl: process.env.GOBIZ_BASE_URL || 'https://api.gobiz.co.id',
    gobizOauthUrl: process.env.GOBIZ_OAUTH_URL || 'https://accounts.go-jek.com',
    isProd: process.env.NODE_ENV === 'production',
    adminWhatsapp: (process.env.ADMIN_WHATSAPP || '6285122629940').replace(/\D/g, ''),
    adminTelegram: (process.env.ADMIN_TELEGRAM || 'arulzxd').replace(/^@/, ''),
    adminSecretKey: process.env.ADMIN_SECRET_KEY || ''
};

export const PLANS = {
    free: {
        id: 'free',
        name: 'Starter Free',
        price: 0,
        dailyQuota: 100,
        feePercent: 0,
        maxWebhooks: 1,
        durationDays: 0,
        features: [
            'Limit 100 Request API / Hari',
            '1 Koneksi Akun GoPay Merchant',
            'QRIS Dinamis + Auto Cek Mutasi',
            'Webhook HMAC-SHA256 & API Console'
        ]
    },
    pro: {
        id: 'pro',
        name: 'Pro Merchant',
        price: 20000,
        dailyQuota: 5000,
        feePercent: 0,
        maxWebhooks: 3,
        durationDays: 30,
        features: [
            'Limit 5.000 Request API / Hari',
            'Auto Refresh Token GoBiz 24 Jam',
            'Prioritas Webhook Retry Otomatis',
            'Statistik & Retensi Log 30 Hari'
        ]
    },
    business: {
        id: 'business',
        name: 'Business Scale',
        price: 35000,
        dailyQuota: 50000,
        feePercent: 0,
        maxWebhooks: 10,
        durationDays: 30,
        features: [
            'Limit 50.000 Request API / Hari',
            'High-Concurrency Invoice Generator',
            'Dedicated Rate-Limit Throughput',
            'Dukungan Teknis Integrasi Langsung'
        ]
    }
};
