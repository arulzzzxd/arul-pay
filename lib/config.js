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
    gobizBaseUrl: (process.env.GOBIZ_BASE_URL || process.env.GOBIZ_API_BASE || 'https://api.gobiz.co.id').replace(/\/$/, ''),
    gobizOauthUrl: (process.env.GOBIZ_OAUTH_URL || 'https://api.gobiz.co.id').replace(/\/$/, ''),
    gobizClientId: process.env.GOBIZ_CLIENT_ID || 'go-biz-web-new',
    gobizAppVersion: process.env.GOBIZ_APP_VERSION || 'platform-v3.107.0-94ce5d57',
    isProd: process.env.NODE_ENV === 'production',
    adminWhatsapp: (process.env.ADMIN_WHATSAPP || '6285122629940').replace(/\D/g, ''),
    adminTelegram: (process.env.ADMIN_TELEGRAM || 'arulzxd').replace(/^@/, ''),
    adminEmail: String(process.env.ADMIN_EMAIL || 'haqqi.official13@gmail.com').trim().toLowerCase(),
    cronSecret: process.env.CRON_SECRET || '',
    smtp: {
        host: process.env.SMTP_HOST || '',
        port: Number(process.env.SMTP_PORT || 587),
        secure: String(process.env.SMTP_SECURE || 'false') === 'true',
        user: process.env.SMTP_USER || '',
        pass: process.env.SMTP_PASS || '',
        from: process.env.SMTP_FROM || process.env.SMTP_USER || ''
    }
};

export const PLANS = {
    free: {
        id: 'free', name: 'Free', price: 0, quota: 100, dailyQuota: 100,
        feePercent: 0, maxAccounts: 1, durationDays: 0,
        description: 'Mulai integrasi QRIS tanpa biaya dan pelajari alur API ArulzXD Pay.',
        features: ['100 request API per hari', '1 akun GoPay Merchant', 'QRIS dinamis dan pengecekan status', 'Webhook HMAC-SHA256', 'Dokumentasi dan API Console']
    },
    starter: {
        id: 'starter', name: 'Starter', price: 4000, quota: 300, dailyQuota: 300,
        feePercent: 0, maxAccounts: 1, durationDays: 7,
        description: 'Untuk proyek kecil dan uji integrasi pembayaran dalam periode singkat.',
        features: ['300 request API selama masa aktif', '1 akun GoPay Merchant', 'Masa aktif 7 hari', 'QRIS dinamis dan status transaksi', 'Webhook dan dokumentasi lengkap']
    },
    medium: {
        id: 'medium', name: 'Medium', price: 9000, quota: 1000, dailyQuota: 1000,
        feePercent: 0, maxAccounts: 2, durationDays: 14,
        description: 'Untuk aplikasi yang mulai menerima transaksi rutin dengan kuota lebih besar.',
        features: ['1.000 request API selama masa aktif', '2 akun GoPay Merchant', 'Masa aktif 14 hari', 'Prioritas pencatatan request', 'Webhook dan statistik penggunaan']
    },
    pro: {
        id: 'pro', name: 'Pro', price: 15000, quota: 5000, dailyQuota: 5000,
        feePercent: 0, maxAccounts: 3, durationDays: 28,
        description: 'Untuk integrasi produksi dengan kebutuhan request dan pemantauan lebih tinggi.',
        features: ['5.000 request API selama masa aktif', '3 akun GoPay Merchant', 'Masa aktif 28 hari', 'Statistik dan riwayat penggunaan', 'Webhook HMAC-SHA256']
    },
    business: {
        id: 'business', name: 'Business', price: 25000, quota: 20000, dailyQuota: 20000,
        feePercent: 0, maxAccounts: 5, durationDays: 28,
        description: 'Untuk tim dan layanan multi-akun yang membutuhkan pengelolaan terpusat.',
        features: ['20.000 request API selama masa aktif', 'Tautkan hingga 5 akun', 'Masa aktif 28 hari', 'Pengelolaan akun dalam satu workspace', 'Statistik, webhook, dan dukungan prioritas']
    }
};
