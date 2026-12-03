import 'dotenv/config';

export const config = {
    port: Number(process.env.PORT) || 3000,
    mongoUri: process.env.MONGODB_URI || '',
    jwtSecret: process.env.JWT_SECRET || 'arulzxd_pay_secret_key_minimal_32_karakter_2026',
    googleClientId: process.env.GOOGLE_CLIENT_ID || '',
    googleClientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
    googleCallbackUrl: process.env.GOOGLE_CALLBACK_URL || '',
    appUrl: (process.env.BASE_URL || 'http://localhost:3000').replace(/\/$/, ''),
    gobizBaseUrl: (process.env.GOBIZ_BASE_URL || process.env.BASE_URL || 'https://api.gobiz.co.id').replace(/\/$/, ''),
    gobizOauthUrl: (process.env.GOBIZ_OAUTH_URL || process.env.OAUTH_URL || 'https://accounts.go-jek.com').replace(/\/$/, ''),
    whatsappAdmin: (process.env.WHATSAPP_ADMIN || '6281234567890').replace(/\D/g, ''),
    telegramAdmin: (process.env.TELEGRAM_ADMIN || 'arulzzzxd').replace(/^@/, ''),
    adminSecret: process.env.ADMIN_SECRET || 'admin_arulzxd_secret_2026',
    isProd: Boolean(process.env.NODE_ENV === 'production' || process.env.VERCEL)
};

export const PLANS = {
    free: {
        id: 'free',
        name: 'Starter Free',
        price: 0,
        dailyQuota: 100,
        feePercent: 0,
        maxWebhooks: 1,
        durationDays: 0
    },
    pro: {
        id: 'pro',
        name: 'Pro Merchant',
        price: 20000,
        dailyQuota: 5000,
        feePercent: 0,
        maxWebhooks: 3,
        durationDays: 30
    },
    business: {
        id: 'business',
        name: 'Business Scale',
        price: 35000,
        dailyQuota: 50000,
        feePercent: 0,
        maxWebhooks: 10,
        durationDays: 30
    }
};
