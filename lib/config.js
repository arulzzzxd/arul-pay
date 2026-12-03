export const config = {
    port: Number(process.env.PORT) || 3000,
    mongoUri: process.env.MONGODB_URI || '',
    jwtSecret: process.env.JWT_SECRET || 'arulzxd_pay_secret_key_minimal_32_karakter_2026',
    googleClientId: process.env.GOOGLE_CLIENT_ID || '',
    appUrl: process.env.APP_URL || 'http://localhost:3000',
    isProd: process.env.NODE_ENV === 'production'
};

export const PLANS = {
    free: {
        name: 'Starter Free',
        price: 0,
        dailyQuota: 100,
        feePercent: 0,
        maxWebhooks: 1
    },
    pro: {
        name: 'Pro Merchant',
        price: 20000,
        dailyQuota: 5000,
        feePercent: 0,
        maxWebhooks: 3
    },
    business: {
        name: 'Business Scale',
        price: 35000,
        dailyQuota: 50000,
        feePercent: 0,
        maxWebhooks: 10
    }
};
