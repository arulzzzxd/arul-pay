import mongoose from 'mongoose';
import crypto from 'crypto';

const userSchema = new mongoose.Schema({
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, default: '' },
    googleId: { type: String, default: '', index: true },
    avatar: { type: String, default: '' },

    apiKey: {
        type: String,
        unique: true,
        default: () => 'axp_live_' + crypto.randomBytes(20).toString('hex')
    },
    webhookUrl: { type: String, default: '' },
    webhookSecret: {
        type: String,
        default: () => 'whsec_' + crypto.randomBytes(24).toString('hex')
    },
    integrationFeePercent: { type: Number, default: 0, min: 0, max: 20 },

    plan: { type: String, enum: ['free', 'starter', 'medium', 'pro', 'business'], default: 'free' },
    quotaLimit: { type: Number, default: 100 },
    quotaUsed: { type: Number, default: 0 },
    planReminderSentAt: { type: Date, default: null },
    linkedAccounts: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
    linkedOwnerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    planExpiredAt: { type: Date, default: null },
    dailyQuotaLimit: { type: Number, default: 100 },
    dailyQuotaUsed: { type: Number, default: 0 },
    quotaResetDate: { type: String, default: () => new Date().toISOString().slice(0, 10) },

    gopayMerchant: {
        isConnected: { type: Boolean, default: false },
        phoneNumber: { type: String, default: '' },
        email: { type: String, default: '' },
        merchantId: { type: String, default: '' },
        merchantName: { type: String, default: '' },
        merchantCity: { type: String, default: '' },
        staticQris: { type: String, default: '' },
        accessToken: { type: String, default: '' },
        refreshToken: { type: String, default: '' },
        tokenUpdatedAt: { type: Date, default: null },
        otpToken: { type: String, default: '' },
        deviceId: { type: String, default: '' }
    }
}, {
    timestamps: true,
    versionKey: false
});

const planOrderSchema = new mongoose.Schema({
    orderId: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    userEmail: { type: String, default: '' },
    plan: { type: String, enum: ['starter', 'medium', 'pro', 'business'], required: true },
    planName: { type: String, required: true },
    amount: { type: Number, required: true },
    feeAmount: { type: Number, default: 0 },
    uniqueCode: { type: Number, default: 0 },
    totalAmount: { type: Number, default: 0 },
    channel: { type: String, default: 'qris' },
    status: { type: String, enum: ['pending', 'paid', 'cancelled', 'expired'], default: 'pending' },
    qrisString: { type: String, default: '' },
    expiredAt: { type: Date, default: null },
    gopayRefId: { type: String, default: '' },
    paidAt: { type: Date, default: null }
}, {
    timestamps: true,
    versionKey: false
});
planOrderSchema.index({ userId: 1, createdAt: -1 });
planOrderSchema.index({ status: 1, createdAt: 1 });
planOrderSchema.index({ gopayRefId: 1 }, { sparse: true });

const transactionSchema = new mongoose.Schema({
    invoiceId: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    referenceId: { type: String, default: '' },
    merchantName: { type: String, default: 'ARULZXD PAY' },
    amount: { type: Number, required: true },
    uniqueCode: { type: Number, default: 0 },
    feeAmount: { type: Number, default: 0 },
    totalAmount: { type: Number, required: true },
    qrisString: { type: String, required: true },
    status: { type: String, enum: ['pending', 'paid', 'cancelled', 'expired'], default: 'pending' },
    paymentProvider: { type: String, default: '' },
    paymentMethod: { type: String, default: 'QRIS' },
    expiredAt: { type: Date, required: true },
    paidAt: { type: Date, default: null },
    gopayRefId: { type: String, default: '' },
    webhookDelivered: { type: Boolean, default: false }
}, {
    timestamps: true,
    versionKey: false
});
transactionSchema.index({ userId: 1, createdAt: -1 });
transactionSchema.index({ userId: 1, status: 1, totalAmount: 1 });
transactionSchema.index({ userId: 1, status: 1, expiredAt: 1 });
transactionSchema.index({ status: 1, createdAt: 1 });
transactionSchema.index({ gopayRefId: 1 }, { sparse: true });

const apiLogSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    method: { type: String, required: true },
    endpoint: { type: String, required: true },
    statusCode: { type: Number, required: true },
    latencyMs: { type: Number, default: 0 },
    createdAt: { type: Date, default: Date.now }
}, {
    versionKey: false
});
apiLogSchema.index({ userId: 1, createdAt: -1 });
apiLogSchema.index({ createdAt: 1 }, { expireAfterSeconds: 30 * 24 * 60 * 60 });

export const User = mongoose.models.User || mongoose.model('User', userSchema);
export const PlanOrder = mongoose.models.PlanOrder || mongoose.model('PlanOrder', planOrderSchema);
export const Transaction = mongoose.models.Transaction || mongoose.model('Transaction', transactionSchema);
export const ApiLog = mongoose.models.ApiLog || mongoose.model('ApiLog', apiLogSchema);
