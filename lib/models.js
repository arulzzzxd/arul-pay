import mongoose from 'mongoose';
import crypto from 'crypto';

const userSchema = new mongoose.Schema({
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, default: null },
    googleId: { type: String, default: null },
    avatar: { type: String, default: '' },
    role: { type: String, enum: ['user', 'admin'], default: 'user' },
    premiumQrisBackground: { type: String, default: '' },
    premiumQrisTheme: { type: Number, min: 1, max: 10, default: 1 },
    plan: { type: String, enum: ['free', 'starter', 'medium', 'pro', 'business'], default: 'free' },
    planExpiredAt: { type: Date, default: null },
    planExpiryReminderSentAt: { type: Date, default: null },
    dailyQuotaLimit: { type: Number, default: 100 },
    dailyQuotaUsed: { type: Number, default: 0 },
    quotaResetDate: { type: String, default: () => new Date().toISOString().slice(0, 10) },
    apiKey: {
        type: String,
        unique: true,
        default: () => 'axp_live_' + crypto.randomBytes(24).toString('hex')
    },
    webhookUrl: { type: String, default: '' },
    integrationFeePercent: { type: Number, default: 0, min: 0, max: 20 },
    webhookSecret: {
        type: String,
        default: () => 'whsec_' + crypto.randomBytes(20).toString('hex')
    },
    gopayMerchant: {
        isConnected: { type: Boolean, default: false },
        phoneNumber: { type: String, default: '' },
        merchantId: { type: String, default: '' },
        merchantName: { type: String, default: '' },
        accessToken: { type: String, default: '' },
        refreshToken: { type: String, default: '' },
        tokenExpiresAt: { type: Date, default: null },
        staticQris: { type: String, default: '' },
        otpToken: { type: String, default: '' }
    }
}, { timestamps: true });

const transactionSchema = new mongoose.Schema({
    invoiceId: { type: String, required: true, unique: true, index: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    referenceId: { type: String, default: '' },
    amount: { type: Number, required: true },
    uniqueCode: { type: Number, default: 0 },
    feeAmount: { type: Number, default: 0 },
    totalAmount: { type: Number, required: true },
    qrisString: { type: String, required: true },
    status: { type: String, enum: ['pending', 'paid', 'expired', 'cancelled'], default: 'pending', index: true },
    gopayTrxId: { type: String, default: '' },
    customerName: { type: String, default: '' },
    paidAt: { type: Date, default: null },
    expiredAt: { type: Date, required: true },
    // Marker idempotensi: GET status hanya menagih kuota/log sekali per invoice.
    invoiceApiQuotaCharged: { type: Boolean, default: false, index: true },
    webhookSent: { type: Boolean, default: false },
    webhookLastStatus: { type: Number, default: 0 }
}, { timestamps: true });

const planOrderSchema = new mongoose.Schema({
    orderId: { type: String, required: true, unique: true, index: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    userEmail: { type: String, required: true },
    userName: { type: String, required: true },
    plan: { type: String, enum: ['starter', 'medium', 'pro', 'business'], required: true },
    planName: { type: String, required: true },
    amount: { type: Number, required: true },
    dailyQuota: { type: Number, required: true },
    durationDays: { type: Number, default: 30 },
    paymentChannel: { type: String, enum: ['qris', 'whatsapp', 'telegram', 'manual'], default: 'qris' },
    paymentInvoiceId: { type: String, default: '' },
    status: { type: String, enum: ['pending', 'paid', 'cancelled', 'expired'], default: 'pending', index: true },
    activatedBy: { type: String, default: '' },
    paidAt: { type: Date, default: null },
    expiredAt: { type: Date, default: null }
}, { timestamps: true });

const apiLogSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    endpoint: { type: String, required: true },
    method: { type: String, required: true },
    statusCode: { type: Number, required: true },
    latencyMs: { type: Number, default: 0 },
    ip: { type: String, default: '' }
}, { timestamps: true });

apiLogSchema.index({ createdAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 30 });

export const User = mongoose.models.User || mongoose.model('User', userSchema);
export const Transaction = mongoose.models.Transaction || mongoose.model('Transaction', transactionSchema);
export const PlanOrder = mongoose.models.PlanOrder || mongoose.model('PlanOrder', planOrderSchema);
export const ApiLog = mongoose.models.ApiLog || mongoose.model('ApiLog', apiLogSchema);


const chatMessageSchema = new mongoose.Schema({
    senderRole: { type: String, enum: ['user', 'admin'], required: true },
    text: { type: String, default: '', maxlength: 4000 },
    imageUrl: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now }
}, { _id: true });

const chatSessionSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, unique: true, index: true },
    userName: { type: String, required: true },
    userEmail: { type: String, required: true, lowercase: true },
    status: { type: String, enum: ['open', 'closed'], default: 'open', index: true },
    lastMessageAt: { type: Date, default: Date.now, index: true },
    unreadAdmin: { type: Number, default: 0 },
    unreadUser: { type: Number, default: 0 },
    messages: { type: [chatMessageSchema], default: [] }
}, { timestamps: true });
chatSessionSchema.index({ lastMessageAt: -1 });

export const ChatSession = mongoose.models.ChatSession || mongoose.model('ChatSession', chatSessionSchema);
