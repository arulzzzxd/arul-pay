import { ApiLog } from './models.js';

class TtlCache {
    constructor(maxEntries = 1000) {
        this.store = new Map();
        this.maxEntries = maxEntries;
    }

    get(key) {
        const entry = this.store.get(key);
        if (!entry) return null;
        if (Date.now() > entry.expiresAt) {
            this.store.delete(key);
            return null;
        }
        return entry.value;
    }

    set(key, value, ttlMs = 15000) {
        if (this.store.size >= this.maxEntries) {
            const firstKey = this.store.keys().next().value;
            this.store.delete(firstKey);
        }
        this.store.set(key, {
            value,
            expiresAt: Date.now() + ttlMs
        });
    }

    del(key) {
        this.store.delete(key);
    }

    delPrefix(prefix) {
        for (const k of this.store.keys()) {
            if (k.startsWith(prefix)) {
                this.store.delete(k);
            }
        }
    }
}

export const memCache = new TtlCache(2000);

export function invalidateUserCache(userId, apiKey = '') {
    const uid = String(userId || '');
    if (uid) {
        memCache.del(`user:id:${uid}`);
        memCache.del(`dash:${uid}`);
    }
    if (apiKey) {
        memCache.del(`user:key:${apiKey}`);
    }
}

// Buffer ApiLog di memori dan flush batch setiap 2 detik (tidak memblokir response API!)
const pendingApiLogs = [];
let flushScheduled = false;

async function flushApiLogs() {
    flushScheduled = false;
    if (!pendingApiLogs.length) return;
    const batch = pendingApiLogs.splice(0, 200);
    try {
        await ApiLog.insertMany(batch, { ordered: false });
    } catch {
        // Abaikan error logging agar tidak mengganggu jalur transaksi utama
    }
    if (pendingApiLogs.length && !flushScheduled) {
        flushScheduled = true;
        setTimeout(flushApiLogs, 2000).unref();
    }
}

export function enqueueApiLog(doc) {
    pendingApiLogs.push({
        ...doc,
        createdAt: new Date()
    });
    if (pendingApiLogs.length >= 25) {
        flushApiLogs();
    } else if (!flushScheduled) {
        flushScheduled = true;
        setTimeout(flushApiLogs, 2000).unref();
    }
}
