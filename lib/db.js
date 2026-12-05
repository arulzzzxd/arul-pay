import mongoose from 'mongoose';
import { config } from './config.js';

mongoose.set('strictQuery', true);
// Matikan bufferCommands agar tidak nge-hang 10.000ms saat koneksi terputus
mongoose.set('bufferCommands', false);

const globalCache = globalThis.__mongooseCache || (globalThis.__mongooseCache = {
    conn: null,
    promise: null
});

export async function connectDB() {
    if (globalCache.conn && mongoose.connection.readyState === 1) {
        return globalCache.conn;
    }

    if (!config.mongoUri) {
        throw new Error('MONGODB_URI belum diatur di file .env');
    }

    if (!globalCache.promise) {
        globalCache.promise = mongoose.connect(config.mongoUri, {
            maxPoolSize: 25,
            minPoolSize: 5,
            serverSelectionTimeoutMS: 5000,
            socketTimeoutMS: 20000,
            connectTimeoutMS: 5000,
            heartbeatFrequencyMS: 10000,
            maxIdleTimeMS: 60000,
            family: 4, // Paksa IPv4: mencegah delay DNS/TLS IPv6 di VPS Linux
            compressors: ['zlib']
        }).then((m) => {
            globalCache.conn = m;
            return m;
        }).catch((err) => {
            globalCache.promise = null;
            globalCache.conn = null;
            throw err;
        });
    }

    return globalCache.promise;
}
