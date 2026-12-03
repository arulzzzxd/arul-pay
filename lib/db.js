import mongoose from 'mongoose';
import { config } from './config.js';

let cached = global._mongooseCache;
if (!cached) {
    cached = global._mongooseCache = { conn: null, promise: null };
}

export async function connectDB() {
    if (cached.conn) return cached.conn;
    if (!config.mongoUri) {
        throw new Error('MONGODB_URI belum diatur pada Environment Variables.');
    }
    if (!cached.promise) {
        cached.promise = mongoose.connect(config.mongoUri, {
            bufferCommands: false,
            maxPoolSize: 10
        }).then((m) => m);
    }
    cached.conn = await cached.promise;
    return cached.conn;
}
