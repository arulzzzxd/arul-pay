# ArulzXD Pay — Update & Deployment Notes

Versi project ini mempertahankan struktur ESM, Express, MongoDB/Mongoose, autentikasi, GoBiz, invoice QRIS, dan webhook yang sudah ada.

## Fitur yang diperbarui

- Dashboard memakai header dan bottom navigation yang konsisten dengan console, serta kartu merchant GoPay hijau saat akun terhubung. Layout tetap mempertahankan komponen neo-brutalism. Ringkasan dashboard dan transaksi berasal dari API, bukan angka contoh.
- Komponen `select` di halaman HTML diubah menjadi custom select bergaya neo-brutalism dan tetap menyinkronkan nilai ke elemen select asli.
- Halaman khusus: `/dashboard`, `/transactions`, `/qris`, `/payout`, `/plans`, `/profile`, `/console`, `/docs`.
- Pembelian plan dipisahkan ke `/plans`.
- Canvas QRIS premium hanya tampil di Profile untuk plan Pro/Business aktif. Tersedia 10 tema bawaan: Deposit Original, Emerald Grid, Cyber Neon, Sunset Pop, Lavender, Ocean Blue, Mono Editorial, Tropical, Royal Gold, dan Paper Craft. Tema pertama mengadaptasi canvas geometris `deposit.html`; setiap tema dirender server-side dan QRIS asli ditumpangkan dengan zona putih agar tetap mudah dipindai.
- Upload background gambar sendiri tetap opsional dan hanya tersedia bagi plan Pro/Business aktif. Pemeriksaan premium dilakukan di server; memilih template tidak mengubah payload QRIS.
- Upload gambar QRIS Merchant menerima PNG/JPG/WEBP maksimal 4 MB. Backend decode QR dengan jsQR, memastikan payload EMVCo dan CRC16, lalu menyimpan string QRIS ke akun.
- Fee integrasi dapat diatur 0–20% pada Profile. Fee dihitung server dan ditambahkan ke total QRIS. Webhook memuat nilai fee.
- Expiry invoice QRIS default dan tetap 15 menit. Request yang mencoba mengirim expiry selain 15 ditolak.
- Riwayat transaksi memiliki endpoint terpisah.
- Security headers, pembatasan ukuran request, rate limit login/register, rate limit API, pembatasan upload, validasi origin browser, API key hanya melalui header, cron secret, dan validasi URL webhook HTTPS + pemblokiran IP privat.

## Instalasi

Node.js 20+ direkomendasikan.

```bash
npm install
cp .env.example .env
# Isi semua environment variable yang diperlukan
npm start
```

Jangan commit `.env`. Buat secret acak dengan password manager atau generator cryptographically secure. `JWT_SECRET` production minimal 32 karakter; `ADMIN_SECRET_KEY` minimal 24 karakter. Aplikasi production akan menolak start bila keduanya tidak disetel dengan benar.

## Environment

| Variable | Wajib | Keterangan |
|---|---:|---|
| `MONGODB_URI` | Ya | MongoDB connection string |
| `JWT_SECRET` | Ya | Secret sesi JWT, minimal 32 karakter |
| `ADMIN_SECRET_KEY` | Ya | Secret endpoint aktivasi admin, minimal 24 karakter |
| `CRON_SECRET` | Ya untuk cron | Bearer token untuk `/api/cron/check-payments` |
| `BASE_URL` / `APP_URL` | Direkomendasikan | URL publik HTTPS |
| `GOOGLE_CLIENT_ID` | Opsional | OAuth Google |
| `GOOGLE_CLIENT_SECRET` | Opsional | OAuth Google |
| `GOOGLE_CALLBACK_URL` | Opsional | Callback OAuth |
| `ADMIN_WHATSAPP` | Opsional | Kontak admin paket |
| `ADMIN_TELEGRAM` | Opsional | Kontak Telegram admin |

## API Gateway

### Autentikasi API

Semua endpoint `/api/v1` memerlukan:

```http
X-API-Key: axp_live_your_key
```

API key tidak diterima dari query string agar tidak bocor melalui browser history, referer, access log, atau analytics.

### Membuat invoice

`POST /api/v1/qris/create`

```json
{
  "amount": 15000,
  "reference_id": "ORDER-001",
  "unique_code": true
}
```

- Nominal integer minimal Rp100 dan maksimal Rp100.000.000.
- Masa berlaku ditetapkan server 15 menit.
- Jika fee integrasi diaktifkan, total = amount + fee + unique code.
- QRIS dibuat dari QRIS statis merchant yang tersimpan.
- Simpan `invoice_id` dan `reference_id` di sistem integrator.

Contoh Node.js:

```js
const response = await fetch(`${process.env.ARULZXD_PAY_URL}/api/v1/qris/create`, {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-API-Key': process.env.ARULZXD_PAY_API_KEY
  },
  body: JSON.stringify({
    amount: 15000,
    reference_id: 'ORDER-001',
    unique_code: true
  })
});
const invoice = await response.json();
if (!response.ok || !invoice.status) throw new Error(invoice.message);
console.log(invoice.invoice_id, invoice.qris_string, invoice.expired_at);
```

### Cek invoice

`GET /api/v1/qris/invoice/:invoiceId`

Kirim `X-API-Key`. Status dapat berupa `pending`, `paid`, atau `expired`. Jangan menganggap pembayaran lunas hanya karena browser diarahkan kembali; selalu periksa status dari backend.

### Decode QRIS

`POST /api/v1/qris/decode`

```json
{ "qris_string": "000201..." }
```

### Webhook

Atur URL webhook di Profile. URL harus HTTPS dan host publik; localhost, private IP, URL dengan username/password, dan redirect tidak diizinkan. Request membawa:
- `X-ArulzXD-Event: payment.paid`
- `X-ArulzXD-Signature: <hex HMAC-SHA256>`

Verifikasi signature menggunakan raw body dan webhook secret:

```js
import crypto from 'node:crypto';

function verifyWebhook(rawBody, signature, secret) {
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const a = Buffer.from(expected, 'hex');
  const b = Buffer.from(String(signature || ''), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

Gunakan body parser raw untuk route webhook sebelum JSON parser. Buat proses idempotent dengan invoice ID; provider dapat mengirim ulang event.

## QRIS image upload

Profile → Upload gambar QRIS GoPay Merchant:
1. Pilih gambar PNG/JPG/WEBP yang jelas.
2. Sistem decode QR menggunakan jsQR.
3. Sistem menolak payload non-EMVCo atau CRC16 yang tidak cocok.
4. Hasil string disimpan ke `gopayMerchant.staticQris`.

Fitur ini membaca QR yang tertanam pada gambar, bukan OCR teks atau ekstraksi QR dari screenshot yang buram/terpotong. Merchant harus tetap menghubungkan akun GoBiz secara terpisah untuk pengecekan mutasi.

## Custom background QRIS Premium

Profile → Custom Background QRIS hanya muncul bagi Pro/Business aktif. Server tetap memeriksa status plan saat upload. Gambar dioptimalkan menjadi WebP dan dibatasi ukurannya. Status plan expired otomatis turun ke Free melalui sinkronisasi user.

## Fee integrasi

Profile → Integrasi API & Fee:
- Fee 0 sampai 20 persen.
- Fee nominal dihitung `ceil(amount * percent / 100)`.
- QRIS meminta `amount + fee + uniqueCode`.
- Respons invoice dan webhook menyertakan `fee_amount`.
- Beri tahu pembayar tentang nominal, fee, dan total sebelum pembayaran.
- Fee ini adalah konfigurasi biaya integrator/merchant; bukan biaya resmi GoPay yang dijamin.

## Cron scanner

Endpoint `GET /api/cron/check-payments` wajib header:

```http
Authorization: Bearer YOUR_CRON_SECRET
```

Jadwalkan cron di platform deployment dengan secret yang sama. Jangan mempublikasikan secret pada URL atau client-side code.

## Security checklist produksi

- Gunakan HTTPS penuh.
- Set secret acak unik, jangan gunakan contoh di `.env.example`.
- Batasi akses MongoDB hanya ke alamat deployment yang diperlukan.
- Gunakan password database khusus aplikasi dengan hak minimum.
- Jangan menyimpan API key GoBiz di frontend.
- Rotasi API key dan webhook secret setelah kebocoran.
- Pantau login gagal, penggunaan kuota, webhook, dan log.
- Backup MongoDB dan uji pemulihan.
- Update dependency secara berkala dan audit perubahan versi.
- Gunakan provider GoBiz resmi dan pastikan penggunaan API sesuai ketentuan provider.
- Jangan mengklaim sistem bebas bug atau 100% kebal serangan; lakukan penetration test dan security review sebelum menerima pembayaran nyata.

## Batasan yang perlu diketahui

**Payout otomatis belum diimplementasikan.** Source project awal tidak menyediakan endpoint payout resmi, kontrak provider, atau mekanisme transfer keluar. Halaman `/payout` menjelaskan batasan tersebut dan tidak membuat tombol transfer palsu. Implementasi payout memerlukan API resmi provider, autentikasi, verifikasi status, idempotency, dan rekonsiliasi.

**Aktivasi paket** yang ada pada project dasar menggunakan alur kontak admin dan verifikasi pembayaran. Jangan aktifkan paket hanya berdasarkan callback frontend. Aktivasi harus dilakukan setelah transaksi tervalidasi di server.

## Deployment Vercel

`vercel.json` sudah diperbarui untuk mengarahkan halaman baru ke Express function. Set environment variables pada Vercel Project Settings. Gunakan MongoDB yang dapat diakses dari deployment. Cron Vercel/eksternal harus menyertakan `Authorization: Bearer CRON_SECRET`.



## Tema Canvas QRIS Premium

Pengaturan canvas berada di halaman `/profile` dan hanya ditampilkan bila server menyatakan plan Pro/Business masih aktif. Pilih satu dari 10 tema, lalu klik **Generate Canvas QRIS**. Tema pilihan tersimpan di profil dan digunakan untuk render berikutnya. Server memvalidasi status premium, keberadaan QRIS statis merchant, dan CRC sebelum membuat PNG. Tema yang dipilih disimpan pada profil sebagai `premiumQrisTheme` (1–10). Jangan menempelkan dekorasi atau logo di atas modul QR QRIS; QR harus tetap kontras dan memiliki quiet zone.
