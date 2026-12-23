# Finance Planner 2027

Web app laporan keuangan pribadi & bisnis (2027) dengan dukungan **Live Cloud Sync (PC ↔ Handphone)** menggunakan **Netlify Functions** + **Netlify Blobs** (strong consistency) dan proteksi **PIN Keamanan**.

## Deploy ke Netlify (Gratis)

1. Buka [Netlify](https://app.netlify.com) → **Add new project** → **Import an existing project** → pilih **GitHub** → **`Financial-Budget`**.
2. Biarkan pengaturan build sesuai `netlify.toml` (Publish directory: `public`).
3. Tambahkan Environment Variable di Netlify (**Project configuration → Environment variables**):
   - Key: `APP_PIN`
   - Value: PIN/password pribadi Anda (mis. kombinasi angka/huruf)
   - Scope: **Functions** (atau All scopes)
4. Klik **Deploy** (atau **Trigger deploy** jika sudah terlanjur deploy sebelum menambahkan `APP_PIN`).
5. Buka URL `.netlify.app` Anda di PC dan di Handphone, masukkan `APP_PIN` yang sama — data akan langsung tersinkron secara live antar perangkat!
