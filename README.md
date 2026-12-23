# Finance Planner 2027

Web app laporan keuangan pribadi & bisnis (2027) yang di-hosting di **Cloudflare Workers (Static Assets)** dengan **Live Cloud Sync (PC ↔ Handphone)** menggunakan **Cloudflare D1** dan proteksi **PIN Keamanan**.

## Live URL
- Production: https://finance-planner.jeanicepath.workers.dev

## Pengaturan PIN Keamanan (`APP_PIN`)
1. Buka **Cloudflare Dashboard** → **Compute (Workers)** → **Workers & Pages** → **`finance-planner`**.
2. Buka tab **Settings** → **Variables and Secrets** → klik **+ Add**.
3. Pilih Type: **Secret**, Variable name: `APP_PIN`, Value: PIN/password pribadi Anda → klik **Deploy**.
4. Buka URL web app di PC dan Handphone, masukkan `APP_PIN` yang sama — data transaksi akan tersinkron secara live antar perangkat!
