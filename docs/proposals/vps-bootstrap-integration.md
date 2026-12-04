# Proposal: Automated Fresh VPS Bootstrap (`Base + Remote Coding + mw-cp / mw-stack`)

**Status:** Proposed · **Target Repo:** `mw-cp` & `mw-stack` · **Context:** Fresh Debian 12 VPS (`moonwitness-vps` / `apps.mycocolink.com:22022`)

---

## 1. Latar Belakang

VPS `moonwitness-vps` telah dibersihkan total menjadi **OS polos (Debian 12 bookworm, kernel `6.1.0-57-amd64`, 702 GB free, tanpa Docker/Coolify/service tambahan)**.

Agar ke depannya setup VPS baru (baik untuk kebutuhan **bisnis/PaaS** maupun **remote coding**) bisa dilakukan **100% otomatis dalam satu alur** tanpa setup manual berulang, dokumen ini mengusulkan penggabungan **Base VPS Bootstrap** ke dalam installer `mw-cp` (`mw-cp install` / `mwctl`) dan `mw-stack/scripts/ops/deploy-paas-mvp.sh`.

---

## 2. Arsitektur 2-Layer Bootstrap (Idempotent & Single-Command)

```text
Fresh Linux VPS (Debian/Ubuntu)
  │
  ├── Layer 1: Base OS & Remote Coding Ready (Opsional via flag --with-dev-tools)
  │     ├── Core & Dev Tools: tmux, htop/btop, ncdu, rsync, vim/neovim, zip, unzip, jq, git, curl
  │     ├── Network & Security: ufw (allow SSH port aktif, 80, 443) + opsi Cloudflare Tunnel
  │     └── Shell Hygiene: PATH & prompt bersih tanpa referensi runtime yang belum terpasang
  │
  └── Layer 2: Business / PaaS Stack (mw-cp + mw-stack)
        ├── Docker Engine + Compose v2 (auto-install jika belum ada)
        ├── mw-cp (Control Plane + UI) + mw-rid (OIDC) + postgres + caddy + docker-socket-proxy
        └── Auto-generate .env & cryptographic secrets (preserve jika re-run)
```

---

## 3. Usulan Interface CLI (`mw-cp install` & `deploy-paas-mvp.sh`)

### A. Pada `mw-cp install` (Go CLI)
Tambahkan flag opsional agar `mw-cp install` bisa menangani VPS polos dari nol:

```bash
mw-cp install \
  --non-interactive \
  --domain apps.example.com \
  --email ops@example.com \
  --with-dev-tools \
  --firewall ufw \
  --ingress caddy   # atau: cloudflared
```

- `--with-dev-tools`: Otomatis install paket remote coding (`tmux`, `htop`, `ncdu`, `rsync`, `vim`, `zip`, `unzip`).
- `--firewall ufw`: Otomatis konfigurasi UFW (izinkan SSH port yang sedang aktif di `/etc/ssh/sshd_config*` agar tidak terkunci, plus 80/443 jika `--ingress caddy`).
- `--ingress caddy|cloudflared`:
  - `caddy`: Buka port 80/443 untuk Auto-HTTPS reverse proxy.
  - `cloudflared`: Tidak perlu buka port 80/443 ke publik; routing via Cloudflare Tunnel.

### B. Pada `deploy-paas-mvp.sh` (One-Liner Bootstrap)
Dukung flag yang sama di wrapper bash agar bisa dipanggil langsung dari VPS kosong:

```bash
curl -fsSL https://raw.githubusercontent.com/A-L-L-A-H/mw-stack/main/scripts/ops/deploy-paas-mvp.sh \
  | bash -s -- --domain apps.example.com --email ops@example.com --with-dev-tools --firewall ufw
```

---

## 4. Prasyarat Sebelum Eksekusi di `moonwitness-vps`

Berdasarkan audit arsitektur `mw-cp v2`, pastikan item berikut sudah beres di `mw-cp` dan `mw-stack` sebelum script otomatis dijalankan ke VPS polos:

1. **Dockerfile `mw-cp`**:
   - Pastikan `CMD` menjalankan server (bukan `["--help"]`).
   - Pastikan `EXPOSE` konsisten dengan `docker-compose.yml` dan `Caddyfile.template` (`4440`).
   - Sertakan runtime tools yang dibutuhkan (`docker-cli`, compose plugin, `git`) jika dijalankan dalam container.
2. **Registry Default**:
   - Pastikan `MW_IMAGE_REGISTRY` mengarah ke registry publik/target yang valid (misalnya `ghcr.io/a-l-l-a-h`), bukan `localhost:5000` yang belum tersedia di VPS polos.
3. **Socket Proxy & Caddy**:
   - Pastikan `docker-socket-proxy` mengizinkan `EXEC` jika fitur backup/restore (`pg_dump`/`pg_restore`) atau `easytier-cli` dipakai.
   - Pastikan `Caddyfile.template` sudah mendukung route `paas.{$MW_DOMAIN}` dan dynamic app domains.
4. **Keamanan SSH**:
   - Jangan timpa konfigurasi SSH port custom (di `moonwitness-vps` menggunakan port `22022` dan key-based auth).
   - Firewall (`ufw`) **wajib** mendeteksi port SSH aktif sebelum `ufw enable`.

---

## 5. Checklist Verifikasi Pasca-Install Otomatis

Setelah script selesai dijalankan di VPS polos, verifikasi otomatis harus memastikan:
- [ ] Tools remote coding tersedia (`tmux`, `htop`, `ncdu`, `rsync`, `vim`, `jq`, `git`)
- [ ] `ufw status` aktif dan port SSH (`22022` / sesuai config) tetap terbuka
- [ ] `docker compose ps` menunjukkan seluruh service core `healthy`
- [ ] Endpoint `https://paas.<domain>/health` (atau via tunnel) merespons `200 OK`
- [ ] Tidak ada file credential plaintext tersisa di `/root`
