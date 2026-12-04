/**
 * ============================================================================
 * T.C. SELÇUK ÜNİVERSİTESİ TEKNOLOJİ FAKÜLTESİ
 * STAJ OTOMASYONU ALT SİSTEMİ (stajOtomasyonu.js)
 *
 * Hem server.js üzerinden /staj-app altında (Render uyumlu),
 * hem de tek başına `node stajOtomasyonu.js` olarak çalışabilir.
 * ============================================================================
 */

const http = require('http');
const crypto = require('crypto');

function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (m) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
}

function createStajHandler(deps) {
    const {
        getDb,
        saveDatabase,
        verifyRs256Jwt,
        addAuditLog,
        getClientIp,
        parseJsonBody,
        parseCookies,
        sendJson,
        nowStamp,
        onSingleLogout
    } = deps;

    return async function handleStajRequest(req, res, isEmbedded = true) {
        const db = getDb();
        const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const pathname = isEmbedded ? (parsedUrl.pathname.replace(/^\/staj-app/, '') || '/') : parsedUrl.pathname;
        const basePath = isEmbedded ? '/staj-app' : '';
        const ssoOrigin = isEmbedded ? '' : (process.env.SSO_BASE_URL || 'http://localhost:4000');

        if (req.method === 'GET' && pathname === '/api/sistem-durumu') {
            const stajApp = db.applications.find(a => a.code === 'staj-otomasyonu');
            return sendJson(res, 200, {
                uygulama: 'staj-otomasyonu',
                durum: stajApp ? stajApp.status : 'Aktif',
                zaman: nowStamp()
            });
        }

        // SSO Callback: RS256 JWT doğrulama (hem senkron hem asenkron doğrulayıcı destekler)
        if (pathname === '/callback' || parsedUrl.searchParams.has('token')) {
            const incomingToken = parsedUrl.searchParams.get('token');
            const verified = await verifyRs256Jwt(incomingToken);
            if (verified && verified.aud === 'staj-otomasyonu') {
                res.writeHead(302, {
                    'Set-Cookie': `staj_jwt=${incomingToken}; Path=/; HttpOnly; SameSite=Lax`,
                    Location: basePath || '/'
                });
                return res.end();
            }
        }

        // Merkezi Çıkış (Single Logout): Hem staj_jwt hem sso_session temizlenir
        if (pathname === '/logout') {
            if (typeof onSingleLogout === 'function') {
                onSingleLogout(req);
            }
            res.writeHead(302, {
                'Set-Cookie': [
                    'staj_jwt=; Path=/; Max-Age=0',
                    'sso_session=; Path=/; Max-Age=0'
                ],
                Location: `${ssoOrigin}/?logged_out=1`
            });
            return res.end();
        }

        const stajMeta = db.applications.find(a => a.code === 'staj-otomasyonu');
        if (stajMeta && stajMeta.status !== 'Aktif') {
            res.writeHead(503, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><title>Staj Otomasyonu</title><script src="https://cdn.tailwindcss.com"></script></head><body class="bg-slate-100 min-h-screen flex items-center justify-center p-4"><div class="max-w-md w-full bg-white rounded-3xl p-8 shadow-lg border border-amber-200 text-center"><h1 class="text-xl font-extrabold text-slate-900 mb-2">Staj Otomasyonu (${escapeHtml(stajMeta.status)})</h1><p class="text-sm text-slate-600 mb-6">${escapeHtml(stajMeta.maintenanceMsg || 'Geçici olarak kapalı.')}</p><a href="${ssoOrigin}/" class="inline-block px-5 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-bold">← SSO Portalına Dön</a></div></body></html>`);
        }

        // Doğrudan girişte geçerli JWT yoksa SSO'ya yönlendir (alt otomasyonun giriş ekranı yok)
        const cookies = parseCookies(req);
        const jwtPayload = await verifyRs256Jwt(cookies.staj_jwt);
        if (!jwtPayload) {
            const returnTarget = encodeURIComponent(isEmbedded ? '/staj-app/callback' : `http://localhost:${process.env.STAJ_PORT || 4002}/callback`);
            res.writeHead(302, {
                Location: `${ssoOrigin}/?redirect_uri=${returnTarget}&app_code=staj-otomasyonu&app_name=${encodeURIComponent('Staj Otomasyonu')}`
            });
            return res.end();
        }

        const activeDept = jwtPayload.bolum_kodu || 'BM';
        const localRole = jwtPayload.app_role || 'Stajyer Öğrenci';
        const isCommission = localRole.includes('Komisyon') || localRole.includes('Başkan') || localRole.includes('Yönetici');
        const isStudent = localRole.includes('Stajyer') || localRole.includes('Öğrenci');

        if (req.method === 'POST') {
            const body = await parseJsonBody(req);
            if (pathname === '/api/basvuru' && isStudent) {
                const yeniId = `STJ-2026-${String(db.stajDb.applications.length + 1).padStart(3, '0')}`;
                db.stajDb.applications.unshift({
                    id: yeniId,
                    kullaniciId: jwtPayload.sub,
                    ogrenciAdi: jwtPayload.name,
                    ogrenciNo: jwtPayload.ogrenci_no || '-',
                    bolumKodu: activeDept,
                    kurumAdi: String(body.kurumAdi || '').trim() || 'Belirtilmemiş Kurum',
                    stajTuru: String(body.stajTuru || 'Zorunlu Mühendislik Stajı (20 İş Günü)'),
                    baslangic: String(body.baslangic || '06.07.2026'),
                    bitis: String(body.bitis || '03.08.2026'),
                    durum: 'Komisyon İncelemesinde',
                    donemSonuNotu: 'Beklemede'
                });
                addAuditLog('STAJ', jwtPayload.name, jwtPayload.sub, 'STAJ_BASVURUSU', `${activeDept} için ${yeniId} başvurusu oluşturuldu.`, true, getClientIp(req));
                return sendJson(res, 200, { ok: true });
            }
            if (pathname === '/api/defter' && isStudent) {
                db.stajDb.notebooks.unshift({
                    id: `DEF-${Date.now()}`,
                    stajId: 'STJ-2026-001',
                    kullaniciId: jwtPayload.sub,
                    ogrenciAdi: jwtPayload.name,
                    bolumKodu: activeDept,
                    gunNo: Number(body.gunNo || 1),
                    tarih: String(body.tarih || '07.07.2026'),
                    konu: String(body.konu || '').trim() || 'Günlük staj çalışması',
                    durum: 'İnceleme Bekliyor'
                });
                saveDatabase(db);
                return sendJson(res, 200, { ok: true });
            }
            if (pathname === '/api/komisyon-karar' && isCommission) {
                const targetApp = db.stajDb.applications.find(a => a.id === body.id);
                if (targetApp) {
                    if (body.durum) targetApp.durum = body.durum;
                    if (body.donemSonuNotu) targetApp.donemSonuNotu = body.donemSonuNotu;
                    addAuditLog('STAJ', jwtPayload.name, jwtPayload.sub, 'KOMISYON_KARARI', `${targetApp.id} -> ${targetApp.durum}`, true, getClientIp(req));
                }
                return sendJson(res, 200, { ok: true });
            }
            return sendJson(res, 403, { hata: 'Bu işlem için yetkiniz yok.' });
        }

        const visibleApps = isCommission
            ? db.stajDb.applications
            : db.stajDb.applications.filter(a => a.kullaniciId === jwtPayload.sub && a.bolumKodu === activeDept);

        const visibleNotebooks = isCommission
            ? db.stajDb.notebooks
            : db.stajDb.notebooks.filter(n => n.kullaniciId === jwtPayload.sub && n.bolumKodu === activeDept);

        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Selçuk Üniversitesi | Staj Otomasyonu (${escapeHtml(activeDept)})</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 text-slate-900 min-h-screen flex flex-col">
    <header class="bg-[#0B2447] text-white shadow-md">
        <div class="max-w-6xl mx-auto px-4 py-4 flex flex-wrap items-center justify-between gap-3">
            <div>
                <div class="text-[11px] uppercase tracking-wider text-amber-300 font-bold">Selçuk Üniversitesi Teknoloji Fakültesi • Alt Otomasyon</div>
                <h1 class="text-lg sm:text-xl font-extrabold">Staj Otomasyonu Sistemi</h1>
            </div>
            <div class="flex flex-wrap items-center gap-2 text-xs">
                <span class="px-3 py-1.5 rounded-xl bg-white/10 font-mono">${escapeHtml(jwtPayload.name)} • <strong>${escapeHtml(activeDept)}</strong> (${escapeHtml(localRole)})</span>
                <a href="${ssoOrigin}/" class="px-3.5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-extrabold transition">← SSO Portalına Dön</a>
                <a href="${basePath}/logout" class="px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-bold transition">Çıkış</a>
            </div>
        </div>
    </header>
    <main class="max-w-6xl w-full mx-auto px-4 py-7 space-y-6 flex-1">
        <div class="bg-white rounded-2xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-2 text-xs shadow-sm">
            <div><strong class="text-[#0B2447]">RS256 JWT Doğrulandı:</strong> <span class="font-mono text-slate-600">sub=${escapeHtml(jwtPayload.sub)} | bolum=${escapeHtml(activeDept)} | rol=${escapeHtml(localRole)}</span></div>
            <span class="px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 font-bold">Şifresiz SSO Geçişi Aktif</span>
        </div>
        ${isStudent ? `
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
                <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Yeni Staj Başvurusu (${escapeHtml(activeDept)})</h2>
                <form onsubmit="submitBasvuru(event)" class="space-y-3 text-xs">
                    <input id="kurumAdi" required placeholder="Kurum Adı (Örn: ASELSAN Konya)" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                    <input id="stajTuru" value="Zorunlu Mühendislik Stajı (20 İş Günü)" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                    <div class="grid grid-cols-2 gap-2">
                        <input id="baslangic" value="06.07.2026" class="px-3.5 py-2 rounded-xl border border-slate-300 font-mono" />
                        <input id="bitis" value="03.08.2026" class="px-3.5 py-2 rounded-xl border border-slate-300 font-mono" />
                    </div>
                    <button type="submit" class="w-full py-2.5 rounded-xl bg-[#0B2447] text-white font-bold">Başvuruyu Gönder</button>
                </form>
            </div>
            <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
                <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Günlük Staj Defteri</h2>
                <form onsubmit="submitDefter(event)" class="space-y-3 text-xs">
                    <div class="grid grid-cols-2 gap-2">
                        <input id="gunNo" type="number" min="1" value="${visibleNotebooks.length + 1}" class="px-3.5 py-2 rounded-xl border border-slate-300" />
                        <input id="tarih" value="07.07.2026" class="px-3.5 py-2 rounded-xl border border-slate-300 font-mono" />
                    </div>
                    <textarea id="konu" required rows="2" placeholder="Yapılan çalışma..." class="w-full px-3.5 py-2 rounded-xl border border-slate-300"></textarea>
                    <button type="submit" class="w-full py-2.5 rounded-xl bg-emerald-700 text-white font-bold">Defteri Kaydet</button>
                </form>
            </div>
        </div>` : ''}
        <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
            <h2 class="text-base font-extrabold text-[#0B2447] mb-4">${isCommission ? 'Komisyon Staj Başvuruları' : `Staj Başvurularım (${escapeHtml(activeDept)})`}</h2>
            <div class="space-y-3">
                ${visibleApps.length === 0 ? '<div class="text-xs text-slate-500">Bu profil için kayıtlı staj başvurusu bulunmuyor.</div>' : visibleApps.map(a => `
                    <div class="p-4 rounded-2xl border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                        <div>
                            <div class="font-extrabold text-[#0B2447]">${escapeHtml(a.id)} • ${escapeHtml(a.ogrenciAdi)} [${escapeHtml(a.bolumKodu)}]</div>
                            <div class="text-slate-700">${escapeHtml(a.kurumAdi)} (${escapeHtml(a.baslangic)} - ${escapeHtml(a.bitis)})</div>
                        </div>
                        <div class="flex items-center gap-2">
                            <span class="px-3 py-1 rounded-full bg-sky-100 text-[#0B2447] font-bold">${escapeHtml(a.durum)}</span>
                            ${isCommission ? `
                                <button onclick="kararVer('${escapeHtml(a.id)}', 'Onaylandı', 'Başarılı')" class="px-3 py-1.5 rounded-xl bg-emerald-600 text-white font-bold">Onayla</button>
                                <button onclick="kararVer('${escapeHtml(a.id)}', 'Reddedildi', 'Başarısız')" class="px-3 py-1.5 rounded-xl bg-rose-600 text-white font-bold">Reddet</button>
                            ` : ''}
                        </div>
                    </div>
                `).join('')}
            </div>
        </div>
        <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
            <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Staj Defteri Kayıtları</h2>
            <div class="space-y-2 text-xs">
                ${visibleNotebooks.length === 0 ? '<div class="text-slate-500">Kayıt bulunmuyor.</div>' : visibleNotebooks.map(n => `<div class="p-3 rounded-xl bg-slate-50 border border-slate-200"><strong>Gün ${n.gunNo} (${escapeHtml(n.tarih)})</strong> • ${escapeHtml(n.ogrenciAdi)} [${escapeHtml(n.bolumKodu)}]: ${escapeHtml(n.konu)}</div>`).join('')}
            </div>
        </div>
    </main>
    <script>
        const BASE = '${basePath}';
        async function submitBasvuru(e) {
            e.preventDefault();
            await fetch(BASE + '/api/basvuru', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kurumAdi: document.getElementById('kurumAdi').value, stajTuru: document.getElementById('stajTuru').value, baslangic: document.getElementById('baslangic').value, bitis: document.getElementById('bitis').value }) });
            location.reload();
        }
        async function submitDefter(e) {
            e.preventDefault();
            await fetch(BASE + '/api/defter', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ gunNo: document.getElementById('gunNo').value, tarih: document.getElementById('tarih').value, konu: document.getElementById('konu').value }) });
            location.reload();
        }
        async function kararVer(id, durum, donemSonuNotu) {
            await fetch(BASE + '/api/komisyon-karar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id, durum, donemSonuNotu }) });
            location.reload();
        }
    </script>
</body>
</html>`);
    };
}

module.exports = { createStajHandler };

// Bağımsız olarak `node stajOtomasyonu.js` çalıştırılırsa JWKS üzerinden doğrulamalı sunucu başlatır
if (require.main === module) {
    const PORT = Number(process.env.STAJ_PORT || 4002);
    const SSO_BASE_URL = process.env.SSO_BASE_URL || 'http://localhost:4000';
    let cachedPubKey = null;

    async function verifyWithSsoJwks(token) {
        try {
            const parts = String(token || '').split('.');
            if (parts.length !== 3) return null;
            if (!cachedPubKey) {
                const jwks = await (await fetch(`${SSO_BASE_URL}/.well-known/jwks.json`)).json();
                cachedPubKey = crypto.createPublicKey({ key: jwks.keys[0], format: 'jwk' });
            }
            const ok = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), cachedPubKey, Buffer.from(parts[2], 'base64url'));
            if (!ok) return null;
            const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
            if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
            return payload;
        } catch {
            return null;
        }
    }

    const standaloneDb = {
        applications: [{ code: 'staj-otomasyonu', status: 'Aktif' }],
        stajDb: { applications: [], notebooks: [] }
    };

    const handler = createStajHandler({
        getDb: () => standaloneDb,
        saveDatabase: () => {},
        verifyRs256Jwt: verifyWithSsoJwks,
        addAuditLog: () => {},
        getClientIp: (r) => r.socket?.remoteAddress || '127.0.0.1',
        parseJsonBody: (req) => new Promise((res) => { let d = ''; req.on('data', c => d += c); req.on('end', () => { try { res(JSON.parse(d || '{}')); } catch { res({}); } }); }),
        parseCookies: (req) => { const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > -1) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return o; },
        sendJson: (res, s, o) => { res.writeHead(s, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(o)); },
        nowStamp: () => new Date().toLocaleString('tr-TR')
    });

    http.createServer((req, res) => handler(req, res, false))
        .listen(PORT, () => console.log(`Bağımsız Staj Otomasyonu aktif -> http://localhost:${PORT}`));
}