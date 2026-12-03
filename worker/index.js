// "Cartero" de FAMILIA: recibe el id de un cambio, lo lee en Firebase y
// envía una notificación a los móviles de los demás miembros.
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'content-type',
};
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'content-type': 'application/json' } });

function b64url(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const b64urlStr = (str) => b64url(new TextEncoder().encode(str));

let cached = { token: null, exp: 0 };
export async function googleToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  if (cached.token && cached.exp - 60 > now) return cached.token;
  const header = b64urlStr(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64urlStr(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  }));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(header + '.' + claim));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + header + '.' + claim + '.' + b64url(sig),
  });
  const d = await r.json();
  if (!d.access_token) throw new Error('Sin token de Google: ' + JSON.stringify(d));
  cached = { token: d.access_token, exp: now + (d.expires_in || 3600) };
  return d.access_token;
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (req.method === 'GET') return json({ ok: true, servicio: 'familia-avisos', configurado: !!env.FIREBASE_SA });
    if (req.method !== 'POST') return json({ error: 'metodo' }, 405);
    try {
      const { id } = await req.json();
      if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,40}$/.test(id)) return json({ error: 'id' }, 400);
      const sa = JSON.parse(env.FIREBASE_SA);
      const at = await googleToken(sa);
      const db = env.DB_URL;
      const q = '.json?access_token=' + at;

      const cambio = await (await fetch(`${db}/calendario/cambios/${id}${q}`)).json();
      if (!cambio) return json({ enviado: 0, motivo: 'no existe' });
      if (cambio.enviado) return json({ enviado: 0, motivo: 'ya enviado' });
      if (Date.now() - (cambio.ts || 0) > 10 * 60 * 1000) return json({ enviado: 0, motivo: 'antiguo' });
      await fetch(`${db}/calendario/cambios/${id}${q}`, { method: 'PATCH', body: JSON.stringify({ enviado: true }) });

      const tokens = (await (await fetch(`${db}/calendario/tokens${q}`)).json()) || {};
      let enviados = 0;
      for (const [key, t] of Object.entries(tokens)) {
        if (!t || !t.token) continue;
        if (cambio.by && t.member === cambio.by) continue; // no avisar a quien lo ha añadido
        const r = await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
          method: 'POST',
          headers: { authorization: 'Bearer ' + at, 'content-type': 'application/json' },
          body: JSON.stringify({
            message: {
              token: t.token,
              notification: { title: String(cambio.titulo || 'FAMILIA').slice(0, 100), body: String(cambio.texto || '').slice(0, 300) },
              android: { priority: 'HIGH', notification: { channel_id: 'familia', sound: 'default' } },
            },
          }),
        });
        if (r.ok) { enviados++; continue; }
        const err = await r.text();
        if (r.status === 404 || err.includes('UNREGISTERED')) {
          await fetch(`${db}/calendario/tokens/${key}${q}`, { method: 'DELETE' });
        }
      }
      return json({ enviado: enviados });
    } catch (e) {
      return json({ error: String(e.message || e) }, 500);
    }
  },
};
