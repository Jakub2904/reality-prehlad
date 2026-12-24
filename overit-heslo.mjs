// Overí heslo rovnako ako stránka: PBKDF2 -> HMAC kontrola -> AES-CBC dešifrovanie.
// Spustenie:  HESLO='tvoje heslo' node overit-heslo.mjs
import { readFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const heslo = process.env.HESLO;
if (!heslo) { console.error('Nastav premennú HESLO, napr.  HESLO=\'...\' node overit-heslo.mjs'); process.exit(2); }

const html = readFileSync(new URL('./index.html', import.meta.url), 'utf8');
const B = JSON.parse(html.match(/const B = (\{.*?\});/s)[1]);
const bajty = s => Uint8Array.from(Buffer.from(s, 'base64'));

const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(heslo), 'PBKDF2', false, ['deriveBits']);
const t0 = Date.now();
const bity = new Uint8Array(await crypto.subtle.deriveBits(
  { name: 'PBKDF2', hash: 'SHA-256', salt: bajty(B.sol), iterations: B.kola }, k, 512));
const cas = Date.now() - t0;

const iv = bajty(B.iv), sifra = bajty(B.sifra);
const spolu = new Uint8Array(iv.length + sifra.length);
spolu.set(iv); spolu.set(sifra, iv.length);

const mk = await crypto.subtle.importKey('raw', bity.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
const ok = await crypto.subtle.verify('HMAC', mk, bajty(B.podpis), spolu);

console.log(`Iterácie PBKDF2: ${B.kola.toLocaleString('sk')}  (odvodenie kľúča trvalo ${cas} ms)`);
if (!ok) { console.log('❌  Heslo NESEDÍ (HMAC nesúhlasí).'); process.exit(1); }

const ak = await crypto.subtle.importKey('raw', bity.slice(0, 32), 'AES-CBC', false, ['decrypt']);
const obsah = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, ak, sifra));
console.log(`✅  Heslo SEDÍ. Dešifrovaný obsah má ${obsah.length.toLocaleString('sk')} znakov.`);
