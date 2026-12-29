// A user's identity: the two key pairs, made and kept in this browser.
//
//   RSA-2048 (OAEP, SHA-256)   wraps and unwraps file keys
//   Umbral (secp256k1)         signs the login challenge; proxy re-encryption
//
// The private halves leave the browser only inside a BUNDLE: JSON encrypted
// with AES-256-GCM under a key derived from the user's password (PBKDF2). The
// server stores the bundle and cannot open it.

import * as umbral from '@nucypher/umbral-pre';
import { b64, concat, fingerprint, plain, unb64, utf8 } from './bytes';

export const KDF_ITERATIONS = 600_000;

export interface Identity {
  username: string;
  rsaPrivate: CryptoKey;
  rsaPkcs8: Uint8Array;
  rsaPublicPem: string;
  umbralSecret: umbral.SecretKey;
}

export interface KeyBundle {
  v: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt_b64: string;
  iv_b64: string;
  ciphertext_b64: string;
}

interface BundleSecrets {
  username: string;
  rsa_pkcs8_b64: string;
  rsa_public_pem: string;
  umbral_sk_b64: string;
}

const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' } as const;

function pem(spki: Uint8Array): string {
  const body = b64(spki).match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`;
}

export function pemToDer(text: string): Uint8Array<ArrayBuffer> {
  return unb64(text.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
}

export async function generateIdentity(username: string): Promise<Identity> {
  const pair = await crypto.subtle.generateKey(
    { ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
  const rsaPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return {
    username,
    rsaPrivate: pair.privateKey,
    rsaPkcs8,
    rsaPublicPem: pem(spki),
    umbralSecret: umbral.SecretKey.random(),
  };
}

export function umbralPublicB64(identity: Identity): string {
  return b64(identity.umbralSecret.publicKey().toCompressedBytes());
}

// --- serialising an identity (for a bundle, or for this tab's session) -------

export function toSecrets(identity: Identity): BundleSecrets {
  return {
    username: identity.username,
    rsa_pkcs8_b64: b64(identity.rsaPkcs8),
    rsa_public_pem: identity.rsaPublicPem,
    umbral_sk_b64: b64(identity.umbralSecret.toBEBytes()),
  };
}

export async function fromSecrets(secrets: BundleSecrets): Promise<Identity> {
  const rsaPkcs8 = unb64(secrets.rsa_pkcs8_b64);
  return {
    username: secrets.username,
    rsaPrivate: await crypto.subtle.importKey('pkcs8', rsaPkcs8, RSA, false, ['decrypt']),
    rsaPkcs8,
    rsaPublicPem: secrets.rsa_public_pem,
    umbralSecret: umbral.SecretKey.fromBEBytes(unb64(secrets.umbral_sk_b64)),
  };
}

// --- the password-locked bundle ---------------------------------------------

async function bundleKey(password: string, salt: Uint8Array, iterations: number, usage: KeyUsage) {
  const material = await crypto.subtle.importKey('raw', utf8(password.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: plain(salt), iterations },
    material, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

export async function lockBundle(identity: Identity, password: string, iterations = KDF_ITERATIONS): Promise<KeyBundle> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await bundleKey(password, salt, iterations, 'encrypt');
  const sealed = await crypto.subtle.encrypt(
    // The username is authenticated, so a bundle cannot be served under another name.
    { name: 'AES-GCM', iv, additionalData: utf8(identity.username) }, key, utf8(JSON.stringify(toSecrets(identity))));
  return {
    v: 1, kdf: 'PBKDF2-SHA256', iterations,
    salt_b64: b64(salt), iv_b64: b64(iv), ciphertext_b64: b64(new Uint8Array(sealed)),
  };
}

export class WrongPasswordError extends Error {}

export async function unlockBundle(username: string, bundle: KeyBundle, password: string): Promise<Identity> {
  if (bundle.v !== 1 || bundle.kdf !== 'PBKDF2-SHA256') throw new Error('This key bundle uses a format this app does not know.');
  const key = await bundleKey(password, unb64(bundle.salt_b64), bundle.iterations, 'decrypt');
  let opened: ArrayBuffer;
  try {
    opened = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(bundle.iv_b64), additionalData: utf8(username) }, key, unb64(bundle.ciphertext_b64));
  } catch {
    throw new WrongPasswordError('That password does not unlock this account.');
  }
  return fromSecrets(JSON.parse(new TextDecoder().decode(opened)));
}

// --- signing in --------------------------------------------------------------

/** The exact bytes signed for one login attempt (auth_protocol.login_message). */
export function loginMessage(username: string, nonce: string): Uint8Array {
  return concat([utf8('secure-file-sharing/login/v1\n'), utf8(username), utf8('\n'), utf8(nonce)]);
}

export function signLogin(identity: Identity, nonce: string): Uint8Array {
  return new umbral.Signer(identity.umbralSecret).sign(loginMessage(identity.username, nonce)).toBEBytes();
}

// --- fingerprints ------------------------------------------------------------

export async function rsaFingerprint(publicPem: string): Promise<string> {
  return fingerprint(pemToDer(publicPem));
}

export async function umbralFingerprint(publicKeyB64: string): Promise<string> {
  return fingerprint(unb64(publicKeyB64));
}

// --- password strength -------------------------------------------------------

/** 0 (too weak to accept) to 4. Deliberately simple: length and variety. */
export function passwordScore(password: string): number {
  if (password.length < 10) return 0;
  let score = 1;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((kind) => kind.test(password)).length;
  if (kinds >= 3 || password.trim().split(/\s+/).length >= 3) score += 1;
  return Math.min(score, 4);
}

/** A recovery code: 20 characters from an alphabet without lookalikes. */
export function generateRecoveryCode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const text = Array.from(bytes, (byte) => alphabet[byte % alphabet.length]).join('');
  return text.match(/.{5}/g)!.join('-');
}
