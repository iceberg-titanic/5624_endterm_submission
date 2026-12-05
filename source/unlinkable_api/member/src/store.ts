// Local wallet of the member: note secrets and session records, encrypted at
// rest with a password (scrypt, then AES-256-GCM). Losing this file or its
// password loses the money in the notes.

// --- TUNABLE PARAMETERS ---
/// Format version of the wallet file; also bound into the ciphertext.
const STORE_VERSION = 1;
/// scrypt work factors.
const SCRYPT_COST = 2 ** 15;
const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELISM = 1;
/// scrypt memory limit; must exceed 128 * cost * block size.
const SCRYPT_MAX_MEMORY_BYTES = 64 * 1024 * 1024;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const NONCE_BYTES = 12;
/// Suffix of the temporary file used for atomic replacement.
const TEMP_SUFFIX = '.tmp';

import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

export interface Config {
  rpcUrl: string;
  /// Address of the IcebergPool contract.
  pool: string;
  /// Block of the deployment; event scans start here.
  deployBlock: number;
}

/// A note the member can spend once its commitment is in the tree.
/// Field elements are decimal strings.
export interface Note {
  secret: string;
  /// Value in micro-USD.
  value: string;
  origin: 'deposit' | 'change' | 'refund';
}

export interface SessionRecord {
  /// bytes32 hex, equal to the nullifier of the spent note.
  sessionId: string;
  /// Cap in micro-USD.
  cap: string;
  /// Secret of the refund note that the contract inserts at settlement.
  refundSecret: string;
  /// X25519 delivery keypair of this session only, hex.
  deliverySecretKey: string;
  deliveryPublicKey: string;
  /// Block of the request transaction; null until it is confirmed.
  requestBlock: number | null;
  apiKey: string | null;
  /// True once a Settled, Cancelled or SettleTimedOut event was processed.
  closed: boolean;
}

export interface Wallet {
  config: Config;
  notes: Note[];
  sessions: SessionRecord[];
}

interface StoredFile {
  version: number;
  salt: string;
  nonce: string;
  ciphertext: string;
  tag: string;
}

function deriveKey(password: string, salt: Buffer): Buffer {
  return scryptSync(password, salt, KEY_BYTES, {
    N: SCRYPT_COST,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELISM,
    maxmem: SCRYPT_MAX_MEMORY_BYTES,
  });
}

export function walletExists(path: string): boolean {
  return existsSync(path);
}

/// Encrypts the wallet under a fresh salt and nonce and replaces the file
/// through a temporary file and a rename.
export function saveWallet(path: string, password: string, wallet: Wallet): void {
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(NONCE_BYTES);
  const key = deriveKey(password, salt);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from([STORE_VERSION]));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(wallet), 'utf8'), cipher.final()]);
  key.fill(0);
  const stored: StoredFile = {
    version: STORE_VERSION,
    salt: salt.toString('hex'),
    nonce: nonce.toString('hex'),
    ciphertext: ciphertext.toString('hex'),
    tag: cipher.getAuthTag().toString('hex'),
  };
  const temporary = path + TEMP_SUFFIX;
  writeFileSync(temporary, JSON.stringify(stored), { mode: 0o600 });
  renameSync(temporary, path);
}

export function loadWallet(path: string, password: string): Wallet {
  const stored = JSON.parse(readFileSync(path, 'utf8')) as StoredFile;
  if (stored.version !== STORE_VERSION) {
    throw new Error(`unsupported wallet file version ${stored.version}`);
  }
  const key = deriveKey(password, Buffer.from(stored.salt, 'hex'));
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(stored.nonce, 'hex'));
  decipher.setAAD(Buffer.from([STORE_VERSION]));
  decipher.setAuthTag(Buffer.from(stored.tag, 'hex'));
  try {
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(stored.ciphertext, 'hex')),
      decipher.final(),
    ]);
    return JSON.parse(plaintext.toString('utf8')) as Wallet;
  } catch {
    // The cause is dropped: it adds nothing and must not echo file contents.
    throw new Error('wrong password or damaged wallet file');
  } finally {
    key.fill(0);
  }
}
