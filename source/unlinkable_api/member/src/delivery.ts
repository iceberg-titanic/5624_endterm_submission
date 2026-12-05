// Delivery of the key to the member (spec section 8.4): each minter seals one
// share to the session's delivery public key with a libsodium sealed box.
// Plaintext layout: version(1) || minterIndex(1) || sessionId(32) || shareBytes.
// The XOR of the two shares is the raw HTTP create response.

// --- TUNABLE PARAMETERS ---
/// Payload format version, first plaintext byte.
const VERSION = 1;
/// Bytes before the share in the plaintext.
const HEADER_LEN = 34;
/// Minter indices that must both deliver.
export const SHARE_INDICES = [0, 1] as const;

import sodium from 'libsodium-wrappers';

export interface DeliveryKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface OpenedShare {
  minterIndex: number;
  share: Uint8Array;
}

/// New X25519 keypair from fresh randomness. One per request; never derived
/// from a wallet key.
export async function newDeliveryKeypair(): Promise<DeliveryKeypair> {
  await sodium.ready;
  const pair = sodium.crypto_box_keypair();
  return { publicKey: pair.publicKey, secretKey: pair.privateKey };
}

/// Opens one Delivery ciphertext. Returns null when it is not a valid delivery
/// for this keypair and session.
export async function openShare(
  ciphertext: Uint8Array,
  keypair: DeliveryKeypair,
  sessionId: Uint8Array,
): Promise<OpenedShare | null> {
  await sodium.ready;
  let plaintext: Uint8Array;
  try {
    plaintext = sodium.crypto_box_seal_open(ciphertext, keypair.publicKey, keypair.secretKey);
  } catch {
    return null;
  }
  if (plaintext.length < HEADER_LEN || plaintext[0] !== VERSION) return null;
  if (!Buffer.from(plaintext.subarray(2, HEADER_LEN)).equals(Buffer.from(sessionId))) return null;
  return { minterIndex: plaintext[1], share: plaintext.subarray(HEADER_LEN) };
}

/// XOR of the two shares.
export function combineShares(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) throw new Error('delivery shares differ in length');
  return a.map((byte, index) => byte ^ b[index]);
}
