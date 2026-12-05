// Check of a delivered API key: GET /api/v1/key with the key itself, through
// the Tor proxy when one is given. Server certificates are always verified.

// --- TUNABLE PARAMETERS ---
const KEY_INFO_PATH = '/api/v1/key';
const DEFAULT_PORT = 443;
const REQUEST_TIMEOUT_MS = 60_000;
/// Micro-USD per USD.
const MICRO = 1_000_000;

import { readFileSync } from 'node:fs';
import https from 'node:https';
import type { Agent } from 'node:http';
import { rootCertificates } from 'node:tls';

export interface KeyInfo {
  /// Spending limit in micro-USD; null when the key has none.
  limitMicroUsd: bigint | null;
  usageMicroUsd: bigint | null;
  /// Expiry as reported by OpenRouter (ISO 8601); null when the key has none.
  expiresAt: string | null;
}

export interface KeyCheckOptions {
  /// `name` or `name:port`.
  host: string;
  apiKey: string;
  /// Tor SOCKS agent; null connects directly.
  agent: Agent | null;
  /// PEM file with one more trusted root (local mock). Adds to the default roots.
  extraRootCa: string | null;
}

function toMicroUsd(usd: unknown): bigint | null {
  return typeof usd === 'number' ? BigInt(Math.round(usd * MICRO)) : null;
}

export function checkKey(options: KeyCheckOptions): Promise<KeyInfo> {
  const [hostname, port] = options.host.split(':');
  const ca = options.extraRootCa
    ? [...rootCertificates, readFileSync(options.extraRootCa, 'utf8')]
    : undefined;
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname,
        port: port ? Number(port) : DEFAULT_PORT,
        path: KEY_INFO_PATH,
        method: 'GET',
        headers: { Authorization: `Bearer ${options.apiKey}`, 'Accept-Encoding': 'identity' },
        agent: options.agent ?? undefined,
        ca,
        timeout: REQUEST_TIMEOUT_MS,
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('error', reject);
        response.on('end', () => {
          if (response.statusCode !== 200) {
            reject(new Error(`key check: HTTP status ${response.statusCode}`));
            return;
          }
          try {
            const data = JSON.parse(Buffer.concat(chunks).toString('utf8')).data;
            resolve({
              limitMicroUsd: toMicroUsd(data.limit),
              usageMicroUsd: toMicroUsd(data.usage),
              expiresAt: typeof data.expires_at === 'string' ? data.expires_at : null,
            });
          } catch {
            reject(new Error('key check: unexpected response body'));
          }
        });
      },
    );
    request.on('timeout', () => request.destroy(new Error('key check: timed out')));
    request.on('error', reject);
    request.end();
  });
}
