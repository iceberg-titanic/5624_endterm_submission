// One chat completion with a delivered API key: POST /api/v1/chat/completions,
// through the Tor proxy when one is given. Server certificates are always
// verified. OpenRouter (or the mock) sees the prompt text in full.

// --- TUNABLE PARAMETERS ---
const CHAT_PATH = '/api/v1/chat/completions';
const DEFAULT_PORT = 443;
const REQUEST_TIMEOUT_MS = 120_000;
/// Largest reply body accepted.
const MAX_REPLY_BYTES = 1024 * 1024;
/// Characters of the provider's own error (OpenRouter error.metadata.raw) kept in a failure message.
const PROVIDER_ERROR_CHARS = 300;

import { readFileSync } from 'node:fs';
import https from 'node:https';
import type { Agent } from 'node:http';
import { rootCertificates } from 'node:tls';

export interface AskOptions {
  /// `name` or `name:port`.
  host: string;
  apiKey: string;
  model: string;
  prompt: string;
  /// System message sent before the prompt (the Iceberg planner's instructions), or none.
  system?: string;
  /// JSON schema the reply must follow (OpenRouter structured outputs), or none for free text.
  schema?: object;
  /// Tor SOCKS agent; null connects directly.
  agent: Agent | null;
  /// PEM file with one more trusted root (local mock). Adds to the default roots.
  extraRootCa: string | null;
}

export interface AskReply {
  text: string;
  model: string | null;
  /// Cost in USD when the server reports it.
  costUsd: number | null;
}

/// The chat completion request body: an optional system message, the prompt, and the JSON schema the reply
/// must follow (OpenRouter structured outputs) when one is given.
export function chatPayload(options: Pick<AskOptions, 'model' | 'prompt' | 'system' | 'schema'>): string {
  const messages = [
    ...(options.system ? [{ role: 'system', content: options.system }] : []),
    { role: 'user', content: options.prompt },
  ];
  return JSON.stringify({
    model: options.model,
    messages,
    ...(options.schema
      ? { response_format: { type: 'json_schema', json_schema: { name: 'reply', strict: false, schema: options.schema } } }
      : {}),
    usage: { include: true },
  });
}

export function ask(options: AskOptions): Promise<AskReply> {
  const [hostname, port] = options.host.split(':');
  const ca = options.extraRootCa
    ? [...rootCertificates, readFileSync(options.extraRootCa, 'utf8')]
    : undefined;
  const payload = chatPayload(options);
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname,
        port: port ? Number(port) : DEFAULT_PORT,
        path: CHAT_PATH,
        method: 'POST',
        headers: {
          Authorization: `Bearer ${options.apiKey}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          'Accept-Encoding': 'identity',
        },
        agent: options.agent ?? undefined,
        ca,
        timeout: REQUEST_TIMEOUT_MS,
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_REPLY_BYTES) {
            request.destroy(new Error('chat reply too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', reject);
        response.on('end', () => {
          let body: {
            choices?: { message?: { content?: unknown } }[];
            model?: unknown;
            usage?: { cost?: unknown };
            error?: { message?: unknown; metadata?: { raw?: unknown } };
          };
          try {
            body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          } catch {
            reject(new Error(`chat: HTTP status ${response.statusCode}, body is not JSON`));
            return;
          }
          if (response.statusCode !== 200) {
            const message = typeof body?.error?.message === 'string' ? body.error.message : '';
            // "Provider returned error" alone says nothing: the provider's own reason is in metadata.raw.
            const raw = body?.error?.metadata?.raw;
            const detail = raw === undefined ? '' : `: ${(typeof raw === 'string' ? raw : JSON.stringify(raw)).slice(0, PROVIDER_ERROR_CHARS)}`;
            reject(new Error(`chat: HTTP status ${response.statusCode} ${message}${detail}`.trim()));
            return;
          }
          const text = body?.choices?.[0]?.message?.content;
          if (typeof text !== 'string') {
            reject(new Error('chat: reply holds no message'));
            return;
          }
          resolve({
            text,
            model: typeof body.model === 'string' ? body.model : null,
            costUsd: typeof body.usage?.cost === 'number' ? body.usage.cost : null,
          });
        });
      },
    );
    request.on('timeout', () => request.destroy(new Error('chat: request timed out')));
    request.on('error', reject);
    request.end(payload);
  });
}
