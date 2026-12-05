// Parser for the raw HTTP/1.1 create response that the two delivery shares
// combine to. Handles Content-Length and chunked transfer encoding.

// --- TUNABLE PARAMETERS ---
/// Prefix of every OpenRouter API key; used as a sanity check on the result.
const API_KEY_PREFIX = 'sk-or-';

const CRLF = Buffer.from('\r\n');
const HEADER_END = Buffer.from('\r\n\r\n');

export interface HttpResponse {
  status: number;
  /// Header names in lower case.
  headers: Map<string, string>;
  body: Buffer;
}

function decodeChunked(data: Buffer): Buffer {
  const chunks: Buffer[] = [];
  let position = 0;
  for (;;) {
    const lineEnd = data.indexOf(CRLF, position);
    if (lineEnd < 0) throw new Error('chunked body: missing chunk size line');
    const sizeText = data.subarray(position, lineEnd).toString('latin1').split(';')[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeText)) throw new Error('chunked body: invalid chunk size');
    const size = Number.parseInt(sizeText, 16);
    position = lineEnd + CRLF.length;
    if (size === 0) return Buffer.concat(chunks);
    if (position + size + CRLF.length > data.length) throw new Error('chunked body: truncated');
    chunks.push(data.subarray(position, position + size));
    position += size;
    if (!data.subarray(position, position + CRLF.length).equals(CRLF)) {
      throw new Error('chunked body: chunk not followed by CRLF');
    }
    position += CRLF.length;
  }
}

/// Parses one complete HTTP/1.1 response. Throws on a malformed or truncated one.
export function parseHttpResponse(raw: Uint8Array): HttpResponse {
  const data = Buffer.from(raw);
  const headerEnd = data.indexOf(HEADER_END);
  if (headerEnd < 0) throw new Error('HTTP response: header section not terminated');
  const [statusLine, ...headerLines] = data.subarray(0, headerEnd).toString('latin1').split('\r\n');
  const match = /^HTTP\/1\.1 (\d{3})(?: |$)/.exec(statusLine);
  if (!match) throw new Error('HTTP response: invalid status line');

  const headers = new Map<string, string>();
  for (const line of headerLines) {
    const colon = line.indexOf(':');
    if (colon <= 0) throw new Error('HTTP response: invalid header line');
    headers.set(line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim());
  }

  const rest = data.subarray(headerEnd + HEADER_END.length);
  let body: Buffer;
  if ((headers.get('transfer-encoding') ?? '').toLowerCase().includes('chunked')) {
    body = decodeChunked(rest);
  } else {
    const lengthText = headers.get('content-length');
    if (lengthText === undefined || !/^\d+$/.test(lengthText)) {
      throw new Error('HTTP response: no usable Content-Length');
    }
    const length = Number(lengthText);
    if (rest.length < length) throw new Error('HTTP response: body truncated');
    body = rest.subarray(0, length);
  }
  return { status: Number(match[1]), headers, body };
}

/// Extracts the API key from the JSON body of the create response. OpenRouter
/// returns it as the top-level `key` (DEVIATIONS.md D1); `data.key`, the place
/// the specification names, is accepted too.
export function extractApiKey(body: Uint8Array): string {
  let parsed: { key?: unknown; data?: { key?: unknown } };
  try {
    parsed = JSON.parse(Buffer.from(body).toString('utf8'));
  } catch {
    // The parse error is dropped: it can quote the body, which holds the key.
    throw new Error('create response body is not JSON');
  }
  const key = parsed?.key ?? parsed?.data?.key;
  if (typeof key !== 'string' || !key.startsWith(API_KEY_PREFIX)) {
    throw new Error('create response holds no API key');
  }
  return key;
}
