import assert from 'node:assert/strict';
import { test } from 'node:test';
import { extractApiKey, parseHttpResponse } from '../src/http.ts';

const KEY = 'sk-or-v1-' + 'ab'.repeat(32);
const BODY = JSON.stringify({ data: { hash: 'h', limit: 1 }, key: KEY });

test('content-length response', () => {
  const raw = Buffer.from(
    `HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: ${BODY.length}\r\n\r\n${BODY}`,
  );
  const response = parseHttpResponse(raw);
  assert.equal(response.status, 201);
  assert.equal(response.headers.get('content-type'), 'application/json');
  assert.equal(extractApiKey(response.body), KEY);
});

test('chunked response', () => {
  const first = BODY.slice(0, 10);
  const second = BODY.slice(10);
  const raw = Buffer.from(
    'HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n' +
      `${first.length.toString(16)}\r\n${first}\r\n` +
      `${second.length.toString(16)};ext=1\r\n${second}\r\n0\r\n\r\n`,
  );
  assert.equal(extractApiKey(parseHttpResponse(raw).body), KEY);
});

test('truncated responses are rejected', () => {
  assert.throws(() => parseHttpResponse(Buffer.from('HTTP/1.1 201 Created\r\nContent-Length: 5\r\n')));
  assert.throws(() => parseHttpResponse(Buffer.from('HTTP/1.1 201 Created\r\nContent-Length: 50\r\n\r\nshort')));
  assert.throws(() =>
    parseHttpResponse(Buffer.from('HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nshort\r\n')),
  );
  assert.throws(() => parseHttpResponse(Buffer.from('garbage\r\n\r\n')));
});

test('key at data.key is accepted, missing key is rejected', () => {
  assert.equal(extractApiKey(Buffer.from(JSON.stringify({ data: { key: KEY } }))), KEY);
  assert.throws(() => extractApiKey(Buffer.from('{"data":{}}')));
  assert.throws(() => extractApiKey(Buffer.from('{"key":"not-a-key"}')));
  assert.throws(() => extractApiKey(Buffer.from('not json')));
});

test('a JSON error does not quote the body', () => {
  assert.throws(
    () => extractApiKey(Buffer.from(`{"key":"${KEY}"`)),
    (error: Error) => !error.message.includes(KEY),
  );
});
