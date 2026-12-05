// The chat request body `ask` sends: plain prompts unchanged, planner calls with a system message and a schema.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chatPayload } from '../src/ask.ts';

// --- TUNABLE PARAMETERS ---
const MODEL = 'openai/gpt-4o-mini';

test('a plain prompt is one user message and no response format', () => {
  const body = JSON.parse(chatPayload({ model: MODEL, prompt: 'hi' }));
  assert.deepEqual(body.messages, [{ role: 'user', content: 'hi' }]);
  assert.equal(body.response_format, undefined);
});

test('a planner call sends the system message first and asks for the schema', () => {
  const schema = { type: 'object', properties: { kind: { type: 'string' } }, required: ['kind'] };
  const body = JSON.parse(chatPayload({ model: MODEL, prompt: '{"user_segments":[]}', system: 'plan it', schema }));
  assert.deepEqual(body.messages.map((m: { role: string }) => m.role), ['system', 'user']);
  assert.equal(body.messages[0].content, 'plan it');
  assert.equal(body.response_format.type, 'json_schema');
  assert.deepEqual(body.response_format.json_schema.schema, schema);
});
