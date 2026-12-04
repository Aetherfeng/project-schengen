import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest, dispatch, verifyRun } from './blind-review.mjs';

function fixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  const packet = { question: 'What happens when the two dates differ?', sources: [
    { title: 'Synthetic fixture', url: 'https://example.org/statute', pinpoint: '§1',
      version: 'test edition', text: 'Use the later date.', sha256: digest('Use the later date.') }
  ] };
  const bytes = Buffer.from(JSON.stringify(packet));
  const signature = sign(null, bytes, privateKey);
  const response = Buffer.from(JSON.stringify({ model: 'gpt-6.2-sol', status: 'completed', output: [
    { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Synthetic initial report' }] }
  ] }));
  return { pub, privateKey, packet, bytes, signature, response };
}

async function runDir(t) {
  const root = await mkdtemp(join(tmpdir(), 'blind-review-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return { root, dir: join(root, 'capture') };
}

test('only signed neutral packet and fixed instructions reach the model boundary', async t => {
  const { dir, root } = await runDir(t);
  const { pub, privateKey, packet, bytes, signature, response } = fixture();
  const canary = 'FORBIDDEN-MAIN-TEAM-RESULT-072';
  await writeFile(join(root, 'previous-findings.md'), canary);
  t.mock.method(process, 'cwd', () => root);
  let outbound;
  await dispatch(bytes, signature, pub, dir, async body => { outbound = body; return response; });
  const parsed = JSON.parse(outbound);
  assert.deepEqual(Object.keys(parsed).sort(), ['input', 'instructions', 'model', 'store', 'tool_choice', 'tools']);
  assert.deepEqual(JSON.parse(parsed.input), packet);
  assert.equal(parsed.store, false);
  assert.equal(parsed.model, 'gpt-6.2-sol');
  assert.deepEqual(parsed.tools, []);
  assert.equal(parsed.tool_choice, 'none');
  assert.ok(!outbound.toString().includes(canary));
  assert.ok(outbound.equals(await readFile(join(dir, 'request.json'))));
  const receipt = await readFile(join(dir, 'receipt.json'));
  const seal = sign(null, receipt, privateKey);
  assert.equal(await verifyRun(dir, pub, seal), digest(receipt));
  await assert.rejects(dispatch(bytes, signature, pub, dir, () => { throw Error('unexpected retry'); }), /EEXIST/);
  await writeFile(join(dir, 'report.txt'), 'rewritten');
  await assert.rejects(verifyRun(dir, pub, seal), /report mismatch/);
});

test('unsigned, altered or overbroad packets fail before transmission', async t => {
  const { dir } = await runDir(t);
  const { pub, privateKey, packet, bytes, signature } = fixture();
  let calls = 0;
  const network = () => { calls++; throw Error('unexpected call'); };
  await assert.rejects(dispatch(bytes, Buffer.alloc(64), pub, dir, network), /signature mismatch/);
  await assert.rejects(dispatch(Buffer.concat([bytes, Buffer.from(' ')]), signature, pub, dir, network), /signature mismatch/);
  const broad = Buffer.from(JSON.stringify({ ...packet, past_findings: ['secret'] }));
  await assert.rejects(dispatch(broad, sign(null, broad, privateKey), pub, dir, network), /unexpected or missing field/);
  packet.sources[0].text = 'changed';
  const stale = Buffer.from(JSON.stringify(packet));
  await assert.rejects(dispatch(stale, sign(null, stale, privateKey), pub, dir, network), /extract digest/);
  assert.equal(calls, 0);
});

test('wrong model, tool output and interrupted transport cannot yield a receipt', async t => {
  for (const mode of ['model', 'tool', 'transport']) {
    const { dir } = await runDir(t);
    const { pub, bytes, signature, response } = fixture();
    const invalid = JSON.parse(response);
    if (mode === 'model') invalid.model = 'another-model';
    if (mode === 'tool') invalid.output.push({ type: 'web_search_call' });
    await assert.rejects(dispatch(bytes, signature, pub, dir, async () => {
      if (mode === 'transport') throw Error('offline');
      return Buffer.from(JSON.stringify(invalid));
    }), /unexpected|offline/);
    await assert.rejects(readFile(join(dir, 'receipt.json')), /ENOENT/);
  }
});

test('rewritten report and local hashes cannot pass externally signed freeze', async t => {
  const { dir } = await runDir(t);
  const { pub, privateKey, bytes, signature, response } = fixture();
  await dispatch(bytes, signature, pub, dir, async () => response);
  const receiptPath = join(dir, 'receipt.json');
  const receipt = await readFile(receiptPath);
  const seal = sign(null, receipt, privateKey);
  const altered = JSON.parse(response);
  altered.output[0].content[0].text = 'changed';
  const raw = Buffer.from(JSON.stringify(altered));
  const hashes = JSON.parse(receipt);
  hashes['report.txt'] = digest('changed');
  hashes['response.json'] = digest(raw);
  await writeFile(join(dir, 'report.txt'), 'changed');
  await writeFile(join(dir, 'response.json'), raw);
  await writeFile(receiptPath, JSON.stringify(hashes));
  await assert.rejects(verifyRun(dir, pub, seal), /signature mismatch/);
});
