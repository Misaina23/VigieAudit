import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import test from 'node:test';
import { requestPinnedHttp } from './passiveRecon.ts';

test('HTTP reconnaissance connects to the validated IP, not a second DNS result', async () => {
  const server = createServer((req, res) => {
    assert.equal(req.url, '/health?check=1');
    res.setHeader('content-type', 'text/plain');
    res.end('local test response');
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  try {
    const address = server.address();
    assert.ok(address && typeof address !== 'string');

    const result = await requestPinnedHttp(
      new URL(`http://does-not-resolve.invalid:${address.port}/health?check=1`),
      '127.0.0.1',
    );

    assert.equal(result.statusCode, 200);
    assert.equal(result.body, 'local test response');
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
});
