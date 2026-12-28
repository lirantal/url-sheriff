import { test, describe, beforeEach, mock } from 'node:test'
import assert from 'node:assert'
import URLSheriff from '../src/main.ts'

describe('SSRF isSafeURL Sanity suite #1', () => {

  beforeEach(() => {
    mock.reset()
  });

  test('If a URL uses a host set to a localhost IP address, an exception is thrown', async (t) => {

    const sheriff = new URLSheriff()

    await assert.rejects(
      sheriff.isSafeURL('http://127.0.0.1:3000'),
      {
        name: 'Error',
        message: 'URL uses a private hostname'
      }
    )

  })

  test('If a URL uses a host set to a localhost domain, an exception is thrown', async (t) => {

    const sheriff = new URLSheriff({})

    await assert.rejects(
      sheriff.isSafeURL('http://localhost:3000'),
      {
        name: 'Error',
        message: 'URL uses a private hostname'
      }
    )

  })

  test('If a URL uses a public hostname then it is allowed', async (t) => {
    const sheriff = new URLSheriff({})
    const isSafe = await sheriff.isSafeURL('https://example.com')
    assert.strictEqual(isSafe, true);
  })

  test('If a URL uses a public IP address in the range of 172.32.0.0 then it should be allowed', async (t) => {
    const sheriff = new URLSheriff({})
    const isSafe = await sheriff.isSafeURL('https://172.32.1.2')
    assert.strictEqual(isSafe, true);
  })

  test('Providing custom DNS resolver servers will use them', async (t) => {
    const sheriff = new URLSheriff({
      dnsResolvers: ['1.1.1.1', '8.8.8.8']
    })
    const isSafe = await sheriff.isSafeURL('https://example.com')
    assert.strictEqual(isSafe, true);
  })

  test('If a URL uses a private IPv6 literal, an exception is thrown without DNS lookup', async (t) => {
    const sheriff = new URLSheriff({})
    const hostnameLookupMock = t.mock.method(sheriff, 'hostnameLookup', async () => {
      assert.fail('IPv6 literals should be validated as IP addresses without DNS lookup')
    })

    for (const url of ['http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[fc00::1]/']) {
      await assert.rejects(
        sheriff.isSafeURL(url),
        {
          name: 'Error',
          message: 'URL uses a private hostname'
        }
      )
    }

    assert.strictEqual(hostnameLookupMock.mock.callCount(), 0, 'hostnameLookup should not be called for IPv6 literals')
  })

  test('If a URL uses an IPv4-compatible IPv6 literal, an exception is thrown without DNS lookup', async (t) => {
    const sheriff = new URLSheriff({})
    const hostnameLookupMock = t.mock.method(sheriff, 'hostnameLookup', async () => {
      assert.fail('IPv6 literals should be validated as IP addresses without DNS lookup')
    })

    for (const url of ['http://[::127.0.0.1]/', 'http://[::169.254.169.254]/', 'http://[::a00:1]/']) {
      await assert.rejects(
        sheriff.isSafeURL(url),
        {
          name: 'Error',
          message: 'URL uses a private hostname'
        }
      )
    }

    assert.strictEqual(await sheriff.isSafeURL('http://[2606:4700:4700::1111]/'), true)
    assert.strictEqual(hostnameLookupMock.mock.callCount(), 0, 'hostnameLookup should not be called for IPv6 literals')
  })

  test('If an explicitly allowed scheme has no hostname, an exception is thrown before lookup', async (t) => {
    const sheriff = new URLSheriff({ allowedSchemes: ['file'] })
    const hostnameLookupMock = t.mock.method(sheriff, 'hostnameLookup', async () => {
      assert.fail('Hostless URLs must be rejected before DNS lookup')
    })

    await assert.rejects(
      sheriff.isSafeURL('file:///etc/passwd'),
      {
        name: 'Error',
        message: 'URL must include a hostname'
      }
    )

    assert.strictEqual(hostnameLookupMock.mock.callCount(), 0)
  })

  test('If hostname resolution returns no addresses, an exception is thrown', async (t) => {
    const sheriff = new URLSheriff()
    t.mock.method(sheriff, 'hostnameLookup', async () => [])

    await assert.rejects(
      sheriff.isSafeURL('https://example.com'),
      {
        name: 'Error',
        message: 'Could not resolve hostname: example.com'
      }
    )
  })

  test.skip('If a URL uses an IPv4 Mapped address via IPv6 that turns out to be reserved, throw the exception', async (t) => {
    // this doesn't yet pass because it the ipv6 address doesn't get passed through new URL() anyway

    const sheriff = new URLSheriff({})

    await assert.rejects(
      sheriff.isSafeURL('https://::ffff:192.0.2.128:3000'),
      {
        name: 'Error',
        message: 'URL uses a private hostname'
      }
    )
  });
});