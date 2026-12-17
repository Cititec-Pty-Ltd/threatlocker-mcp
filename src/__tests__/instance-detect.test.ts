import { describe, it, expect, afterEach, vi } from 'vitest';
import { detectInstance, clearInstanceCache, PORTAL_INSTANCES } from '../utils/instance-detect.js';

afterEach(() => {
  vi.unstubAllGlobals();
  clearInstanceCache();
});

// ThreatLocker signals "key does not exist on this instance" with HTTP 440;
// the one instance the key was created on answers 200.
function stubFetchAccepting(accepted: string): string[] {
  const calls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string | URL) => {
      calls.push(String(url));
      const ok = String(url).includes(`portalapi.${accepted}.threatlocker.com`);
      return { ok, status: ok ? 200 : 440 } as Response;
    }),
  );
  return calls;
}

describe('detectInstance', () => {
  it('returns the instance that accepts the API key', async () => {
    stubFetchAccepting('h');
    await expect(detectInstance('key-1')).resolves.toBe('h');
  });

  it('probes every known portal instance', async () => {
    const calls = stubFetchAccepting('h');
    await detectInstance('key-2');
    for (const i of PORTAL_INSTANCES) {
      expect(calls.some((u) => u.includes(`portalapi.${i}.threatlocker.com`))).toBe(true);
    }
  });

  it('caches detection per API key so repeat calls skip the probes', async () => {
    stubFetchAccepting('e');
    await detectInstance('key-3');
    const fetchMock = globalThis.fetch as ReturnType<typeof vi.fn>;
    const callsAfterFirst = fetchMock.mock.calls.length;
    await detectInstance('key-3');
    expect(fetchMock.mock.calls.length).toBe(callsAfterFirst);
  });

  it('says the key is unknown when every instance answers HTTP 440', async () => {
    stubFetchAccepting('none-of-them');
    const err = await detectInstance('bad-key').catch((e: Error) => e);
    expect(String(err)).toMatch(/No portal instance recognises this API key/);
    expect(String(err)).toMatch(/g: HTTP 440/);
  });

  it('says the key was refused when an instance answers 401 or 403', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const status = String(url).includes('portalapi.g.threatlocker.com') ? 403 : 440;
        return { ok: false, status } as Response;
      }),
    );
    const err = await detectInstance('weak-key').catch((e: Error) => e);
    expect(String(err)).toMatch(/refused it \(HTTP 401\/403\)/);
    expect(String(err)).toMatch(/g: HTTP 403/);
  });

  it('says the portal could not be reached when every probe fails on the network', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('fetch failed'); }));
    const err = await detectInstance('any-key').catch((e: Error) => e);
    expect(String(err)).toMatch(/could be reached/);
  });

  it('still detects when probes to other instances throw network errors', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        if (String(url).includes('portalapi.c.threatlocker.com')) {
          return { ok: true, status: 200 } as Response;
        }
        throw new Error('fetch failed');
      }),
    );
    await expect(detectInstance('key-4')).resolves.toBe('c');
  });
});
