import { createHash } from 'node:crypto';
import { logger } from './logger.js';

/**
 * ThreatLocker portal-instance auto-detection.
 *
 * Portals are sharded into lettered instances (portal.b … portal.h) and an
 * API key only exists on the instance it was created on — every other
 * instance answers HTTP 440. When a tenant doesn't supply their instance,
 * probing all of them with the key finds the right one.
 */

export const PORTAL_INSTANCES = ['g', 'b', 'c', 'd', 'e', 'f', 'h'] as const;

const PROBE_PATH = '/portalapi/ApprovalRequest/ApprovalRequestGetCount';
const PROBE_TIMEOUT_MS = 8000;

// A key's home instance never changes, so detection is cached for the process
// lifetime — keyed by key hash so raw keys never sit in a long-lived map.
const cache = new Map<string, string>();

export function clearInstanceCache(): void {
  cache.clear();
}

export async function detectInstance(apiKey: string): Promise<string> {
  const cacheKey = createHash('sha256').update(apiKey).digest('hex');
  const cached = cache.get(cacheKey);
  if (cached) return cached;

  const probes = PORTAL_INSTANCES.map(async (instance) => {
    const res = await fetch(`https://portalapi.${instance}.threatlocker.com${PROBE_PATH}`, {
      headers: { Authorization: apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return instance;
  });

  try {
    const instance = await Promise.any(probes);
    cache.set(cacheKey, instance);
    logger.info('Auto-detected ThreatLocker portal instance', { instance });
    return instance;
  } catch (err) {
    throw new Error(describeProbeFailure(err));
  }
}

/**
 * Explain why every probe failed, from the per-instance errors, so the real cause shows: HTTP 440
 * everywhere means the key is not known on any instance; 401/403 means the key is known but may not
 * read approval requests; network errors mean the portal could not be reached at all.
 */
export function describeProbeFailure(err: unknown): string {
  const errors = err instanceof AggregateError ? err.errors : [err];
  const outcomes = errors.map((e, i) => `${PORTAL_INSTANCES[i] ?? '?'}: ${e instanceof Error ? e.message : String(e)}`);
  const statuses = errors.map((e) => (e instanceof Error ? /^HTTP (\d+)$/.exec(e.message)?.[1] : undefined));
  let cause: string;
  if (statuses.every((x) => x === '440')) {
    cause = 'No portal instance recognises this API key (HTTP 440 everywhere): check the key value, or generate a new one.';
  } else if (statuses.some((x) => x === '401' || x === '403')) {
    cause =
      'An instance knows the key but refused it (HTTP 401/403): check the API user role can view approvals, ' +
      'or set THREATLOCKER_INSTANCE to skip this check.';
  } else if (statuses.every((x) => x === undefined)) {
    cause = 'No portal instance could be reached (network or timeout): check outbound HTTPS to portalapi.<instance>.threatlocker.com.';
  } else {
    cause = 'Verify the API key, or set THREATLOCKER_INSTANCE explicitly.';
  }
  return `Could not auto-detect the ThreatLocker portal instance. ${cause} Probe results: ${outcomes.join('; ')}.`;
}
