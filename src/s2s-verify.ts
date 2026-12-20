/**
 * Verifies the conduit gateway's service-to-service auth header
 * (gateway#377 parity — closes the confused-deputy gap where a compromised
 * sibling sidecar in the shared ACA environment could otherwise impersonate
 * the gateway to this container).
 *
 * This is a near-verbatim port of conduit's `verifyS2sHeader`
 * (src/proxy/s2s.ts) — intentionally unchanged logic, ported once and kept
 * in sync. `secret` is treated as an opaque value: since gateway#377
 * Finding B, the gateway derives a per-vendor subkey from its master
 * secret and this container is provisioned (via CONDUIT_S2S_SECRET) with
 * only its own derived value, never the raw master — a sibling sidecar
 * holds a DIFFERENT derived value and cannot forge a header that verifies
 * here. This function doesn't need to know that; it just checks whatever
 * secret it's handed.
 *
 * What the proof covers: the HMAC is over the timestamp only (`t=<unix>`),
 * keyed with this container's secret. It shows that the sender holds the
 * secret and when the header was minted; it is not bound to the request's
 * method, path or body, so it is valid for any request inside the skew
 * window. Binding it to the request needs a new header version minted by the
 * gateway first; this side cannot add that alone without refusing the gateway.
 * Until then the window can be narrowed (CONDUIT_S2S_MAX_SKEW_SECONDS, see
 * resolveS2sMaxSkewSeconds) and the port must stay reachable by the gateway only.
 *
 * Empty secret => always returns false. The HTTP server refuses to start
 * when CONDUIT_S2S_SECRET is empty (see src/http-server.ts). The only
 * exception is MCP_ALLOW_INSECURE_DEV=1, which is local-development only:
 * there is then no secret to verify, so the caller skips this check.
 */
import { createHmac, timingSafeEqual } from "node:crypto";

/** Request header carrying the S2S proof. Node lowercases incoming header names. */
export const S2S_HEADER = "x-gateway-s2s";

// The timestamp is a plain decimal integer with no leading zero, which is
// what the gateway mints: the HMAC is computed over the number, so "t=007"
// would otherwise verify with the signature for "t=7".
const HEADER_VALUE_RE = /^t=(0|[1-9]\d{0,14}),v1=([0-9a-f]{64})$/;

/** The gateway's own window. CONDUIT_S2S_MAX_SKEW_SECONDS can only narrow it. */
export const DEFAULT_S2S_MAX_SKEW_SECONDS = 300;
export const S2S_MAX_SKEW_ENV = "CONDUIT_S2S_MAX_SKEW_SECONDS";

/**
 * Reads the optional narrower window. Unset or blank keeps the default. A
 * value that is not a whole number from 1 to the default is not used: the
 * default applies and `invalid` carries the rejected text for a warning.
 */
export function resolveS2sMaxSkewSeconds(raw: string | undefined = process.env[S2S_MAX_SKEW_ENV]): {
  seconds: number;
  invalid?: string;
} {
  const text = (raw ?? "").trim();
  if (text === "") return { seconds: DEFAULT_S2S_MAX_SKEW_SECONDS };
  const seconds = /^\d{1,3}$/.test(text) ? Number(text) : NaN;
  if (!(seconds >= 1 && seconds <= DEFAULT_S2S_MAX_SKEW_SECONDS)) {
    return { seconds: DEFAULT_S2S_MAX_SKEW_SECONDS, invalid: text };
  }
  return { seconds };
}

export function verifyS2sHeader(
  headerValue: string | undefined,
  secret: string,
  maxSkewSeconds = DEFAULT_S2S_MAX_SKEW_SECONDS
): boolean {
  if (!secret || !headerValue) return false;
  const match = HEADER_VALUE_RE.exec(headerValue);
  if (!match) return false;
  const t = Number(match[1]);
  if (!Number.isSafeInteger(t)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - t) > maxSkewSeconds) return false;
  const expected = createHmac("sha256", secret).update(`t=${t}`).digest();
  const provided = Buffer.from(match[2], "hex");
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}
