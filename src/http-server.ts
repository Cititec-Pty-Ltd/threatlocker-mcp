import { createServer as createHttpServer, type Server } from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createMcpServer } from './server.js';
import { runWithCredentials } from './utils/client.js';
import { logger } from './utils/logger.js';
import { verifyS2sHeader, resolveS2sMaxSkewSeconds, DEFAULT_S2S_MAX_SKEW_SECONDS, S2S_HEADER, S2S_MAX_SKEW_ENV } from './s2s-verify.js';

const INSECURE_DEV_FLAG = 'MCP_ALLOW_INSECURE_DEV';
const LOOPBACK_HOST = '127.0.0.1';

/**
 * Public example values, including the ones this repository's own docs have
 * used. A copied placeholder must not count as a configured secret.
 * Compared case-insensitively after trim.
 */
const KNOWN_PLACEHOLDER_SECRETS = new Set([
  'replace-with-a-real-secret',
  'your-s2s-secret',
  'your-secret',
  'changeme',
  'change-me',
  'placeholder',
  'secret',
  'example',
  'replace-me',
  's2s-secret',
  'gateway-provisioned-secret',
  'dev-secret',
]);

/** Gateway-provisioned service-to-service secret. Empty means "not configured". */
export function readS2sSecret(): string {
  return (process.env.CONDUIT_S2S_SECRET ?? '').trim();
}

/**
 * Fail closed: do not listen on HTTP unless the service-to-service secret
 * is configured, and never accept a known placeholder as that secret (also
 * not together with MCP_ALLOW_INSECURE_DEV=1). MCP_ALLOW_INSECURE_DEV=1 is
 * the only override, for an empty secret, and it is local-development only:
 * the server then listens on 127.0.0.1 only (see resolveBindHost). Never log
 * the secret value.
 *
 * Returns true when the server is starting in insecure dev mode.
 */
export function assertS2sSecretConfigured(): boolean {
  const secret = readS2sSecret();
  if (secret && KNOWN_PLACEHOLDER_SECRETS.has(secret.toLowerCase())) {
    logger.error(
      'Refusing to start HTTP transport: CONDUIT_S2S_SECRET is a known placeholder. Generate a secret with `openssl rand -hex 32` and set CONDUIT_S2S_SECRET to that value.',
    );
    process.exit(1);
  }
  if (secret) return false;

  if (process.env[INSECURE_DEV_FLAG] === '1') {
    const warning =
      'SECURITY WARNING: CONDUIT_S2S_SECRET is unset. HTTP transport is starting WITHOUT service-to-service authentication because MCP_ALLOW_INSECURE_DEV=1, bound to 127.0.0.1 only. This is for local development only and must not be used in production.';
    logger.warn(warning);
    // logger.warn is dropped when LOG_LEVEL=error. Repeat on stderr so the
    // insecure-dev override cannot be silenced by log level.
    console.error(warning);
    return true;
  }

  logger.error(
    'Refusing to start HTTP transport: CONDUIT_S2S_SECRET is empty. Set CONDUIT_S2S_SECRET to the gateway-provisioned service-to-service secret. For local development only, set MCP_ALLOW_INSECURE_DEV=1.',
  );
  process.exit(1);
}

/** 127.0.0.1, the rest of 127.0.0.0/8, localhost, and ::1. */
function isLoopbackBindHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[(.+)\]$/, '$1');
  if (normalized === 'localhost' || normalized === '::1') return true;
  const bare = normalized.startsWith('::ffff:') ? normalized.slice('::ffff:'.length) : normalized;
  const parts = bare.split('.');
  if (parts.length !== 4) return false;
  if (parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return false;
  return parts[0] === '127';
}

/**
 * With a configured secret, MCP_HTTP_HOST is honoured (127.0.0.1 when unset).
 * In insecure dev mode nothing authenticates the caller, so the server always
 * binds 127.0.0.1, whatever MCP_HTTP_HOST says: the container image sets
 * MCP_HTTP_HOST=0.0.0.0, and the dev flag must not expose the tools on every
 * interface there. An ignored value is logged.
 */
export function resolveBindHost(insecureDev: boolean): string {
  const configured = (process.env.MCP_HTTP_HOST ?? '').trim();
  if (!insecureDev) return configured || LOOPBACK_HOST;
  if (configured && !isLoopbackBindHost(configured)) {
    const warning =
      `SECURITY WARNING: MCP_HTTP_HOST=${configured} is ignored because MCP_ALLOW_INSECURE_DEV=1 without CONDUIT_S2S_SECRET only listens on ${LOOPBACK_HOST}. Set CONDUIT_S2S_SECRET to listen on another address.`;
    logger.warn(warning);
    console.error(warning);
  }
  return LOOPBACK_HOST;
}

function headerString(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) return value[0];
  return value;
}

export function startHttpServer(): Server {
  const insecureDev = assertS2sSecretConfigured();

  const port = parseInt(process.env.MCP_HTTP_PORT || '8080', 10);
  const host = resolveBindHost(insecureDev);
  const isGatewayMode = process.env.AUTH_MODE === 'gateway';
  const skew = resolveS2sMaxSkewSeconds();
  if (skew.invalid !== undefined) {
    const warning =
      `SECURITY WARNING: ${S2S_MAX_SKEW_ENV}=${JSON.stringify(skew.invalid.slice(0, 20))} is ignored: it must be a whole number of seconds from 1 to ${DEFAULT_S2S_MAX_SKEW_SECONDS}. The default of ${DEFAULT_S2S_MAX_SKEW_SECONDS} s applies.`;
    logger.warn(warning);
    console.error(warning);
  }

  const httpServer = createHttpServer(async (req, res) => {
    // Only the path is used, so parse against a fixed base rather than the
    // client-supplied Host header. A target that still cannot be parsed (e.g. "//")
    // must answer 400, never throw out of the listener.
    let url: URL;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad request' }));
      return;
    }

    // Shallow liveness probe — always 200 when the process is up.
    // Unauthenticated, and it must not read credentials: gateway mode has
    // none at process scope, and reading them would also reveal whether
    // env credentials are configured.
    if (url.pathname === '/health' || url.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        status: 'ok',
        transport: 'http',
        timestamp: new Date().toISOString(),
      }));
      return;
    }

    if (url.pathname !== '/mcp') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found', endpoints: ['/mcp', '/health', '/healthz'] }));
      return;
    }

    // Conduit service-to-service auth (gateway#377 parity): rejected
    // BEFORE any credential extraction. S2S proves the gateway, not the
    // vendor tenant. An empty secret only reaches this point when
    // MCP_ALLOW_INSECURE_DEV=1, in which case there is nothing to verify.
    const secret = readS2sSecret();
    if (secret && !verifyS2sHeader(headerString(req.headers[S2S_HEADER]), secret, skew.seconds)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error: 'Missing or invalid X-Gateway-S2S header: this endpoint only accepts requests signed by the gateway.',
        })
      );
      return;
    }

    const handle = async () => {
      // SECURITY-CRITICAL invariant: this transport MUST stay stateless
      // (sessionIdGenerator: undefined + enableJsonResponse: true). Per-request
      // tenant credentials are carried in an AsyncLocalStorage context opened by
      // runWithCredentials() below. A stateless request->single-response flow
      // keeps the tool call inside that context. Switching to a stateful/SSE
      // transport (sessionIdGenerator set, persistent stream) would let a
      // long-lived connection serve later messages under a stale/foreign
      // credential context — re-review tenant isolation before changing this.
      const server = createMcpServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });

      res.on('close', () => {
        transport.close();
        server.close();
      });

      await server.connect(transport);
      await transport.handleRequest(req, res);
    };

    if (isGatewayMode) {
      // Credentials must arrive on every request. Falling through would
      // resolve THREATLOCKER_API_KEY from the process environment, which is
      // not request-scoped and would let anyone who can reach the port use
      // the container's vendor credentials.
      const apiKey = headerString(req.headers['x-threatlocker-api-key']);
      // Optional — the ThreatLocker API defaults to the key's primary org
      // when the OrganizationId header is omitted.
      const organizationId = headerString(req.headers['x-threatlocker-organization-id']);
      // Portal instance letter (portal.<instance>.threatlocker.com) — keys are
      // instance-specific; absent triggers auto-detection in getClient().
      const instance = headerString(req.headers['x-threatlocker-instance']);
      if (!apiKey || apiKey.trim() === '') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            error: {
              code: -32001,
              message:
                'Unauthorized: missing required gateway credential header x-threatlocker-api-key',
            },
            id: null,
          })
        );
        return;
      }
      await runWithCredentials(
        { apiKey, organizationId: organizationId || undefined, instance },
        handle,
      );
      return;
    }

    await handle();
  });

  httpServer.listen(port, host, () => {
    logger.info(`HTTP streaming server listening on ${host}:${port}`);
  });
  return httpServer;
}
