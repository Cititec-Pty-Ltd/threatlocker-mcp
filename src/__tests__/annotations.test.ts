import { describe, it, expect } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMcpServer } from '../server.js';

describe('tool annotations', () => {
  const WRITE_TOOLS = new Set([
    'threatlocker_approvals_permit',
    'threatlocker_approvals_permit_org_wide',
    'threatlocker_approvals_reject',
    'threatlocker_approvals_take_ownership',
  ]);

  // Changes policy for every computer in an organization, or cannot be undone from this server.
  const DESTRUCTIVE_TOOLS = new Set(['threatlocker_approvals_permit_org_wide', 'threatlocker_approvals_reject']);

  it('labels every read tool read-only and every write tool as a write', async () => {
    const server = createMcpServer();
    const client = new Client({ name: 'annotations-test', version: '0.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const { tools } = await client.listTools();
    expect(tools.length).toBeGreaterThan(0);
    const listedWrites = tools.filter((t) => WRITE_TOOLS.has(t.name)).map((t) => t.name);
    expect(listedWrites.sort()).toEqual([...WRITE_TOOLS].sort());
    for (const tool of tools) {
      if (WRITE_TOOLS.has(tool.name)) {
        expect(tool.annotations, tool.name).toMatchObject({
          readOnlyHint: false,
          idempotentHint: false,
          destructiveHint: DESTRUCTIVE_TOOLS.has(tool.name),
        });
      } else {
        expect(tool.annotations, tool.name).toMatchObject({ readOnlyHint: true, destructiveHint: false });
      }
    }

    await client.close();
  });
});
