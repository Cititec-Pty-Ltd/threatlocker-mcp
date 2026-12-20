import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { DomainHandler, CallToolResult } from '../utils/types.js';
import { getClient } from '../utils/client.js';
import { logger } from '../utils/logger.js';

const AUTH_KEY_TOOL = 'threatlocker_organizations_get_auth_key';
const AUTH_KEY_SWITCH = 'THREATLOCKER_ALLOW_AUTH_KEY';

/**
 * THREATLOCKER_ALLOW_AUTH_KEY=false (or 0) removes the auth key tool: it is
 * not listed and a direct call is refused. Unset, or any other value, keeps
 * the tool, as before the switch existed. Read on every call, so it follows
 * the environment of the running process.
 */
export function authKeyToolAllowed(): boolean {
  const value = (process.env[AUTH_KEY_SWITCH] ?? '').trim().toLowerCase();
  return value !== 'false' && value !== '0';
}

function getTools(): Tool[] {
  return allTools().filter((tool) => tool.name !== AUTH_KEY_TOOL || authKeyToolAllowed());
}

function allTools(): Tool[] {
  return [
    {
      name: 'threatlocker_organizations_list_children',
      description: 'List child organizations with optional filters.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          searchText: { type: 'string', description: 'Search text filter' },
          pageNumber: { type: 'number', description: 'Page number (default 1)' },
          pageSize: { type: 'number', description: 'Page size (default 50)' },
        },
      },
    },
    {
      name: AUTH_KEY_TOOL,
      description:
        'RETURNS A CREDENTIAL. Gets the agent installation auth key for the organization the configured credentials are scoped to, ' +
        'in plain text in the tool result. Anyone who holds the key can enrol computers into that organization. ' +
        'Call it only when the key itself is needed, and do not repeat, log, store or share the value. ' +
        'An operator can remove this tool with THREATLOCKER_ALLOW_AUTH_KEY=false.',
      inputSchema: {
        type: 'object' as const,
        properties: {},
      },
    },
    {
      name: 'threatlocker_organizations_for_move_computers',
      description: 'Get organizations available for moving computers.',
      inputSchema: {
        type: 'object' as const,
        properties: {},
      },
    },
  ];
}

async function handleCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  // Refused before a client is created, so nothing is sent to ThreatLocker.
  if (toolName === AUTH_KEY_TOOL && !authKeyToolAllowed()) {
    return {
      content: [{ type: 'text', text: `${AUTH_KEY_TOOL} is turned off on this server (${AUTH_KEY_SWITCH}=false). The installation auth key is a credential; get it from the ThreatLocker portal.` }],
      isError: true,
    };
  }
  const client = await getClient();

  switch (toolName) {
    case 'threatlocker_organizations_list_children': {
      const params = {
        searchText: args.searchText as string | undefined,
        pageNumber: args.pageNumber as number | undefined,
        pageSize: args.pageSize as number | undefined,
      };
      logger.info('API call: organizations.listChildren', params);
      const result = await client.organizations.listChildren(params);
      return { content: [{ type: 'text', text: JSON.stringify(result) }] };
    }
    case AUTH_KEY_TOOL: {
      // Never log the key itself. The org is determined solely by the request-scoped client
      // (tenant credentials); tool args must never select it.
      logger.info('API call: organizations.getAuthKey');
      const authKey: unknown = await client.organizations.getAuthKey();
      const body = typeof authKey === 'string' ? { authKey } : authKey;
      const keys = body && typeof body === 'object' ? body as Record<string, unknown> : {};
      if (![keys.authKey, keys.key].some((key) => typeof key === 'string' && key.trim().length > 0)) {
        return {
          content: [{ type: 'text', text: 'ThreatLocker returned no auth key in a JSON body for this organization. Check that the API user can view installation auth keys.' }],
          isError: true,
        };
      }
      if ((typeof keys.authKey !== 'string' || !keys.authKey.trim()) && typeof keys.key === 'string' && keys.key.trim()) {
        keys.authKey = keys.key.trim();
      }
      return { content: [{ type: 'text', text: JSON.stringify(body) }] };
    }
    case 'threatlocker_organizations_for_move_computers': {
      logger.info('API call: organizations.listForMoveComputers');
      const organizations = await client.organizations.listForMoveComputers();
      return { content: [{ type: 'text', text: JSON.stringify(organizations) }] };
    }
    default:
      return { content: [{ type: 'text', text: `Unknown tool: ${toolName}` }], isError: true };
  }
}

export const organizationsHandler: DomainHandler = { getTools, handleCall };
