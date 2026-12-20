import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { DomainHandler, CallToolResult } from '../utils/types.js';
import { getClient } from '../utils/client.js';
import { logger } from '../utils/logger.js';
import { ORGANIZATION_ID_PROP, OS_TYPE_PROP, assertGuidArgs, optionalNumber, scope } from './lookup_utils.js';

function getTools(): Tool[] {
  return [
    {
      name: 'threatlocker_computer_groups_list',
      description: 'List computer groups with optional filters.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          osType: { type: 'string', description: 'Operating system type filter' },
          includeAllComputers: { type: 'boolean', description: 'Include "All Computers" group' },
          includeGlobal: { type: 'boolean', description: 'Include global groups' },
        },
      },
    },
    {
      name: 'threatlocker_computer_groups_dropdown',
      description: 'Get computer groups in dropdown format.',
      inputSchema: {
        type: 'object' as const,
        properties: {},
      },
    },
    {
      name: 'threatlocker_computer_groups_for_permit',
      description: 'The computer groups an approval can target in an organization (computerGroupId for threatlocker_approvals_permit scope group).',
      inputSchema: {
        type: 'object' as const,
        properties: { organizationId: ORGANIZATION_ID_PROP, osType: OS_TYPE_PROP },
      },
    },
  ];
}

async function handleCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  assertGuidArgs(args);
  const client = await getClient();

  switch (toolName) {
    case 'threatlocker_computer_groups_list': {
      const params = {
        osType: args.osType as string | undefined,
        includeAllComputers: args.includeAllComputers as boolean | undefined,
        includeGlobal: args.includeGlobal as boolean | undefined,
      };
      logger.info('API call: computerGroups.list', params);
      const result = await client.computerGroups.list(params);
      return { content: [{ type: 'text', text: JSON.stringify(result) }] };
    }
    case 'threatlocker_computer_groups_dropdown': {
      logger.info('API call: computerGroups.getDropdown');
      const dropdown = await client.computerGroups.getDropdown();
      return { content: [{ type: 'text', text: JSON.stringify(dropdown) }] };
    }
    case 'threatlocker_computer_groups_for_permit': {
      const n = optionalNumber(args.osType);
      const osType = n === 0 || n === 1 || n === 2 || n === 3 || n === 5 ? n : undefined;
      const params = { ...scope(args), osType };
      logger.info('API call: computerGroups.getForPermitApplication', params);
      return { content: [{ type: 'text', text: JSON.stringify(await client.computerGroups.getForPermitApplication(params)) }] };
    }
    default:
      return { content: [{ type: 'text', text: `Unknown tool: ${toolName}` }], isError: true };
  }
}

export const computerGroupsHandler: DomainHandler = { getTools, handleCall };