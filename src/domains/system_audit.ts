import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { DomainHandler, CallToolResult } from '../utils/types.js';
import { getClient } from '../utils/client.js';
import { logger } from '../utils/logger.js';
import { ORGANIZATION_ID_PROP, json, optionalNumber, optionalString, scope, assertGuidArgs } from './lookup_utils.js';

function getTools(): Tool[] {
  return [
    {
      name: 'threatlocker_system_audit_search',
      description:
        "Search the ThreatLocker portal's own audit: who signed in, approved a request, or changed a policy, computer or setting, and when. " +
        'Text filters match "contains" unless they use *. Defaults to the last 7 days.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          username: { type: 'string', description: 'Portal user (email), e.g. adrian or *@cititec.com.au' },
          action: { type: 'string', description: 'Action, e.g. Read, Create, Update, Delete, Login' },
          effectiveAction: { type: 'string', description: 'Result, e.g. Permitted or Denied' },
          details: { type: 'string', description: 'Text in the details, e.g. a computer or application name' },
          ipAddress: { type: 'string', description: 'Source IP address' },
          objectId: { type: 'string', description: 'GUID of the object changed or viewed' },
          startDate: { type: 'string', description: 'ISO 8601 start (default 7 days before endDate)' },
          endDate: { type: 'string', description: 'ISO 8601 end (default now)' },
          childOrganizations: { type: 'boolean', description: 'Include child organizations (default false)' },
          organizationId: ORGANIZATION_ID_PROP,
          pageNumber: { type: 'number', description: 'Page number (default 1)' },
          pageSize: { type: 'number', description: 'Page size (default 25)' },
        },
      },
    },
  ];
}

async function handleCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  assertGuidArgs(args);
  const client = await getClient();
  if (toolName !== 'threatlocker_system_audit_search') {
    return { content: [{ type: 'text', text: `Unknown tool: ${toolName}` }], isError: true };
  }
  const params = {
    ...scope(args),
    username: optionalString(args.username),
    action: optionalString(args.action),
    effectiveAction: optionalString(args.effectiveAction),
    details: optionalString(args.details),
    ipAddress: optionalString(args.ipAddress),
    objectId: optionalString(args.objectId),
    startDate: optionalString(args.startDate),
    endDate: optionalString(args.endDate),
    viewChildOrganizations: args.childOrganizations === true,
    pageNumber: optionalNumber(args.pageNumber),
    pageSize: optionalNumber(args.pageSize),
  };
  logger.info('API call: systemAudit.search', params);
  return json(await client.systemAudit.search(params));
}

export const systemAuditHandler: DomainHandler = { getTools, handleCall };
