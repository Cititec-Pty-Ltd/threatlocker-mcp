import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { DomainHandler, CallToolResult } from '../utils/types.js';
import { getClient } from '../utils/client.js';
import { logger } from '../utils/logger.js';
import { elicitSelection } from '../utils/elicitation.js';
import { buildPermitBody, type PermitChoices } from './approval_actions.js';
import { assertGuidArgs } from './lookup_utils.js';

function getTools(): Tool[] {
  return [
    ...readTools(),
    ...writeTools(),
  ];
}

function readTools(): Tool[] {
  return [
    {
      name: 'threatlocker_approvals_list',
      description: 'List approval requests with optional filters.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          status: { type: 'string', description: 'Approval status filter' },
          pageNumber: { type: 'number', description: 'Page number (default 1)' },
          pageSize: { type: 'number', description: 'Page size (default 50)' },
          searchText: { type: 'string', description: 'Search text filter' },
          childOrganizations: { type: 'boolean', description: 'Include child organizations' },
        },
      },
    },
    {
      name: 'threatlocker_approvals_get',
      description: 'Get a single approval request by ID. Pass organizationId for requests in client organizations.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          approvalRequestId: { type: 'string', description: 'Approval request ID' },
          organizationId: {
            type: 'string',
            description:
              'GUID of the organization that owns the request (organizationId on its threatlocker_approvals_list row). Required for requests in client (child) organizations.',
          },
        },
        required: ['approvalRequestId'],
      },
    },
    {
      name: 'threatlocker_approvals_pending_count',
      description: 'Get count of pending approval requests.',
      inputSchema: {
        type: 'object' as const,
        properties: {},
      },
    },
    {
      name: 'threatlocker_approvals_get_permit_application',
      description:
        'Get what the portal\'s Approve dialog shows for an approval request: file details, matching and existing applications ' +
        '(with applicationIds), computer group and policy options. Read this before threatlocker_approvals_permit. ' +
        'Pass organizationId for requests in client organizations.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          approvalRequestId: { type: 'string', description: 'Approval request ID' },
          organizationId: {
            type: 'string',
            description:
              'GUID of the organization that owns the request (organizationId on its threatlocker_approvals_list row). Required for requests in client (child) organizations.',
          },
        },
        required: ['approvalRequestId'],
      },
    },
    {
      name: 'threatlocker_approvals_permit_preview',
      description:
        'Read only: build the exact approval threatlocker_approvals_permit (or _permit_org_wide with scope organization) would send, ' +
        'and return its summary and any warnings. Nothing is sent to ThreatLocker. Show the summary to the technician before proposing the approval.',
      inputSchema: { type: 'object' as const, properties: permitProps('preview'), required: ['approvalRequestId', 'organizationId', 'application'] } as Tool['inputSchema'],
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
  ];
}

const WRITE_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
} as const;

/**
 * A write is marked destructive when it changes policy for every computer in
 * an organization, or when this server has no way to undo it. That is the
 * organization-wide permit and the reject (a rejected request cannot be
 * reopened from here). The computer/group permit only adds a policy, and
 * take-ownership leaves the request pending for anyone to action, so both
 * keep destructiveHint false.
 */
const DESTRUCTIVE_WRITE_ANNOTATIONS = {
  ...WRITE_ANNOTATIONS,
  destructiveHint: true,
} as const;

const REQUEST_PROPS = {
  approvalRequestId: { type: 'string', description: 'Approval request ID (GUID) from threatlocker_approvals_list.' },
  organizationId: {
    type: 'string',
    description: 'GUID of the organization that owns the request (organizationId on its threatlocker_approvals_list row).',
  },
} as const;

function permitProps(includeScope: boolean | "preview"): Record<string, unknown> {
  return {
    ...REQUEST_PROPS,
    application: {
      type: 'string',
      enum: ['matching', 'existing', 'new'],
      description:
        'matching: a ThreatLocker-maintained application that matches the file (from matchingApplicationList). ' +
        'existing: an application already in the organization (from applicationList). new: create an application named applicationName.',
    },
    applicationId: {
      type: 'string',
      description: 'For matching or existing: the applicationId from threatlocker_approvals_get_permit_application. Optional when exactly one is offered.',
    },
    applicationName: { type: 'string', description: 'Name for a new application, or the policy name for a matching/existing one.' },
    ...(includeScope
      ? {
          scope: {
            type: 'string',
            enum: includeScope === 'preview' ? ['computer', 'group', 'organization'] : ['computer', 'group'],
            description:
              includeScope === 'preview'
                ? 'Where the new policy would apply: computer (default), group, or organization (what threatlocker_approvals_permit_org_wide would do).'
                : 'Where the new policy applies: computer (default, the requesting computer only) or group (a computer group).',
          },
          computerGroupId: { type: 'string', description: 'For scope group: the computer group GUID. Defaults to the requesting computer\'s group.' },
        }
      : {}),
    rule: {
      type: 'string',
      enum: ['hash', 'path_and_cert', 'none'],
      description:
        'Rule added to the application. hash: this exact file only (default for existing/new). path_and_cert: the file path signed by its certificate ' +
        '(survives updates). none: no new rule (default for matching).',
    },
    useExistingPolicy: { type: 'boolean', description: 'Add the rule to the application and use the policy already in place instead of creating one (default false).' },
    ringfence: { type: 'boolean', description: 'Ringfence the new policy (default false).' },
    expiresAt: { type: 'string', description: 'Optional ISO 8601 date/time when the new policy expires, for a time-limited approval.' },
    ticket: { type: 'string', description: 'Autotask ticket number, recorded on the request.' },
    comments: { type: 'string', description: 'Why it was approved, recorded on the request.' },
  };
}

function writeTools(): Tool[] {
  return [
    {
      name: 'threatlocker_approvals_permit',
      description:
        'Approve a pending Application Control request for the requesting computer or a computer group (the portal\'s Approve button). ' +
        'Call threatlocker_approvals_permit_preview with the same inputs first and show its summary before approving. ' +
        'For the whole organization use threatlocker_approvals_permit_org_wide.',
      inputSchema: { type: 'object' as const, properties: permitProps(true), required: ['approvalRequestId', 'organizationId', 'application'] } as Tool['inputSchema'],
      annotations: { ...WRITE_ANNOTATIONS },
    },
    {
      name: 'threatlocker_approvals_permit_org_wide',
      description:
        'Approve a pending Application Control request with a new policy for EVERY computer in the request\'s organization. ' +
        'This changes what every computer there may run, and this server cannot undo it. ' +
        'Same inputs as threatlocker_approvals_permit without scope. Call threatlocker_approvals_permit_preview with scope organization first.',
      inputSchema: { type: 'object' as const, properties: permitProps(false), required: ['approvalRequestId', 'organizationId', 'application'] } as Tool['inputSchema'],
      annotations: { ...DESTRUCTIVE_WRITE_ANNOTATIONS },
    },
    {
      name: 'threatlocker_approvals_reject',
      description:
        'Reject a pending approval request. A rejection cannot be undone from this server. ' +
        'The requestor is only emailed when notifyRequestor is true.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          ...REQUEST_PROPS,
          reason: { type: 'string', description: 'Why it was rejected (recorded on the request; sent to the requestor if notifyRequestor).' },
          notifyRequestor: { type: 'boolean', description: 'Email the requestor the reason (default false).' },
        },
        required: ['approvalRequestId', 'organizationId', 'reason'],
      } as Tool['inputSchema'],
      annotations: { ...DESTRUCTIVE_WRITE_ANNOTATIONS },
    },
    {
      name: 'threatlocker_approvals_take_ownership',
      description: 'Assign a pending approval request to the ThreatLocker API user, so other technicians can see it is being handled.',
      inputSchema: { type: 'object' as const, properties: { ...REQUEST_PROPS }, required: ['approvalRequestId', 'organizationId'] } as Tool['inputSchema'],
      annotations: { ...WRITE_ANNOTATIONS },
    },
  ];
}

const APPROVAL_AUTH_ERROR =
  'ThreatLocker authentication failed (HTTP 401). First verify the API key and organization. ' +
  'If the key works for other endpoints in this organization, the API user/role likely lacks Approval Center ' +
  '(approval request) permissions; ask an admin to check them in the ThreatLocker portal.';

async function handleCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  try {
    return await dispatch(toolName, args);
  } catch (error) {
    const e = error as { name?: unknown; message?: unknown } | null;
    const isAuth =
      !!e && (e.name === 'AuthenticationError' || (typeof e.message === 'string' && e.message.startsWith('Authentication failed')));
    if (isAuth) return { content: [{ type: 'text', text: APPROVAL_AUTH_ERROR }], isError: true };
    throw error;
  }
}

async function dispatch(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  // approvalRequestId, organizationId, applicationId and computerGroupId are
  // refused here unless they are GUIDs, before anything is sent.
  assertGuidArgs(args);
  const client = await getClient();

  switch (toolName) {
    case 'threatlocker_approvals_list': {
      // Elicitation: if no status filter provided, ask for status preference
      let status = args.status as string | undefined;
      if (!status) {
        const elicited = await elicitSelection(
          'Select approval request status:',
          ['Pending', 'Approved', 'Denied', 'All'],
          'Pending'
        );
        status = elicited || 'Pending';
      }

      const params = {
        status: status === 'All' ? undefined : status,
        pageNumber: args.pageNumber as number | undefined,
        pageSize: args.pageSize as number | undefined,
        searchText: args.searchText as string | undefined,
        childOrganizations: args.childOrganizations as boolean | undefined,
      };
      logger.info('API call: approvalRequests.list', params);
      const result = await client.approvalRequests.list(params);
      return { content: [{ type: 'text', text: JSON.stringify(result) }] };
    }
    case 'threatlocker_approvals_get': {
      const approvalRequestId = requiredRequestId(args);
      const organizationId = optionalString(args.organizationId);
      logger.info('API call: approvalRequests.get', { approvalRequestId, organizationId });
      const approval = await client.approvalRequests.get(approvalRequestId, organizationId ? { organizationId } : undefined);
      return { content: [{ type: 'text', text: JSON.stringify(approval) }] };
    }
    case 'threatlocker_approvals_pending_count': {
      logger.info('API call: approvalRequests.getPendingCount');
      const count = await client.approvalRequests.getPendingCount();
      return { content: [{ type: 'text', text: JSON.stringify(count) }] };
    }
    case 'threatlocker_approvals_get_permit_application': {
      const approvalRequestId = requiredRequestId(args);
      const organizationId = optionalString(args.organizationId);
      logger.info('API call: approvalRequests.getPermitApplication', { approvalRequestId, organizationId });
      const permitApp = await client.approvalRequests.getPermitApplication(approvalRequestId, organizationId ? { organizationId } : undefined);
      return { content: [{ type: 'text', text: JSON.stringify(permitApp) }] };
    }
    case 'threatlocker_approvals_permit':
    case 'threatlocker_approvals_permit_org_wide':
    case 'threatlocker_approvals_permit_preview': {
      const { approvalRequestId, organizationId } = requestArgs(args);
      const orgWide = toolName === 'threatlocker_approvals_permit_org_wide';
      const previewOnly = toolName === 'threatlocker_approvals_permit_preview';
      const scope = orgWide ? 'organization' : (optionalString(args.scope) ?? 'computer');
      if (scope !== 'computer' && scope !== 'group' && scope !== 'organization') {
        return errorText('scope must be computer or group (use threatlocker_approvals_permit_org_wide for the whole organization).');
      }
      if (!orgWide && !previewOnly && scope === 'organization') {
        return errorText('Use threatlocker_approvals_permit_org_wide to approve for the whole organization.');
      }
      const application = optionalString(args.application);
      if (application !== 'matching' && application !== 'existing' && application !== 'new') {
        return errorText('application must be matching, existing or new.');
      }
      const rule = optionalString(args.rule);
      if (rule !== undefined && rule !== 'hash' && rule !== 'path_and_cert' && rule !== 'none') {
        return errorText('rule must be hash, path_and_cert or none.');
      }
      const choices: PermitChoices = {
        application,
        applicationId: optionalString(args.applicationId),
        applicationName: optionalString(args.applicationName),
        scope,
        computerGroupId: optionalString(args.computerGroupId),
        rule,
        useExistingPolicy: args.useExistingPolicy === true,
        ringfence: args.ringfence === true,
        expiresAt: optionalString(args.expiresAt),
        ticket: optionalString(args.ticket),
        comments: optionalString(args.comments),
      };
      logger.info('API call: approvalRequests.getPermitApplication', { approvalRequestId, organizationId });
      const permitApp = await client.approvalRequests.getPermitApplication(approvalRequestId, { organizationId });
      let built;
      try {
        built = buildPermitBody(permitApp as unknown as Record<string, unknown>, choices);
      } catch (e) {
        return errorText(e instanceof Error ? e.message : String(e));
      }
      // preview: true on the write tools is still honoured (never sends), so an older caller cannot
      // turn a preview into a real approval; the schema now points to threatlocker_approvals_permit_preview.
      if (previewOnly || args.preview === true) {
        return { content: [{ type: 'text', text: JSON.stringify({ preview: true, sent: false, summary: built.summary }) }] };
      }
      logger.info('API call: approvalRequests.permitApplication', { approvalRequestId, organizationId, scope, application });
      const result = await client.approvalRequests.permitApplication(built.body as never, { organizationId });
      return { content: [{ type: 'text', text: JSON.stringify({ approved: true, summary: built.summary, result }) }] };
    }
    case 'threatlocker_approvals_reject': {
      const { approvalRequestId, organizationId } = requestArgs(args);
      const reason = optionalString(args.reason);
      if (!reason) return errorText('reason is required.');
      const request = await pendingRequest(client, approvalRequestId, organizationId);
      const notify = args.notifyRequestor === true;
      logger.info('API call: approvalRequests.reject', { approvalRequestId, organizationId, notify });
      const result = await client.approvalRequests.reject(
        {
          approvalRequests: [request],
          rejectReason: reason,
          notifyOnResponse: notify,
          responseSubject: notify ? 'Your ThreatLocker request was not approved' : '',
          responseReason: notify ? reason : '',
        },
        { organizationId },
      );
      return { content: [{ type: 'text', text: JSON.stringify({ rejected: true, approvalRequestId, notifiedRequestor: notify, result }) }] };
    }
    case 'threatlocker_approvals_take_ownership': {
      const { approvalRequestId, organizationId } = requestArgs(args);
      const request = await pendingRequest(client, approvalRequestId, organizationId);
      logger.info('API call: approvalRequests.takeOwnership', { approvalRequestId, organizationId });
      const result = await client.approvalRequests.takeOwnership(request, { organizationId });
      return { content: [{ type: 'text', text: JSON.stringify({ owned: true, approvalRequestId, result }) }] };
    }
    default:
      return { content: [{ type: 'text', text: `Unknown tool: ${toolName}` }], isError: true };
  }
}

function optionalString(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
}

function errorText(text: string): CallToolResult {
  return { content: [{ type: 'text', text }], isError: true };
}

function requiredRequestId(args: Record<string, unknown>): string {
  const approvalRequestId = optionalString(args.approvalRequestId);
  if (!approvalRequestId) throw new Error('approvalRequestId is required.');
  return approvalRequestId;
}

function requestArgs(args: Record<string, unknown>): { approvalRequestId: string; organizationId: string } {
  const approvalRequestId = optionalString(args.approvalRequestId);
  const organizationId = optionalString(args.organizationId);
  if (!approvalRequestId) throw new Error('approvalRequestId is required.');
  if (!organizationId) throw new Error('organizationId is required (the organizationId on the request\'s threatlocker_approvals_list row).');
  return { approvalRequestId, organizationId };
}

type Client = Awaited<ReturnType<typeof getClient>>;

/** Fetches the request and refuses anything that is no longer pending. */
async function pendingRequest(client: Client, approvalRequestId: string, organizationId: string) {
  const request = (await client.approvalRequests.get(approvalRequestId, { organizationId })) as unknown as Record<string, unknown>;
  if (!request || typeof request !== 'object' || !request.approvalRequestId) {
    throw new Error(`Approval request ${approvalRequestId} was not found in that organization.`);
  }
  if (request.statusId !== undefined && request.statusId !== 1) {
    throw new Error(`Approval request ${approvalRequestId} is not pending (statusId ${String(request.statusId)}); it has already been actioned.`);
  }
  return request as { approvalRequestId: string } & Record<string, unknown>;
}

export const approvalRequestsHandler: DomainHandler = { getTools, handleCall };