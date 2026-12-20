import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { DomainHandler, CallToolResult } from '../utils/types.js';
import { getClient } from '../utils/client.js';
import { logger } from '../utils/logger.js';
import { ORGANIZATION_ID_PROP, OS_TYPE_PROP, assertGuidArgs, json, optionalNumber, optionalString, requiredString, scope, stringList } from './lookup_utils.js';

type OsType = 0 | 1 | 2 | 3 | 5;

function getTools(): Tool[] {
  return [
    {
      name: 'threatlocker_policies_get',
      description:
        'Get one Application Control policy: its application, action (permit, deny, ringfence), where it applies and its options. ' +
        'Use the policyId on an audit row or approval request to see which policy allowed or blocked something. ' +
        'Ringfenced policies carry their ringfence in ringfencingOptions. Long lists (for example a ringfence\'s ' +
        'networkExclusions, often 1,000+ entries) are cut to listLimit items, with <name>Total giving the full count; ' +
        'listSearch filters them first. Each call reads the policy fresh from ThreatLocker.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          policyId: { type: 'string', description: 'Policy GUID' },
          organizationId: ORGANIZATION_ID_PROP,
          listSearch: {
            type: 'string',
            description:
              'Keep only list items containing this text (any case), e.g. an IP, host name or file path; ' +
              '<name>Matched gives how many matched. Use it to check one entry in a long list without fetching it all.',
          },
          listLimit: {
            type: 'number',
            description: `Most items to return from each list (default ${DEFAULT_LIST_LIMIT}). 0 returns every item; use it only when the full list is needed.`,
          },
        },
        required: ['policyId'],
      },
    },
    {
      name: 'threatlocker_applications_get',
      description: 'Get one application and its file rules (paths, hashes, certificates).',
      inputSchema: {
        type: 'object' as const,
        properties: { applicationId: { type: 'string', description: 'Application GUID' }, organizationId: ORGANIZATION_ID_PROP },
        required: ['applicationId'],
      },
    },
    {
      name: 'threatlocker_applications_research',
      description: "Get ThreatLocker's research details for an application (what it is, vendor, risk notes).",
      inputSchema: {
        type: 'object' as const,
        properties: { applicationId: { type: 'string', description: 'Application GUID' }, organizationId: ORGANIZATION_ID_PROP },
        required: ['applicationId'],
      },
    },
    {
      name: 'threatlocker_applications_search',
      description:
        'Search applications in an organization by name, for example to find an existing application (and its applicationId) ' +
        'before threatlocker_approvals_permit with application "existing".',
      inputSchema: {
        type: 'object' as const,
        properties: {
          searchText: { type: 'string', description: 'Name to search for' },
          organizationId: ORGANIZATION_ID_PROP,
          includeBuiltIn: { type: 'boolean', description: 'Include ThreatLocker-maintained applications (default false)' },
          onlyPermitted: { type: 'boolean', description: 'Only applications a policy permits (default false)' },
          osType: OS_TYPE_PROP,
        },
      },
    },
    {
      name: 'threatlocker_applications_matching',
      description:
        'Find the applications a file belongs to, from its ThreatLocker hash, SHA256, path and/or certificate subject. ' +
        'Check this before permitting a common DLL that may match several applications.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          hash: { type: 'string', description: 'ThreatLocker hash' },
          sha256: { type: 'string', description: 'SHA256 of the file' },
          path: { type: 'string', description: 'Full file path' },
          certSubject: { type: 'string', description: 'Signing certificate subject' },
          organizationId: ORGANIZATION_ID_PROP,
          osType: OS_TYPE_PROP,
        },
      },
    },
    {
      name: 'threatlocker_ringfence_get',
      description:
        'Get a ringfence policy: which files, registry keys, network destinations and applications a ringfenced application may reach. ' +
        'Use the ringfencePolicyId from a policy or an audit row with action Ringfenced.',
      inputSchema: {
        type: 'object' as const,
        properties: { ringfencePolicyId: { type: 'string', description: 'Ringfence policy GUID' }, organizationId: ORGANIZATION_ID_PROP },
        required: ['ringfencePolicyId'],
      },
    },
    {
      name: 'threatlocker_ringfence_legacy_check',
      description: 'Check whether applications or ringfence policies still use the legacy ringfencing format.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          applicationIds: { type: 'array', items: { type: 'string' }, description: 'Application GUIDs' },
          ringfencePolicyIds: { type: 'array', items: { type: 'string' }, description: 'Ringfence policy GUIDs' },
          organizationId: ORGANIZATION_ID_PROP,
        },
      },
    },
    {
      name: 'threatlocker_ringfence_agent_version',
      description: 'Get the ThreatLocker agent version the current ringfencing needs (compare with threatlocker_computers_agent_versions).',
      inputSchema: { type: 'object' as const, properties: { organizationId: ORGANIZATION_ID_PROP } },
    },
    {
      name: 'threatlocker_tags_list',
      description: 'List the tags an organization can use in policies (network and path tags).',
      inputSchema: {
        type: 'object' as const,
        properties: {
          organizationId: ORGANIZATION_ID_PROP,
          includeBuiltIns: { type: 'boolean', description: 'Include ThreatLocker built-in tags (default false)' },
          tagType: { type: 'number', description: 'Tag type (default 1)' },
        },
      },
    },
    {
      name: 'threatlocker_tags_get',
      description: 'Get one tag and its values.',
      inputSchema: {
        type: 'object' as const,
        properties: { tagId: { type: 'string', description: 'Tag GUID' }, organizationId: ORGANIZATION_ID_PROP },
        required: ['tagId'],
      },
    },
  ];
}

function osType(v: unknown): OsType | undefined {
  const n = optionalNumber(v);
  return n === 0 || n === 1 || n === 2 || n === 3 || n === 5 ? n : undefined;
}

// ThreatLocker answers HTTP 403 on the RingfencePolicy endpoints both when the API user role lacks
// "View Ringfence Policies" and when the organization has not opted into the separate Ringfence
// Policies module (RingfencePolicy/OptIn). Ringfencing set inside an Application Control policy is
// not in that module, so point to threatlocker_policies_get instead of a bare "Forbidden".
const RINGFENCE_FORBIDDEN =
  'ThreatLocker refused this ringfence read (HTTP 403). These tools read the separate Ringfence Policies module: ' +
  'the organization may not use it (it needs opting in), or the API key' + "'s role lacks View Ringfence Policies " +
  '(Administration > Roles). Ringfencing set on an Application Control policy is read with threatlocker_policies_get ' +
  '(ringfencingOptions), using the policyId from an audit row with action Ringfenced.';

// Most items returned from each list in a policy. A ringfenced policy can carry 1,000+ network
// exclusions (over 100,000 characters), more than a client can read in one result.
const DEFAULT_LIST_LIMIT = 25;

// True when any string, number or boolean inside item contains needle (already lower case). Values
// are compared as they are, not as JSON, so a Windows path with single backslashes matches.
function itemMatches(item: unknown, needle: string): boolean {
  if (item === null || item === undefined) return false;
  if (typeof item === 'object') {
    return Object.values(item as Record<string, unknown>).some((v) => itemMatches(v, needle));
  }
  return String(item).toLowerCase().includes(needle);
}

// For every array (at any depth): with search, keeps only the items with a value containing it (any
// case) and records <key>Matched; then cuts to the first limit items (0 = no cut). When items were
// filtered or cut, <key>Total gives the original length so the reader knows the list is partial.
export function limitLists(value: unknown, limit: number, search?: string): unknown {
  const needle = search?.trim().toLowerCase() || undefined;
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) {
      const kept = needle ? v.filter((item) => itemMatches(item, needle)) : v;
      return (limit > 0 ? kept.slice(0, limit) : kept).map(walk);
    }
    if (v === null || typeof v !== 'object') return v;
    const src = v as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, child] of Object.entries(src)) {
      out[k] = walk(child);
      if (!Array.isArray(child)) continue;
      const matched = needle
        ? child.filter((item) => itemMatches(item, needle)).length
        : child.length;
      if (needle && !(`${k}Matched` in src)) out[`${k}Matched`] = matched;
      if ((needle || (limit > 0 && child.length > limit)) && !(`${k}Total` in src)) out[`${k}Total`] = child.length;
    }
    return out;
  };
  return walk(value);
}

function listLimit(v: unknown): number {
  const n = optionalNumber(v);
  return n === undefined || !Number.isFinite(n) || n < 0 ? DEFAULT_LIST_LIMIT : Math.floor(n);
}

async function handleCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  try {
    return await dispatch(toolName, args);
  } catch (error) {
    const e = error as { name?: unknown; statusCode?: unknown; message?: unknown } | null;
    const forbidden =
      !!e && (e.name === 'ForbiddenError' || e.statusCode === 403 || e.message === 'Forbidden');
    if (forbidden && toolName.startsWith('threatlocker_ringfence_')) {
      return { content: [{ type: 'text', text: RINGFENCE_FORBIDDEN }], isError: true };
    }
    throw error;
  }
}

async function dispatch(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
  // policyId, applicationId(s), ringfencePolicyId(s), tagId and organizationId
  // are refused here unless they are GUIDs.
  assertGuidArgs(args);
  const client = await getClient();
  const org = scope(args);

  switch (toolName) {
    case 'threatlocker_policies_get': {
      const policyId = requiredString(args, 'policyId');
      logger.info('API call: policies.get', { policyId, ...org });
      return json(limitLists(await client.policies.get(policyId, org), listLimit(args.listLimit), optionalString(args.listSearch)));
    }
    case 'threatlocker_applications_get': {
      const applicationId = requiredString(args, 'applicationId');
      logger.info('API call: applications.get', { applicationId, ...org });
      return json(await client.applications.get(applicationId, org));
    }
    case 'threatlocker_applications_research': {
      const applicationId = requiredString(args, 'applicationId');
      logger.info('API call: applications.getResearchDetails', { applicationId, ...org });
      return json(await client.applications.getResearchDetails(applicationId, org));
    }
    case 'threatlocker_applications_search': {
      const params = {
        ...org,
        searchText: optionalString(args.searchText),
        includeBuiltIn: args.includeBuiltIn === true,
        onlyPermitted: args.onlyPermitted === true,
        osType: osType(args.osType),
      };
      logger.info('API call: applications.search', params);
      return json(await client.applications.search(params));
    }
    case 'threatlocker_applications_matching': {
      const certSubject = optionalString(args.certSubject);
      const params = {
        ...org,
        hash: optionalString(args.hash),
        sha256: optionalString(args.sha256),
        path: optionalString(args.path),
        certs: certSubject ? [{ subject: certSubject }] : undefined,
        osType: osType(args.osType),
      };
      const clean = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined));
      logger.info('API call: applications.getMatching', clean);
      return json(await client.applications.getMatching(clean));
    }
    case 'threatlocker_ringfence_get': {
      const ringfencePolicyId = requiredString(args, 'ringfencePolicyId');
      logger.info('API call: ringfence.get', { ringfencePolicyId, ...org });
      return json(await client.ringfence.get(ringfencePolicyId, org));
    }
    case 'threatlocker_ringfence_legacy_check': {
      const params = { ...org, applicationIds: stringList(args.applicationIds), ringfencePolicyIds: stringList(args.ringfencePolicyIds) };
      logger.info('API call: ringfence.hasLegacyPolicy', params);
      return json(await client.ringfence.hasLegacyPolicy(params));
    }
    case 'threatlocker_ringfence_agent_version': {
      logger.info('API call: ringfence.getAgentVersion', org);
      return json(await client.ringfence.getAgentVersion(org));
    }
    case 'threatlocker_tags_list': {
      const params = { ...org, includeBuiltIns: args.includeBuiltIns === true, tagType: optionalNumber(args.tagType) };
      logger.info('API call: tags.list', params);
      return json(await client.tags.list(params));
    }
    case 'threatlocker_tags_get': {
      const tagId = requiredString(args, 'tagId');
      logger.info('API call: tags.get', { tagId, ...org });
      return json(await client.tags.get(tagId, org));
    }
    default:
      return { content: [{ type: 'text', text: `Unknown tool: ${toolName}` }], isError: true };
  }
}

export const applicationsHandler: DomainHandler = { getTools, handleCall };
