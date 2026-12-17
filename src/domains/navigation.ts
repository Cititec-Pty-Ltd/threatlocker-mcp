import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { DomainName } from '../utils/types.js';

export const DOMAINS: DomainName[] = ['computers', 'computer_groups', 'approval_requests', 'audit_log', 'organizations', 'applications', 'system_audit'];

/**
 * Domain metadata for navigation help
 */
const domainDescriptions: Record<DomainName, string> = {
  computers: "Computer management - list/get computers, check-ins, agent versions, computers online now",
  computer_groups: "Computer group management - list computer groups, dropdown options, groups an approval can target",
  approval_requests: "Approval request management - list/get approval requests, pending count, permit applications",
  audit_log: "Audit log management - search audit logs, get audit entries, file history",
  organizations: "Organization management - list child organizations, get auth key, move computer options",
  applications: "Applications and policies - get a policy or application, ThreatLocker research, search and matching applications, ringfence policies, tags",
  system_audit: "Portal audit - who signed in, approved, or changed policies, computers and settings",
};

export function getNavigationTools(): Tool[] {
  return [
    {
      name: 'threatlocker_navigate',
      description: 'Discover available ThreatLocker tools by domain. Returns tool names and descriptions for the selected domain. All tools are callable at any time — this is a help/discovery aid, not a prerequisite.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          domain: {
            type: 'string',
            enum: DOMAINS,
            description: `The domain to explore:
- computers: ${domainDescriptions.computers}
- computer_groups: ${domainDescriptions.computer_groups}
- approval_requests: ${domainDescriptions.approval_requests}
- audit_log: ${domainDescriptions.audit_log}
- organizations: ${domainDescriptions.organizations}
- applications: ${domainDescriptions.applications}
- system_audit: ${domainDescriptions.system_audit}`,
          },
        },
        required: ['domain'],
      },
    },
    {
      name: 'threatlocker_status',
      description: 'Show credentials status and available domains',
      inputSchema: { type: 'object' as const, properties: {} },
    },
  ];
}

