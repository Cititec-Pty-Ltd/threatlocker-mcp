import type { CallToolResult } from '../utils/types.js';

/** Shared input schema for objects that may live in a client (child) organization. */
export const ORGANIZATION_ID_PROP = {
  type: 'string',
  description:
    'GUID of the client (child) organization that owns the object, e.g. organizationId from threatlocker_organizations_list_children, ' +
    'an approvals or audit row. Sent as the ManagedOrganizationId header. Leave out for the API key\'s own organization.',
} as const;

export const OS_TYPE_PROP = {
  type: 'number',
  enum: [0, 1, 2, 3, 5],
  description: 'OS type: 1 Windows (default), 2 macOS, 3 Linux, 5 Windows XP, 0 all.',
} as const;

export function optionalString(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
}

export function requiredString(args: Record<string, unknown>, name: string): string {
  const v = optionalString(args[name]);
  if (!v) throw new Error(`${name} is required.`);
  return v;
}

export function optionalNumber(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

export function stringList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(optionalString).filter((x): x is string => !!x);
  const one = optionalString(v);
  return one ? one.split(',').map((x) => x.trim()).filter(Boolean) : [];
}

export function scope(args: Record<string, unknown>): { organizationId?: string } {
  const organizationId = optionalString(args.organizationId);
  return organizationId ? { organizationId } : {};
}

export function json(value: unknown): CallToolResult {
  return { content: [{ type: 'text', text: JSON.stringify(value) }] };
}
