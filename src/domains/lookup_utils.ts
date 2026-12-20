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

/** 8-4-4-4-12 hexadecimal digits. Any version or variant: ThreatLocker's built-in objects use fixed ids. */
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isGuid(v: unknown): v is string {
  return typeof v === 'string' && GUID_RE.test(v.trim());
}

/**
 * Tool arguments that ThreatLocker always issues as GUIDs. Every handler that
 * takes one of these calls assertGuidArgs() (or guidArgError()) before
 * getClient(), so the name alone decides whether an argument is checked.
 * Not listed on purpose: eActionLogId / actionLogId (an opaque string, checked
 * by threatlocker_audit_get itself) and sourceTableId / actionId (numbers
 * checked against their fixed values).
 */
const GUID_ARGS = [
  'approvalRequestId',
  'organizationId',
  'computerId',
  'applicationId',
  'computerGroupId',
  'policyId',
  'ringfencePolicyId',
  'tagId',
  'objectId',
] as const;
/** The same, for arguments that carry a list of ids. */
const GUID_LIST_ARGS = ['applicationIds', 'ringfencePolicyIds'] as const;

function shown(v: unknown): string {
  const text = typeof v === 'string' ? v.trim() : String(v);
  return JSON.stringify(text.length > 60 ? `${text.slice(0, 60)}...` : text);
}

/**
 * Checks every GUID argument that is present, so a malformed id is refused
 * before anything is sent to ThreatLocker. Returns the message for the first
 * bad one, or undefined. An absent or blank argument is left to the tool's
 * own "is required" check.
 */
export function guidArgError(args: Record<string, unknown>): string | undefined {
  const hint = 'Copy it unchanged from the list, search or request row it came from.';
  for (const name of GUID_ARGS) {
    const v = args[name];
    if (v === undefined || v === null || (typeof v === 'string' && v.trim() === '')) continue;
    if (!isGuid(v)) {
      return `${name} must be a GUID (8-4-4-4-12 hexadecimal digits, e.g. 3f1c2a90-7b04-4e1d-9c55-0a1b2c3d4e5f), not ${shown(v)}. ${hint}`;
    }
  }
  for (const name of GUID_LIST_ARGS) {
    const v = args[name];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'string' && !Array.isArray(v)) return `${name} must be a list of GUIDs. ${hint}`;
    const items = Array.isArray(v) ? v : v.split(',');
    for (const item of items) {
      if (typeof item === 'string' && item.trim() === '') continue;
      if (!isGuid(item)) {
        return `${name} must contain only GUIDs (8-4-4-4-12 hexadecimal digits), not ${shown(item)}. ${hint}`;
      }
    }
  }
  return undefined;
}

/** Throws for the first malformed GUID argument. Call it before getClient(). */
export function assertGuidArgs(args: Record<string, unknown>): void {
  const message = guidArgError(args);
  if (message) throw new Error(message);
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
