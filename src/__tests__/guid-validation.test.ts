import { describe, it, expect, vi, beforeEach } from 'vitest';
import { applicationsHandler } from '../domains/applications.js';
import { approvalRequestsHandler } from '../domains/approval_requests.js';
import { auditLogHandler } from '../domains/audit_log.js';
import { computerGroupsHandler } from '../domains/computer_groups.js';
import { computersHandler } from '../domains/computers.js';
import { systemAuditHandler } from '../domains/system_audit.js';
import { assertGuidArgs, guidArgError, isGuid } from '../domains/lookup_utils.js';
import { getClient } from '../utils/client.js';

vi.mock('../utils/client.js', () => ({
  getClient: vi.fn(),
}));

const ORG = '11111111-1111-1111-1111-111111111111';
const ID = '33333333-3333-3333-3333-333333333333';

beforeEach(() => {
  vi.clearAllMocks();
  // Any property is a spy that would record a request; none may be reached.
  (getClient as ReturnType<typeof vi.fn>).mockRejectedValue(new Error('getClient must not be called for a malformed id'));
});

describe('isGuid', () => {
  it('accepts the id shapes ThreatLocker issues, in either case and padded', () => {
    for (const id of [
      ORG,
      '3f1c2a90-7b04-4e1d-9c55-0a1b2c3d4e5f',
      '3F1C2A90-7B04-4E1D-9C55-0A1B2C3D4E5F',
      '00000000-0000-0000-0000-000000000000',
      'eeeeeeee-0000-0000-0000-000000000006',
      `  ${ID}  `,
    ]) {
      expect(isGuid(id), id).toBe(true);
    }
  });

  it('refuses anything else', () => {
    for (const id of [
      '', '48291', 'c1', 'org-a', `${ID}/../Computer`, `${ID}?x=1`, `{${ID}}`, ID.replace(/-/g, ''), `${ID}\n`.concat('x'), 48291, null, undefined, {}, [ID],
    ]) {
      expect(isGuid(id), String(id)).toBe(false);
    }
  });
});

describe('guidArgError', () => {
  it('passes absent and blank arguments on to the tool\'s own required check', () => {
    expect(guidArgError({})).toBeUndefined();
    expect(guidArgError({ organizationId: '   ', computerId: null, applicationId: undefined })).toBeUndefined();
    expect(guidArgError({ organizationId: ORG, approvalRequestId: ID, computerId: ID, applicationId: ID, computerGroupId: ID, applicationIds: [ID, ` ${ORG} `] })).toBeUndefined();
    expect(guidArgError({ policyId: ID, ringfencePolicyId: ID, tagId: ID, objectId: ID, ringfencePolicyIds: [ID, ORG] })).toBeUndefined();
    expect(guidArgError({ policyId: '', ringfencePolicyId: ' ', tagId: null, objectId: undefined, ringfencePolicyIds: [] })).toBeUndefined();
    expect(guidArgError({ applicationIds: `${ID}, ${ORG}` })).toBeUndefined();
  });

  it('names the argument and shows a shortened value', () => {
    expect(guidArgError({ organizationId: 'org-a' })).toMatch(/^organizationId must be a GUID .*not "org-a"/);
    expect(guidArgError({ computerId: 48291 })).toMatch(/^computerId must be a GUID .*not "48291"/);
    expect(guidArgError({ applicationIds: [ID, 'nope'] })).toMatch(/^applicationIds must contain only GUIDs .*not "nope"/);
    expect(guidArgError({ applicationIds: 7 })).toMatch(/^applicationIds must be a list of GUIDs/);
    expect(guidArgError({ policyId: 'Default Deny' })).toMatch(/^policyId must be a GUID .*not "Default Deny"/);
    expect(guidArgError({ ringfencePolicyId: 12 })).toMatch(/^ringfencePolicyId must be a GUID .*not "12"/);
    expect(guidArgError({ tagId: `${ID}/x` })).toMatch(/^tagId must be a GUID/);
    expect(guidArgError({ objectId: 'WS-01' })).toMatch(/^objectId must be a GUID .*not "WS-01"/);
    expect(guidArgError({ ringfencePolicyIds: `${ID},nope` })).toMatch(/^ringfencePolicyIds must contain only GUIDs .*not "nope"/);
    expect(guidArgError({ ringfencePolicyIds: {} })).toMatch(/^ringfencePolicyIds must be a list of GUIDs/);
    const long = guidArgError({ approvalRequestId: 'x'.repeat(500) })!;
    expect(long.length).toBeLessThan(300);
  });

  it('assertGuidArgs throws the same message', () => {
    expect(() => assertGuidArgs({ applicationId: 'chrome' })).toThrow(/^applicationId must be a GUID/);
    expect(() => assertGuidArgs({ applicationId: ID })).not.toThrow();
  });
});

describe('tools refuse a malformed GUID before anything is sent', () => {
  const thrown: Array<[string, { handleCall: (name: string, args: Record<string, unknown>) => Promise<unknown> }, string, Record<string, unknown>, RegExp]> = [
    ['approval request id (get)', approvalRequestsHandler, 'threatlocker_approvals_get', { approvalRequestId: 'ar-1' }, /approvalRequestId must be a GUID/],
    ['organization id (get)', approvalRequestsHandler, 'threatlocker_approvals_get', { approvalRequestId: ID, organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['approval request id (permit details)', approvalRequestsHandler, 'threatlocker_approvals_get_permit_application', { approvalRequestId: `${ID}/x` }, /approvalRequestId must be a GUID/],
    ['approval request id (preview)', approvalRequestsHandler, 'threatlocker_approvals_permit_preview', { approvalRequestId: '1', organizationId: ORG, application: 'matching' }, /approvalRequestId must be a GUID/],
    ['organization id (permit)', approvalRequestsHandler, 'threatlocker_approvals_permit', { approvalRequestId: ID, organizationId: 'x', application: 'matching' }, /organizationId must be a GUID/],
    ['application id (permit)', approvalRequestsHandler, 'threatlocker_approvals_permit', { approvalRequestId: ID, organizationId: ORG, application: 'existing', applicationId: 'Legal Apps' }, /applicationId must be a GUID/],
    ['computer group id (permit)', approvalRequestsHandler, 'threatlocker_approvals_permit', { approvalRequestId: ID, organizationId: ORG, application: 'matching', scope: 'group', computerGroupId: 'Workstations' }, /computerGroupId must be a GUID/],
    ['approval request id (org-wide permit)', approvalRequestsHandler, 'threatlocker_approvals_permit_org_wide', { approvalRequestId: 'x', organizationId: ORG, application: 'matching' }, /approvalRequestId must be a GUID/],
    ['approval request id (reject)', approvalRequestsHandler, 'threatlocker_approvals_reject', { approvalRequestId: 'x', organizationId: ORG, reason: 'no' }, /approvalRequestId must be a GUID/],
    ['organization id (take ownership)', approvalRequestsHandler, 'threatlocker_approvals_take_ownership', { approvalRequestId: ID, organizationId: 'x' }, /organizationId must be a GUID/],
    ['computer id (get)', computersHandler, 'threatlocker_computers_get', { computerId: 'WS-01' }, /computerId must be a GUID/],
    ['computer id (checkins)', computersHandler, 'threatlocker_computers_get_checkins', { computerId: '48291' }, /computerId must be a GUID/],
    ['organization id (online computers)', computersHandler, 'threatlocker_computers_list_online', { organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['application id (get)', applicationsHandler, 'threatlocker_applications_get', { applicationId: 'chrome' }, /applicationId must be a GUID/],
    ['application id (research)', applicationsHandler, 'threatlocker_applications_research', { applicationId: `${ID}?x=1` }, /applicationId must be a GUID/],
    ['application ids (legacy check)', applicationsHandler, 'threatlocker_ringfence_legacy_check', { applicationIds: [ID, 'x'] }, /applicationIds must contain only GUIDs/],
    ['organization id (policy)', applicationsHandler, 'threatlocker_policies_get', { policyId: ID, organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['policy id (get)', applicationsHandler, 'threatlocker_policies_get', { policyId: 'Default Deny' }, /policyId must be a GUID/],
    ['policy id with path characters', applicationsHandler, 'threatlocker_policies_get', { policyId: `${ID}/../x`, organizationId: ORG }, /policyId must be a GUID/],
    ['ringfence policy id (get)', applicationsHandler, 'threatlocker_ringfence_get', { ringfencePolicyId: `${ID}/../Computer` }, /ringfencePolicyId must be a GUID/],
    ['ringfence policy id with a query', applicationsHandler, 'threatlocker_ringfence_get', { ringfencePolicyId: `${ID}?x=1` }, /ringfencePolicyId must be a GUID/],
    ['ringfence policy ids (legacy check)', applicationsHandler, 'threatlocker_ringfence_legacy_check', { ringfencePolicyIds: [ID, '7'] }, /ringfencePolicyIds must contain only GUIDs/],
    ['tag id (get)', applicationsHandler, 'threatlocker_tags_get', { tagId: 'Printers' }, /tagId must be a GUID/],
    ['organization id (tags list)', applicationsHandler, 'threatlocker_tags_list', { organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['organization id (applications search)', applicationsHandler, 'threatlocker_applications_search', { searchText: 'x', organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['organization id (applications matching)', applicationsHandler, 'threatlocker_applications_matching', { path: 'C:\\Temp\\setup.msi', organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['organization id (ringfence agent version)', applicationsHandler, 'threatlocker_ringfence_agent_version', { organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['organization id (agent versions)', computersHandler, 'threatlocker_computers_agent_versions', { organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['object id (system audit)', systemAuditHandler, 'threatlocker_system_audit_search', { objectId: 'WS-01' }, /objectId must be a GUID/],
    ['organization id (groups for permit)', computerGroupsHandler, 'threatlocker_computer_groups_for_permit', { organizationId: 'org-a' }, /organizationId must be a GUID/],
    ['organization id (system audit)', systemAuditHandler, 'threatlocker_system_audit_search', { organizationId: 'org-a' }, /organizationId must be a GUID/],
  ];

  it.each(thrown)('%s', async (_label, handler, tool, args, message) => {
    await expect(handler.handleCall(tool, args)).rejects.toThrow(message);
    expect(getClient).not.toHaveBeenCalled();
  });

  it('threatlocker_audit_get returns an error result for a malformed organizationId', async () => {
    const result = await auditLogHandler.handleCall('threatlocker_audit_get', { eActionLogId: 'opaque-id', organizationId: 'org-a' });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toMatch(/^threatlocker_audit_get organizationId must be a GUID/);
    expect(getClient).not.toHaveBeenCalled();
  });

  it('threatlocker_audit_file_history returns an error result for a malformed computerId or organizationId', async () => {
    for (const args of [
      { fullPath: 'C:\\Temp\\setup.msi', computerId: '48291' },
      { fullPath: 'C:\\Temp\\setup.msi', hostname: 'WS-01', organizationId: 'org-a' },
    ]) {
      const result = await auditLogHandler.handleCall('threatlocker_audit_file_history', args);
      expect(result.isError).toBe(true);
      expect(result.content[0].text).toMatch(/^threatlocker_audit_file_history (computerId|organizationId) must be a GUID/);
    }
    expect(getClient).not.toHaveBeenCalled();
  });

  it('computers_get needs a computerId', async () => {
    const get = vi.fn();
    (getClient as ReturnType<typeof vi.fn>).mockResolvedValue({ computers: { get } });
    await expect(computersHandler.handleCall('threatlocker_computers_get', {})).rejects.toThrow('computerId is required.');
    expect(get).not.toHaveBeenCalled();
  });
});

describe('well-formed GUIDs still reach the client, trimmed', () => {
  it('computers_get', async () => {
    const get = vi.fn().mockResolvedValue({});
    (getClient as ReturnType<typeof vi.fn>).mockResolvedValue({ computers: { get } });
    await computersHandler.handleCall('threatlocker_computers_get', { computerId: ` ${ID.toUpperCase()} ` });
    expect(get).toHaveBeenCalledWith(ID.toUpperCase());
  });

  it('policies_get, ringfence_get and tags_get', async () => {
    const policy = vi.fn().mockResolvedValue({});
    const ringfence = vi.fn().mockResolvedValue({});
    const tag = vi.fn().mockResolvedValue({});
    (getClient as ReturnType<typeof vi.fn>).mockResolvedValue({ policies: { get: policy }, ringfence: { get: ringfence }, tags: { get: tag } });
    await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ` ${ID} `, organizationId: ORG });
    await applicationsHandler.handleCall('threatlocker_ringfence_get', { ringfencePolicyId: ID.toUpperCase() });
    await applicationsHandler.handleCall('threatlocker_tags_get', { tagId: 'eeeeeeee-0000-0000-0000-000000000006' });
    expect(policy).toHaveBeenCalledWith(ID, { organizationId: ORG });
    expect(ringfence).toHaveBeenCalledWith(ID.toUpperCase(), {});
    expect(tag).toHaveBeenCalledWith('eeeeeeee-0000-0000-0000-000000000006', {});
  });

  it('ringfence_legacy_check and system_audit_search', async () => {
    const hasLegacyPolicy = vi.fn().mockResolvedValue(false);
    const search = vi.fn().mockResolvedValue({ data: [] });
    (getClient as ReturnType<typeof vi.fn>).mockResolvedValue({ ringfence: { hasLegacyPolicy }, systemAudit: { search } });
    await applicationsHandler.handleCall('threatlocker_ringfence_legacy_check', { ringfencePolicyIds: [ID], applicationIds: [ORG] });
    await systemAuditHandler.handleCall('threatlocker_system_audit_search', { objectId: ` ${ID} ` });
    expect(hasLegacyPolicy).toHaveBeenCalledWith({ applicationIds: [ORG], ringfencePolicyIds: [ID] });
    expect(search.mock.calls[0][0]).toMatchObject({ objectId: ID });
  });

  it('approvals_get with an organization', async () => {
    const get = vi.fn().mockResolvedValue({});
    (getClient as ReturnType<typeof vi.fn>).mockResolvedValue({ approvalRequests: { get } });
    await approvalRequestsHandler.handleCall('threatlocker_approvals_get', { approvalRequestId: ` ${ID} `, organizationId: ORG });
    expect(get).toHaveBeenCalledWith(ID, { organizationId: ORG });
  });
});
