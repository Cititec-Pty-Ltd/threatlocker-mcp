import { describe, it, expect, vi, beforeEach } from 'vitest';
import { applicationsHandler } from '../domains/applications.js';
import { systemAuditHandler } from '../domains/system_audit.js';
import { computersHandler } from '../domains/computers.js';
import { computerGroupsHandler } from '../domains/computer_groups.js';
import { getClient } from '../utils/client.js';

vi.mock('../utils/client.js', () => ({
  getClient: vi.fn(),
}));

const ORG = '11111111-1111-1111-1111-111111111111';
const ID = '33333333-3333-3333-3333-333333333333';

function mockClient(client: Record<string, unknown>) {
  (getClient as ReturnType<typeof vi.fn>).mockResolvedValue(client);
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('applications domain', () => {
  it('lists its ten tools', () => {
    expect(applicationsHandler.getTools().map((t) => t.name)).toEqual([
      'threatlocker_policies_get',
      'threatlocker_applications_get',
      'threatlocker_applications_research',
      'threatlocker_applications_search',
      'threatlocker_applications_matching',
      'threatlocker_ringfence_get',
      'threatlocker_ringfence_legacy_check',
      'threatlocker_ringfence_agent_version',
      'threatlocker_tags_list',
      'threatlocker_tags_get',
    ]);
  });

  it('policies_get passes the id and organization', async () => {
    const get = vi.fn().mockResolvedValue({ policyId: ID });
    mockClient({ policies: { get } });
    const result = await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID, organizationId: ORG });
    expect(get).toHaveBeenCalledWith(ID, { organizationId: ORG });
    expect(JSON.parse(result.content[0].text)).toEqual({ policyId: ID });
  });

  it('policies_get without an organization uses the key\'s own', async () => {
    const get = vi.fn().mockResolvedValue({});
    mockClient({ policies: { get } });
    await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID });
    expect(get).toHaveBeenCalledWith(ID, {});
  });

  it('policies_get cuts long lists to 25 and gives the full count', async () => {
    const exclusions = Array.from({ length: 1058 }, (_, i) => ({ value: `ipv4:10.0.${Math.floor(i / 256)}.${i % 256}` }));
    const get = vi.fn().mockResolvedValue({
      policyId: ID,
      networkExclusions: exclusions,
      ringfencingOptions: { rfNetworkPolicy: [{ v: 1 }, { v: 2 }] },
    });
    mockClient({ policies: { get } });
    const out = JSON.parse((await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID })).content[0].text);
    expect(out.networkExclusions).toHaveLength(25);
    expect(out.networkExclusionsTotal).toBe(1058);
    expect(out.ringfencingOptions.rfNetworkPolicy).toHaveLength(2);
    expect(out.ringfencingOptions).not.toHaveProperty('rfNetworkPolicyTotal');
  });

  it('policies_get listLimit 0 returns every item', async () => {
    const list = Array.from({ length: 60 }, (_, i) => i);
    mockClient({ policies: { get: vi.fn().mockResolvedValue({ networkExclusions: list }) } });
    const out = JSON.parse((await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID, listLimit: 0 })).content[0].text);
    expect(out.networkExclusions).toHaveLength(60);
    expect(out).not.toHaveProperty('networkExclusionsTotal');
  });

  it('policies_get listSearch finds one entry in a long list', async () => {
    const exclusions = Array.from({ length: 1058 }, (_, i) => ({ value: `ipv4:10.0.${Math.floor(i / 256)}.${i % 256}` }));
    mockClient({ policies: { get: vi.fn().mockResolvedValue({ name: 'PowerShell', networkExclusions: exclusions }) } });
    const out = JSON.parse(
      (await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID, listSearch: 'IPV4:10.0.3.7' })).content[0].text,
    );
    expect(out.name).toBe('PowerShell');
    expect(out.networkExclusions).toEqual([{ value: 'ipv4:10.0.3.7' }, { value: 'ipv4:10.0.3.70' }, { value: 'ipv4:10.0.3.71' }, { value: 'ipv4:10.0.3.72' }, { value: 'ipv4:10.0.3.73' }, { value: 'ipv4:10.0.3.74' }, { value: 'ipv4:10.0.3.75' }, { value: 'ipv4:10.0.3.76' }, { value: 'ipv4:10.0.3.77' }, { value: 'ipv4:10.0.3.78' }, { value: 'ipv4:10.0.3.79' }]);
    expect(out.networkExclusionsMatched).toBe(11);
    expect(out.networkExclusionsTotal).toBe(1058);
  });

  it('policies_get listSearch matches a Windows path with single backslashes', async () => {
    mockClient({
      policies: {
        get: vi.fn().mockResolvedValue({ fileExclusions: [{ value: 'C:\\Windows\\System32\\cmd.exe' }, { value: 'D:\\Data' }] }),
      },
    });
    const out = JSON.parse(
      (await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID, listSearch: 'c:\\windows\\system32' })).content[0].text,
    );
    expect(out.fileExclusions).toEqual([{ value: 'C:\\Windows\\System32\\cmd.exe' }]);
    expect(out.fileExclusionsMatched).toBe(1);
  });

  it('policies_get listSearch with no match says so', async () => {
    mockClient({ policies: { get: vi.fn().mockResolvedValue({ networkExclusions: [{ value: 'ipv4:1.1.1.1' }] }) } });
    const out = JSON.parse(
      (await applicationsHandler.handleCall('threatlocker_policies_get', { policyId: ID, listSearch: '9.9.9.9' })).content[0].text,
    );
    expect(out.networkExclusions).toEqual([]);
    expect(out.networkExclusionsMatched).toBe(0);
    expect(out.networkExclusionsTotal).toBe(1);
  });

  it('requires the id', async () => {
    mockClient({ policies: { get: vi.fn() } });
    await expect(applicationsHandler.handleCall('threatlocker_policies_get', {})).rejects.toThrow(/policyId is required/);
  });

  it('applications_search maps the filters', async () => {
    const search = vi.fn().mockResolvedValue([]);
    mockClient({ applications: { search } });
    await applicationsHandler.handleCall('threatlocker_applications_search', { searchText: 'chrome', organizationId: ORG, includeBuiltIn: true, osType: 2 });
    expect(search).toHaveBeenCalledWith({ organizationId: ORG, searchText: 'chrome', includeBuiltIn: true, onlyPermitted: false, osType: 2 });
  });

  it('applications_matching turns certSubject into certs and drops empty fields', async () => {
    const getMatching = vi.fn().mockResolvedValue([]);
    mockClient({ applications: { getMatching } });
    await applicationsHandler.handleCall('threatlocker_applications_matching', { sha256: 'ABC', certSubject: 'cn=x' });
    expect(getMatching).toHaveBeenCalledWith({ sha256: 'ABC', certs: [{ subject: 'cn=x' }] });
  });

  it('ringfence_legacy_check accepts arrays', async () => {
    const hasLegacyPolicy = vi.fn().mockResolvedValue(false);
    mockClient({ ringfence: { hasLegacyPolicy } });
    await applicationsHandler.handleCall('threatlocker_ringfence_legacy_check', { applicationIds: [ID] });
    expect(hasLegacyPolicy).toHaveBeenCalledWith({ applicationIds: [ID], ringfencePolicyIds: [] });
  });
  it('ringfence 403 explains the module and points to policies_get', async () => {
    const err = Object.assign(new Error('Forbidden'), { name: 'ForbiddenError', statusCode: 403 });
    mockClient({ ringfence: { getAgentVersion: vi.fn().mockRejectedValue(err) } });
    const result = await applicationsHandler.handleCall('threatlocker_ringfence_agent_version', {});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toMatch(/View Ringfence Policies/);
    expect(result.content[0].text).toMatch(/Ringfence Policies module/);
    expect(result.content[0].text).toMatch(/threatlocker_policies_get/);
  });

  it('other 403s are passed through unchanged', async () => {
    const err = Object.assign(new Error('Forbidden'), { name: 'ForbiddenError', statusCode: 403 });
    mockClient({ tags: { list: vi.fn().mockRejectedValue(err) } });
    await expect(applicationsHandler.handleCall('threatlocker_tags_list', {})).rejects.toThrow('Forbidden');
  });
});

describe('system_audit domain', () => {
  it('maps the filters', async () => {
    const search = vi.fn().mockResolvedValue({ items: [] });
    mockClient({ systemAudit: { search } });
    await systemAuditHandler.handleCall('threatlocker_system_audit_search', { username: 'adrian', action: 'Delete', childOrganizations: true, pageSize: 50 });
    expect(search).toHaveBeenCalledWith(expect.objectContaining({ username: 'adrian', action: 'Delete', viewChildOrganizations: true, pageSize: 50 }));
  });
});

describe('computer lookups', () => {
  it('agent_versions passes childOrganizations', async () => {
    const getAgentVersions = vi.fn().mockResolvedValue([]);
    mockClient({ computers: { getAgentVersions } });
    await computersHandler.handleCall('threatlocker_computers_agent_versions', { childOrganizations: true });
    expect(getAgentVersions).toHaveBeenCalledWith({ includeChildOrganizations: true });
  });

  it('computer_groups_for_permit passes the organization and osType', async () => {
    const getForPermitApplication = vi.fn().mockResolvedValue([]);
    mockClient({ computerGroups: { getForPermitApplication } });
    await computerGroupsHandler.handleCall('threatlocker_computer_groups_for_permit', { organizationId: ORG, osType: 1 });
    expect(getForPermitApplication).toHaveBeenCalledWith({ organizationId: ORG, osType: 1 });
  });
});
