import { describe, it, expect, vi, beforeEach } from 'vitest';
import { approvalRequestsHandler } from '../domains/approval_requests.js';
import { buildPermitBody } from '../domains/approval_actions.js';
import { getClient } from '../utils/client.js';

vi.mock('../utils/client.js', () => ({
  getClient: vi.fn(),
}));

const ORG = 'fa735ad1-0000-0000-0000-000000000001';
const REQ = 'aaaaaaaa-0000-0000-0000-000000000002';
const GROUP = 'bbbbbbbb-0000-0000-0000-000000000003';
const MATCH = 'cccccccc-0000-0000-0000-000000000004';
const EXISTING = 'dddddddd-0000-0000-0000-000000000005';

/** Shape of ApprovalRequestGetPermitApplicationById, per the KB sample. */
function permitApp(overrides: Record<string, unknown> = {}) {
  return {
    computerId: 'eeeeeeee-0000-0000-0000-000000000006',
    computerGroupId: GROUP,
    organizationId: ORG,
    organizationIds: ['ffffffff-0000-0000-0000-000000000007'],
    osType: 1,
    isElevationRequest: false,
    approvalRequest: {
      approvalRequestId: REQ,
      statusId: 1,
      hostname: 'PLAW39',
      username: 'PEARLAW\\PAT',
      organizationName: 'Example Org',
      json: '{"x":1}',
      threatLockerActionDto: { actionType: 'execute', hash: 'A1DE874F', osType: 1, certs: [] },
    },
    fileDetails: {
      fullPath: 'd:\\execs\\courtrecordercsv.exe',
      hash: 'A1DE874F',
      certificates: [{ subject: 'cn=example pty ltd' }],
    },
    matchingApplications: { useMatchingApplication: true, matchingApplication: { applicationId: MATCH, applicationName: 'Court Recorder', organizationId: ORG, osType: 1 } },
    matchingApplicationList: [{ applicationId: MATCH, applicationName: 'Court Recorder', organizationId: ORG, osType: 1 }],
    applicationList: [{ applicationId: EXISTING, name: 'Legal Apps', organizationId: ORG, osType: 1 }],
    policyConditions: { useExistingPolicy: true, manualOptions: [{ fullPath: 'x' }], ruleId: 0 },
    policyLevel: { canUseEntireOrganization: true, selectedComputerGroup: { computerGroupId: GROUP, name: 'Workstations' } },
    adminNotes: { requestorEmail: 'pat@example.com' },
    ...overrides,
  };
}

function mockClient(overrides: Record<string, unknown>) {
  (getClient as ReturnType<typeof vi.fn>).mockResolvedValue({ approvalRequests: overrides });
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('buildPermitBody', () => {
  it('defaults to the requesting computer, a hash rule and no ringfencing for a new application', () => {
    const { body, summary } = buildPermitBody(permitApp(), { application: 'new', applicationName: 'Court Recorder', scope: 'computer' });
    expect(body.policyLevel).toEqual({ toComputer: true, toComputerGroup: false, toEntireOrganization: false });
    expect(body.matchingApplications).toMatchObject({ useNewApplication: true, newApplicationName: 'Court Recorder', useMatchingApplication: false, useExistingApplication: false });
    expect(body.policyConditions).toMatchObject({ useExistingPolicy: false, manualOptions: [{ hash: 'A1DE874F' }], ruleId: 0 });
    expect(body.ringfenceActionId).toBe(0);
    expect(body.policyExpirationDate).toBeNull();
    expect(body.approvalRequest.json).toBe('{"x":1}');
    expect(summary.scope).toContain('PLAW39');
  });

  it('uses the only matching application with no new rule', () => {
    const { body, summary } = buildPermitBody(permitApp(), { application: 'matching', scope: 'computer' });
    expect(body.matchingApplications.matchingApplication).toMatchObject({ applicationId: MATCH, organizationId: ORG, osType: 1 });
    expect(body.policyConditions.manualOptions).toEqual([]);
    expect(summary.application).toContain('Court Recorder');
  });

  it('refuses an applicationId ThreatLocker did not offer', () => {
    expect(() => buildPermitBody(permitApp(), { application: 'existing', applicationId: MATCH, scope: 'computer' })).toThrow(/not one of the existing applications/);
  });

  it('builds a path + certificate rule on an existing application for a computer group', () => {
    const { body, summary } = buildPermitBody(permitApp(), { application: 'existing', applicationId: EXISTING, scope: 'group', rule: 'path_and_cert' });
    expect(body.matchingApplications.existingApplication).toMatchObject({ applicationId: EXISTING, applicationName: 'Legal Apps' });
    expect(body.policyConditions.manualOptions).toEqual([{ fullPath: 'd:\\execs\\courtrecordercsv.exe', cert: 'cn=example pty ltd' }]);
    expect(body.policyLevel).toMatchObject({ toComputerGroup: true, selectedComputerGroup: { computerGroupId: GROUP, organizationId: ORG, osType: 1 } });
    expect(summary.scope).toContain('Workstations');
  });

  it('warns for an entire-organization policy', () => {
    const { body, summary } = buildPermitBody(permitApp(), { application: 'matching', scope: 'organization' });
    expect(body.policyLevel).toEqual({ toComputer: false, toComputerGroup: false, toEntireOrganization: true });
    expect(summary.warnings.join(' ')).toMatch(/every computer in Example Org/);
  });

  it('refuses a request that is no longer pending', () => {
    const pa = permitApp();
    (pa.approvalRequest as Record<string, unknown>).statusId = 4;
    expect(() => buildPermitBody(pa, { application: 'matching', scope: 'computer' })).toThrow(/not pending/);
  });

  it('refuses useExistingPolicy with a new application', () => {
    expect(() => buildPermitBody(permitApp(), { application: 'new', applicationName: 'X', scope: 'computer', useExistingPolicy: true })).toThrow(/no policy yet/);
  });

  it('refuses a new application with no rule', () => {
    expect(() => buildPermitBody(permitApp(), { application: 'new', applicationName: 'X', scope: 'computer', rule: 'none' })).toThrow(/needs a rule/);
  });

  it('refuses a certificate rule for an unsigned file', () => {
    const pa = permitApp({ fileDetails: { fullPath: 'c:\\a.exe', hash: 'H', certificates: [] } });
    expect(() => buildPermitBody(pa, { application: 'new', applicationName: 'X', scope: 'computer', rule: 'path_and_cert' })).toThrow(/not signed/);
  });

  it('sets a future expiry and refuses a past one', () => {
    const now = new Date('2026-12-17T00:00:00Z');
    const { body } = buildPermitBody(permitApp(), { application: 'matching', scope: 'computer', expiresAt: '2026-12-31T17:00:00+11:00' }, now);
    expect(body.policyExpirationDate).toBe('2026-12-31T06:00:00.000Z');
    expect(() => buildPermitBody(permitApp(), { application: 'matching', scope: 'computer', expiresAt: '2026-12-01T00:00:00Z' }, now)).toThrow(/past/);
  });

  it('records the ticket and comments on the request and admin notes', () => {
    const { body } = buildPermitBody(permitApp(), { application: 'matching', scope: 'computer', ticket: 'T20261217.0001', comments: 'Needed for court work' });
    expect(body.approvalRequest).toMatchObject({ ticketId: 'T20261217.0001', comments: 'Needed for court work' });
    expect(body.adminNotes).toMatchObject({ ticket: 'T20261217.0001', comments: 'Needed for court work', requestorEmail: 'pat@example.com' });
  });
});

describe('threatlocker_approvals_permit_preview', () => {
  it('returns the summary and never sends', async () => {
    const getPermitApplication = vi.fn().mockResolvedValue(permitApp());
    const permitApplication = vi.fn();
    mockClient({ getPermitApplication, permitApplication });
    const result = await approvalRequestsHandler.handleCall('threatlocker_approvals_permit_preview', {
      approvalRequestId: REQ, organizationId: ORG, application: 'matching',
    });
    expect(getPermitApplication).toHaveBeenCalledWith(REQ, { organizationId: ORG });
    expect(permitApplication).not.toHaveBeenCalled();
    expect(JSON.parse(result.content[0].text)).toMatchObject({ preview: true, sent: false });
  });

  it('previews an organization-wide approval without sending', async () => {
    const getPermitApplication = vi.fn().mockResolvedValue(permitApp());
    const permitApplication = vi.fn();
    mockClient({ getPermitApplication, permitApplication });
    const result = await approvalRequestsHandler.handleCall('threatlocker_approvals_permit_preview', {
      approvalRequestId: REQ, organizationId: ORG, application: 'matching', scope: 'organization',
    });
    expect(permitApplication).not.toHaveBeenCalled();
    expect(result.isError).toBeFalsy();
    expect(JSON.parse(result.content[0].text).summary).toBeTruthy();
  });
});

describe('threatlocker_approvals_permit', () => {
  it('still honours preview: true without sending', async () => {
    const getPermitApplication = vi.fn().mockResolvedValue(permitApp());
    const permitApplication = vi.fn();
    mockClient({ getPermitApplication, permitApplication });
    const result = await approvalRequestsHandler.handleCall('threatlocker_approvals_permit', {
      approvalRequestId: REQ, organizationId: ORG, application: 'matching', preview: true,
    });
    expect(getPermitApplication).toHaveBeenCalledWith(REQ, { organizationId: ORG });
    expect(permitApplication).not.toHaveBeenCalled();
    expect(JSON.parse(result.content[0].text)).toMatchObject({ preview: true, sent: false });
  });

  it('sends the built body with the organization', async () => {
    const getPermitApplication = vi.fn().mockResolvedValue(permitApp());
    const permitApplication = vi.fn().mockResolvedValue({ ok: true });
    mockClient({ getPermitApplication, permitApplication });
    const result = await approvalRequestsHandler.handleCall('threatlocker_approvals_permit', {
      approvalRequestId: REQ, organizationId: ORG, application: 'matching', scope: 'group',
    });
    expect(permitApplication).toHaveBeenCalledTimes(1);
    const [body, opts] = permitApplication.mock.calls[0];
    expect(opts).toEqual({ organizationId: ORG });
    expect(body.policyLevel.toComputerGroup).toBe(true);
    expect(JSON.parse(result.content[0].text).approved).toBe(true);
  });

  it('will not approve for the whole organization', async () => {
    const permitApplication = vi.fn();
    mockClient({ getPermitApplication: vi.fn(), permitApplication });
    const result = await approvalRequestsHandler.handleCall('threatlocker_approvals_permit', {
      approvalRequestId: REQ, organizationId: ORG, application: 'matching', scope: 'organization',
    });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toMatch(/permit_org_wide/);
    expect(permitApplication).not.toHaveBeenCalled();
  });

  it('needs organizationId', async () => {
    mockClient({ getPermitApplication: vi.fn() });
    await expect(
      approvalRequestsHandler.handleCall('threatlocker_approvals_permit', { approvalRequestId: REQ, application: 'matching' }),
    ).rejects.toThrow(/organizationId is required/);
  });
});

describe('threatlocker_approvals_permit_org_wide', () => {
  it('always creates an entire-organization policy', async () => {
    const permitApplication = vi.fn().mockResolvedValue({});
    mockClient({ getPermitApplication: vi.fn().mockResolvedValue(permitApp()), permitApplication });
    await approvalRequestsHandler.handleCall('threatlocker_approvals_permit_org_wide', {
      approvalRequestId: REQ, organizationId: ORG, application: 'matching', scope: 'computer',
    });
    expect(permitApplication.mock.calls[0][0].policyLevel.toEntireOrganization).toBe(true);
  });
});

describe('threatlocker_approvals_reject', () => {
  it('rejects a pending request without emailing by default', async () => {
    const request = { approvalRequestId: REQ, statusId: 1 };
    const get = vi.fn().mockResolvedValue(request);
    const reject = vi.fn().mockResolvedValue({});
    mockClient({ get, reject });
    await approvalRequestsHandler.handleCall('threatlocker_approvals_reject', { approvalRequestId: REQ, organizationId: ORG, reason: 'Not business software' });
    expect(get).toHaveBeenCalledWith(REQ, { organizationId: ORG });
    expect(reject).toHaveBeenCalledWith(
      { approvalRequests: [request], rejectReason: 'Not business software', notifyOnResponse: false, responseSubject: '', responseReason: '' },
      { organizationId: ORG },
    );
  });

  it('refuses a request that is already actioned', async () => {
    const reject = vi.fn();
    mockClient({ get: vi.fn().mockResolvedValue({ approvalRequestId: REQ, statusId: 4 }), reject });
    await expect(
      approvalRequestsHandler.handleCall('threatlocker_approvals_reject', { approvalRequestId: REQ, organizationId: ORG, reason: 'x' }),
    ).rejects.toThrow(/not pending/);
    expect(reject).not.toHaveBeenCalled();
  });

  it('needs a reason', async () => {
    mockClient({ get: vi.fn(), reject: vi.fn() });
    const result = await approvalRequestsHandler.handleCall('threatlocker_approvals_reject', { approvalRequestId: REQ, organizationId: ORG });
    expect(result.isError).toBe(true);
  });
});

describe('threatlocker_approvals_take_ownership', () => {
  it('takes ownership of a pending request', async () => {
    const request = { approvalRequestId: REQ, statusId: 1 };
    const takeOwnership = vi.fn().mockResolvedValue({});
    mockClient({ get: vi.fn().mockResolvedValue(request), takeOwnership });
    await approvalRequestsHandler.handleCall('threatlocker_approvals_take_ownership', { approvalRequestId: REQ, organizationId: ORG });
    expect(takeOwnership).toHaveBeenCalledWith(request, { organizationId: ORG });
  });
});

describe('read tools pass organizationId', () => {
  it('threatlocker_approvals_get_permit_application sends organizationId', async () => {
    const getPermitApplication = vi.fn().mockResolvedValue({});
    mockClient({ getPermitApplication });
    await approvalRequestsHandler.handleCall('threatlocker_approvals_get_permit_application', { approvalRequestId: REQ, organizationId: ORG });
    expect(getPermitApplication).toHaveBeenCalledWith(REQ, { organizationId: ORG });
  });
});
