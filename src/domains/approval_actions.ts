/**
 * Builds the body for ApprovalRequestPermitApplication from the
 * ApprovalRequestGetPermitApplicationById response plus the technician's
 * choices, following ThreatLocker's KB "Processing Application Control
 * Approval Requests through API". Pure, so it can be previewed and tested
 * without sending anything.
 */

export type ApplicationMode = 'matching' | 'existing' | 'new';
export type PermitScope = 'computer' | 'group' | 'organization';
export type PermitRule = 'hash' | 'path_and_cert' | 'none';

export interface PermitChoices {
  application: ApplicationMode;
  applicationId?: string;
  applicationName?: string;
  scope: PermitScope;
  computerGroupId?: string;
  rule?: PermitRule;
  useExistingPolicy?: boolean;
  ringfence?: boolean;
  expiresAt?: string;
  ticket?: string;
  comments?: string;
}

export interface PermitSummary {
  approvalRequestId: string;
  organization: string;
  computer: string;
  user: string;
  file: string;
  actionType: string;
  application: string;
  scope: string;
  rule: string;
  existingPolicy: boolean;
  ringfence: boolean;
  expires: string;
  ticket: string;
  warnings: string[];
}

type Obj = Record<string, any>;

const PENDING = 1;

function str(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

function sameId(a: unknown, b: unknown): boolean {
  return str(a).toLowerCase() !== '' && str(a).toLowerCase() === str(b).toLowerCase();
}

function appLabel(app: Obj): string {
  return str(app.applicationName) || str(app.name) || str(app.applicationId);
}

function candidates(pa: Obj, mode: 'matching' | 'existing'): Obj[] {
  const list: Obj[] = [];
  const push = (x: unknown) => {
    if (x && typeof x === 'object' && str((x as Obj).applicationId) && !list.some((y) => sameId(y.applicationId, (x as Obj).applicationId))) list.push(x as Obj);
  };
  if (mode === 'matching') {
    (Array.isArray(pa.matchingApplicationList) ? pa.matchingApplicationList : []).forEach(push);
    push(pa.matchingApplications?.matchingApplication);
  } else {
    (Array.isArray(pa.applicationList) ? pa.applicationList : []).forEach(push);
    push(pa.matchingApplications?.existingApplication);
  }
  return list.filter((a) => !/^0{8}-/.test(str(a.applicationId)));
}

function listChoices(list: Obj[]): string {
  return list.length ? list.map((a) => `${appLabel(a)} (${a.applicationId})`).join('; ') : 'none';
}

/** Throws with a message a technician can act on; returns the body and a summary. */
export function buildPermitBody(pa: Obj, choices: PermitChoices, now: Date = new Date()): { body: Obj; summary: PermitSummary } {
  if (!pa || typeof pa !== 'object' || !pa.approvalRequest) {
    throw new Error('ThreatLocker returned no permit details for this request. Check the approvalRequestId and organizationId.');
  }
  const req: Obj = pa.approvalRequest;
  const approvalRequestId = str(req.approvalRequestId);
  if (!approvalRequestId) throw new Error('The permit details have no approvalRequestId.');
  if (req.statusId !== undefined && req.statusId !== PENDING) {
    throw new Error(`This request is not pending (statusId ${req.statusId}); it has already been actioned. Change it in the ThreatLocker portal.`);
  }

  const fd: Obj = pa.fileDetails ?? {};
  const action: Obj = req.threatLockerActionDto ?? {};
  const osType = typeof pa.osType === 'number' && pa.osType > 0 ? pa.osType : action.osType;
  const fullPath = str(fd.fullPath) || str(req.path) || str(action.fullPath);
  const warnings: string[] = [];

  // Application
  let appRef: Obj | null = null;
  let applicationText: string;
  if (choices.application === 'new') {
    const name = str(choices.applicationName);
    if (!name) throw new Error('A new application needs applicationName.');
    applicationText = `new application "${name}"`;
  } else {
    const list = candidates(pa, choices.application);
    let pick: Obj | undefined;
    if (str(choices.applicationId)) {
      pick = list.find((a) => sameId(a.applicationId, choices.applicationId));
      if (!pick) {
        throw new Error(
          `applicationId ${choices.applicationId} is not one of the ${choices.application} applications ThreatLocker offered for this request: ${listChoices(list)}.`,
        );
      }
    } else if (list.length === 1) {
      pick = list[0];
    } else {
      throw new Error(`Choose the ${choices.application} application with applicationId. Offered: ${listChoices(list)}.`);
    }
    appRef = {
      applicationName: str(choices.applicationName) || appLabel(pick),
      applicationId: pick.applicationId,
      organizationId: pick.organizationId,
      osType: pick.osType ?? osType,
    };
    applicationText = `${choices.application} application "${appLabel(pick)}"`;
    if (pick.organizationName) applicationText += ` (from ${pick.organizationName})`;
  }

  // Rule (application definition)
  const rule: PermitRule = choices.rule ?? (choices.application === 'matching' ? 'none' : 'hash');
  let manualOptions: Obj[] = [];
  let ruleText = 'none (use the application as ThreatLocker defines it)';
  if (rule === 'hash') {
    const hash = str(fd.hash) || str(action.hash) || str(req.hash);
    if (!hash) throw new Error('The request has no file hash, so a hash rule cannot be made. Use rule "path_and_cert" or permit in the portal.');
    manualOptions = [{ hash }];
    ruleText = `hash ${hash} (this exact file only)`;
  } else if (rule === 'path_and_cert') {
    const cert = str(fd.certificates?.[0]?.subject) || str(action.certs?.[0]?.subject);
    if (!cert) throw new Error('The file is not signed, so a path + certificate rule cannot be made. Use rule "hash".');
    if (!fullPath) throw new Error('The request has no file path.');
    manualOptions = [{ fullPath, cert }];
    ruleText = `path ${fullPath} signed by "${cert}"`;
  } else if (choices.application !== 'matching') {
    throw new Error('A new or existing application needs a rule ("hash" or "path_and_cert"), or it would permit nothing.');
  }

  // Scope
  const useExistingPolicy = choices.useExistingPolicy === true;
  if (useExistingPolicy && choices.application === 'new') {
    throw new Error('A new application has no policy yet, so useExistingPolicy cannot be used with it: leave useExistingPolicy off so a policy is created.');
  }
  let policyLevel: Obj = {};
  let scopeText: string;
  const orgName = str(req.organizationName) || str(fd.organizationName) || str(pa.organizationId);
  if (useExistingPolicy) {
    scopeText = 'existing policy (adds the rule to the application only)';
  } else if (choices.scope === 'computer') {
    policyLevel = { toComputer: true, toComputerGroup: false, toEntireOrganization: false };
    scopeText = `this computer only (${str(req.hostname) || str(fd.hostname)})`;
  } else if (choices.scope === 'group') {
    const groupId = str(choices.computerGroupId) || str(pa.computerGroupId);
    if (!groupId) throw new Error('No computer group: pass computerGroupId.');
    const sel: Obj = pa.policyLevel?.selectedComputerGroup ?? {};
    const groupName = sameId(sel.computerGroupId, groupId) ? str(sel.name) : '';
    policyLevel = {
      toComputer: false,
      toComputerGroup: true,
      toEntireOrganization: false,
      selectedComputerGroup: { computerGroupId: groupId, organizationId: pa.organizationId, osType },
    };
    scopeText = `computer group ${groupName ? `"${groupName}" ` : ''}(${groupId})`;
  } else {
    if (pa.policyLevel?.canUseEntireOrganization === false) {
      throw new Error('ThreatLocker does not allow an entire-organization policy for this request.');
    }
    policyLevel = { toComputer: false, toComputerGroup: false, toEntireOrganization: true };
    scopeText = `ENTIRE ORGANIZATION (${orgName})`;
    warnings.push(`Applies to every computer in ${orgName}.`);
  }

  // Expiry
  let policyExpirationDate: string | null = null;
  if (str(choices.expiresAt)) {
    const t = Date.parse(str(choices.expiresAt));
    if (Number.isNaN(t)) throw new Error(`expiresAt "${choices.expiresAt}" is not a date/time (use ISO 8601, e.g. 2026-12-31T17:00:00+11:00).`);
    if (t <= now.getTime()) throw new Error('expiresAt is in the past.');
    policyExpirationDate = new Date(t).toISOString();
    if (useExistingPolicy) warnings.push('expiresAt has no effect with an existing policy.');
  }

  const ringfence = choices.ringfence === true;
  if (!ringfence && !useExistingPolicy && (choices.scope === 'organization' || choices.application === 'new')) {
    warnings.push('Not ringfenced: the application can reach files, registry and network like any other permitted app.');
  }
  if (pa.isElevationRequest) warnings.push('This is an elevation request: the application will run with admin rights.');

  const ticket = str(choices.ticket);
  const comments = str(choices.comments);
  const body: Obj = {
    ...pa,
    approvalRequest: {
      ...req,
      ...(ticket ? { ticketId: ticket } : {}),
      ...(comments ? { comments } : {}),
    },
    matchingApplications: {
      useMatchingApplication: choices.application === 'matching',
      matchingApplication: choices.application === 'matching' ? appRef : null,
      useExistingApplication: choices.application === 'existing',
      existingApplication: choices.application === 'existing' ? appRef : null,
      useNewApplication: choices.application === 'new',
      newApplicationName: choices.application === 'new' ? str(choices.applicationName) : null,
    },
    policyConditions: {
      ...(pa.policyConditions ?? {}),
      useExistingPolicy,
      createManualPolicy: manualOptions.length > 0,
      manualOptions,
      ruleId: 0,
    },
    policyLevel,
    ringfenceActionId: ringfence ? 1 : 0,
    policyExpirationDate,
    adminNotes: {
      ...(pa.adminNotes ?? {}),
      ...(ticket ? { ticket } : {}),
      ...(comments ? { comments } : {}),
    },
  };

  const summary: PermitSummary = {
    approvalRequestId,
    organization: orgName,
    computer: str(req.hostname) || str(fd.hostname),
    user: str(req.username) || str(fd.username),
    file: fullPath,
    actionType: str(action.actionType) || (pa.isElevationRequest ? 'elevate' : 'execute'),
    application: applicationText,
    scope: scopeText,
    rule: ruleText,
    existingPolicy: useExistingPolicy,
    ringfence,
    expires: policyExpirationDate ?? 'never',
    ticket: ticket || '(none)',
    warnings,
  };
  return { body, summary };
}
