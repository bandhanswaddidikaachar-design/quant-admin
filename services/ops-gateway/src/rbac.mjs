/**
 * Five-role, deny-by-default capability matrix (ADR-020 §1.3).
 *
 * Every action is checked server-side against the role matrix AND, for
 * sensitive actions, the Four-Eyes approval gate. Unknown role or unknown
 * action is denied by construction: capability sets are explicit allowlists.
 */

export const ROLES = Object.freeze([
  "super_admin",
  "l2_trust_safety",
  "l1_moderator",
  "verification_ops",
  "support_agent",
]);

export const ACTIONS = Object.freeze([
  "case.read",
  "case.assign",
  "case.enforce",
  "account.read",
  "account.inspect_pii",
  "account.suspend",
  "account.ban",
  "account.unban",
  "verification.approve",
  "verification.reject",
  "plugin.read",
  "plugin.manage",
  "api_key.revoke",
  "approval.read",
  "approval.approve",
  "audit.read",
  "operator.list",
  "operator.invite",
  "operator.offboard",
  "metrics.read",
  "ai.read",
  "ai.manage",
  "ai.write",
]);

const CAPABILITIES = {
  super_admin: new Set(ACTIONS),
  l2_trust_safety: new Set([
    "case.read",
    "case.assign",
    "case.enforce",
    "account.read",
    "account.inspect_pii",
    "account.suspend",
    "account.ban",
    "account.unban",
    "verification.approve",
    "verification.reject",
    "plugin.read",
    "api_key.revoke",
    "approval.read",
    "approval.approve",
    "audit.read",
    "metrics.read",
  ]),
  l1_moderator: new Set([
    "case.read",
    "case.assign",
    "account.read",
    "account.suspend",
    "plugin.read",
    "approval.read",
  ]),
  verification_ops: new Set([
    "case.read",
    "account.read",
    "account.inspect_pii",
    "verification.approve",
    "verification.reject",
    "plugin.read",
    "approval.read",
    "approval.approve",
  ]),
  support_agent: new Set(["case.read", "case.assign", "account.read", "plugin.read"]),
};

/**
 * Destructive or verification actions that must pass Four-Eyes dual approval
 * (202 pending_approval) and can never be executed by a single operator.
 * The emergency offboard kill-switch is deliberately NOT here: it must act in
 * 0ms for super_admin.
 */
export const SENSITIVE_ACTIONS = Object.freeze([
  "case.enforce",
  "account.inspect_pii",
  "account.suspend",
  "account.ban",
  "verification.approve",
  "verification.reject",
  "api_key.revoke",
]);

/** Actions accepted by POST /v1/ops/actions (excludes management/read routes). */
export const EXECUTABLE_ACTIONS = Object.freeze([
  "case.read",
  "case.assign",
  "case.enforce",
  "account.read",
  "account.inspect_pii",
  "account.suspend",
  "account.ban",
  "account.unban",
  "verification.approve",
  "verification.reject",
  "api_key.revoke",
]);

const ROLE_SET = new Set(ROLES);
const ACTION_SET = new Set(ACTIONS);
const SENSITIVE_SET = new Set(SENSITIVE_ACTIONS);
const EXECUTABLE_SET = new Set(EXECUTABLE_ACTIONS);

export function isRole(role) {
  return ROLE_SET.has(role);
}

export function isKnownAction(action) {
  return ACTION_SET.has(action);
}

export function isExecutableAction(action) {
  return EXECUTABLE_SET.has(action);
}

export function isSensitive(action) {
  return SENSITIVE_SET.has(action);
}

/** Deny-by-default: false unless role and action are both known and explicitly granted. */
export function can(role, action) {
  if (!ROLE_SET.has(role) || !ACTION_SET.has(action)) return false;
  const caps = CAPABILITIES[role];
  return Boolean(caps && caps.has(action));
}

export function capabilitiesFor(role) {
  if (!ROLE_SET.has(role)) return [];
  return ACTIONS.filter((action) => can(role, action));
}

/** Approver eligibility for a pending request: capability + distinct identity. */
export function canApprove(role, action) {
  return can(role, "approval.approve") && can(role, action);
}
