// @ts-check
// Who may do what. DRAFT for Luke to correct: the roles and the lists below are a proposal, not a decision.
// The rule that matters is the shape: every action is listed, anything not listed is refused, and the check
// belongs on the server. Hiding a button is not a permission.

export const ROLES = /** @type {const} */ (["director", "agent", "operations"]);
/** @typedef {typeof ROLES[number]} Role */

/** What each permission lets a person do, and which roles hold it. "own" means only for records that are theirs. */
export const PERMISSIONS = /** @type {const} */ ({
  "crm.read": { director: true, agent: true, operations: true },
  "crm.write": { director: true, agent: true, operations: true },
  "crm.delete": { director: true, agent: false, operations: false },
  "messages.send": { director: true, agent: true, operations: true },
  "contracts.send": { director: true, agent: true, operations: true },
  "signing.send": { director: true, agent: true, operations: true },
  "appraisals.read": { director: true, agent: "own", operations: true },
  "appraisals.write": { director: true, agent: "own", operations: true },
  "proposals.manage": { director: true, agent: "own", operations: true },
  "todos.manage": { director: true, agent: "own", operations: "own" },
  "mail.read": { director: "own", agent: "own", operations: "own" },
  "finance.commission.read": { director: true, agent: "own", operations: false },
  "finance.targets.read": { director: true, agent: "own", operations: false },
  "finance.pipeline.read": { director: true, agent: "own", operations: true },
  "owners.parties.read": { director: true, agent: "own", operations: true },
  "ai.use": { director: true, agent: true, operations: true },
});
/** @typedef {keyof typeof PERMISSIONS} Permission */

/** Every backend action the app calls, and the permission it needs. "public" needs no sign-in by design. */
export const ACTION_PERMISSION = /** @type {Record<string, Permission|"public"|"signed_in">} */ ({
  login: "public", verify2fa: "public", aiListingAsk: "public",
  getListings: "crm.read", getOpensWeek: "crm.read", listRecords: "crm.read", lookupBuyer: "crm.read", lookupBuyerByName: "crm.read",
  getBuyersFor: "crm.read", getVendor: "crm.read", getMarketingExclusions: "crm.read", emailStatus: "crm.read", listSignouts: "crm.read", geocode: "signed_in",
  createPerson: "crm.write", updatePerson: "crm.write", addPersonNote: "crm.write", createInspection: "crm.write", updateInspection: "crm.write",
  transferInspection: "crm.write", createProperty: "crm.write", updateProperty: "crm.write", setDoNotContact: "crm.write", uploadContract: "crm.write", voidSignout: "crm.write",
  deleteInspection: "crm.delete",
  sendSms: "messages.send", sendEmail: "messages.send", sendFormLink: "messages.send", sendContract: "contracts.send",
  sendToSign: "signing.send", stashSignPdf: "signing.send",
  getAppraisals: "appraisals.read", getChaseNotes: "appraisals.read", addChaseNote: "appraisals.write", setAppraisalFollowup: "appraisals.write",
  getProposal: "proposals.manage", listProposals: "proposals.manage", saveProposal: "proposals.manage", revokeProposal: "proposals.manage",
  getTodos: "todos.manage", addTodo: "todos.manage", removeTodo: "todos.manage", toggleTodo: "todos.manage",
  listMail: "mail.read", getMail: "mail.read",
  getGci: "finance.commission.read", getTargets: "finance.targets.read", getListingParties: "owners.parties.read",
  aiAddressLookup: "ai.use", aiBuyerProfile: "ai.use", aiGeneralEnquiry: "ai.use", aiParseEnquiry: "ai.use", aiQuery: "ai.use", aiRewordSpecial: "ai.use", aiVendorSummary: "ai.use",
});

/**
 * The single check. Unknown users, roles, actions and permissions are all refused.
 * @param {{ id: string, role: string }|null|undefined} user
 * @param {string} action
 * @param {{ ownerId?: string|null }} [ctx]  whose record this is, when the permission is "own"
 * @returns {{ allowed: boolean, reason: string }}
 */
export function can(user, action, ctx = {}) {
  if (!Object.prototype.hasOwnProperty.call(ACTION_PERMISSION, action)) return { allowed: false, reason: "unknown_action" };
  const need = ACTION_PERMISSION[action];
  if (need === "public") return { allowed: true, reason: "public" };
  if (!user || !user.id) return { allowed: false, reason: "not_signed_in" };
  if (!(/** @type {readonly string[]} */ (ROLES)).includes(user.role)) return { allowed: false, reason: "unknown_role" };
  if (need === "signed_in") return { allowed: true, reason: "signed_in" };
  const grant = /** @type {Record<string, boolean|"own">} */ (PERMISSIONS[need])[user.role];
  if (grant === true) return { allowed: true, reason: need };
  if (grant === "own") return ctx.ownerId && ctx.ownerId === user.id ? { allowed: true, reason: need + ":own" } : { allowed: false, reason: "not_the_owner" };
  return { allowed: false, reason: "role_lacks_" + need };
}
