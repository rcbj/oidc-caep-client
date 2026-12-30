// Client metadata for RFC 7591 dynamic registration and for a Client ID Metadata Document
// (draft-ietf-oauth-client-id-metadata-document). authorization_grant_profiles_supported is included
// only when the application sets the list.

import { ValidationError } from './errors.js';

/** Profile identifier for an Identity Assertion JWT Authorization Grant. Not applied unless the application sets it. */
export const ID_JAG_GRANT_PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';

const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

const SECRET_AUTH_METHODS = new Set(['client_secret_basic', 'client_secret_post', 'client_secret_jwt']);

/**
 * A non-empty list of profile identifiers, trimmed, with duplicates removed. `name` is the setting
 * named in the error. Internal: the client and the two builders call it; it is not exported from the
 * package.
 * @param {unknown} value
 * @param {string} [name]
 * @returns {string[]}
 */
export function normalizeGrantProfiles(value, name = 'authorizationGrantProfilesSupported') {
  if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== 'string' || item.trim() === '')) {
    throw new TypeError(`${name} must be a non-empty list of profile identifiers`);
  }
  /** @type {string[]} */
  const list = [];
  for (const item of value) {
    const profile = item.trim();
    if (!list.includes(profile)) list.push(profile);
  }
  return list;
}

/**
 * Whether two normalized profile lists are the same list, in the same order.
 * @param {readonly string[]} left
 * @param {readonly string[]} right
 * @returns {boolean}
 */
export function sameGrantProfiles(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

/**
 * The profiles list on a metadata object, from either name. Absent when neither name is set.
 * @param {object} source
 * @returns {string[] | undefined}
 */
export function readAuthorizationGrantProfiles(source) {
  const record = /** @type {Record<string, unknown>} */ (source);
  const hasCamel = Object.hasOwn(record, 'authorizationGrantProfilesSupported');
  const hasWire = Object.hasOwn(record, 'authorization_grant_profiles_supported');
  if (!hasCamel && !hasWire) return undefined;
  const camel = record.authorizationGrantProfilesSupported;
  const wire = record.authorization_grant_profiles_supported;
  const camelSet = hasCamel && camel !== undefined;
  const wireSet = hasWire && wire !== undefined;
  if (!camelSet && !wireSet) return undefined;
  const left = camelSet ? normalizeGrantProfiles(camel, 'authorizationGrantProfilesSupported') : undefined;
  const right = wireSet ? normalizeGrantProfiles(wire, 'authorization_grant_profiles_supported') : undefined;
  if (left && right && !sameGrantProfiles(left, right)) {
    throw new ValidationError('authorizationGrantProfilesSupported and authorization_grant_profiles_supported disagree');
  }
  return left ?? right;
}

/**
 * @param {Record<string, unknown>} fields
 * @param {readonly string[] | undefined} option
 * @returns {string[] | undefined}
 */
function profilesFor(fields, option) {
  if (Object.hasOwn(fields, 'authorization_grant_profiles_supported') || Object.hasOwn(fields, 'authorizationGrantProfilesSupported')) {
    return readAuthorizationGrantProfiles(fields);
  }
  if (option === undefined) return undefined;
  return normalizeGrantProfiles(option, 'authorizationGrantProfilesSupported');
}

/** @param {Record<string, unknown>} fields */
function withoutProfileKeys(fields) {
  const out = { ...fields };
  delete out.authorization_grant_profiles_supported;
  delete out.authorizationGrantProfilesSupported;
  return out;
}

/**
 * A client that advertises the ID-JAG profile uses token exchange to obtain the grant and the JWT
 * bearer grant to redeem it (draft-ietf-oauth-identity-assertion-authz-grant-06 §8).
 * @param {Record<string, unknown>} doc
 */
function requireIdJagGrants(doc) {
  const profiles = doc.authorization_grant_profiles_supported;
  if (!Array.isArray(profiles) || !profiles.includes(ID_JAG_GRANT_PROFILE)) return;
  const grants = doc.grant_types;
  const has = (grant) => Array.isArray(grants) && grants.some((item) => item === grant);
  if (!has(TOKEN_EXCHANGE_GRANT) || !has(JWT_BEARER_GRANT)) {
    throw new ValidationError(
      'authorization_grant_profiles_supported includes urn:ietf:params:oauth:grant-profile:id-jag, so grant_types must include urn:ietf:params:oauth:grant-type:token-exchange and urn:ietf:params:oauth:grant-type:jwt-bearer',
    );
  }
}

/**
 * @param {unknown} fields
 * @returns {Record<string, unknown>}
 */
function metadataObject(fields) {
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) throw new TypeError('client metadata must be an object');
  return /** @type {Record<string, unknown>} */ (fields);
}

/**
 * @param {Record<string, unknown>} fields
 * @param {readonly string[] | undefined} option
 */
function applyProfiles(fields, option) {
  const profiles = profilesFor(fields, option);
  const doc = withoutProfileKeys(fields);
  if (profiles) doc.authorization_grant_profiles_supported = profiles;
  requireIdJagGrants(doc);
  return doc;
}

/**
 * Client metadata for an RFC 7591 dynamic registration request.
 * `authorization_grant_profiles_supported` is copied from the fields, or from
 * `authorizationGrantProfilesSupported` when the fields do not set it. When neither is set, the
 * member is omitted. It is never defaulted to {@link ID_JAG_GRANT_PROFILE}.
 * @param {Record<string, any>} [fields]
 * @param {{ authorizationGrantProfilesSupported?: readonly string[] }} [options]
 * @returns {Record<string, any>}
 */
export function dynamicRegistrationMetadata(fields = {}, options = {}) {
  return applyProfiles(metadataObject(fields), options.authorizationGrantProfilesSupported);
}

/**
 * Why `value` cannot be a Client ID Metadata Document URL, or `undefined` when it can. Internal: the
 * document builders call it; it is not exported from the package. The document's `client_id` is the URL
 * it is published at, compared as a string (draft-ietf-oauth-client-id-metadata-document-03 §3, §4): an
 * `https` URL with a path other than `/`, no fragment, and no username or password. It must also be
 * written exactly as the URL parser writes it (`href`, or `href` with an explicit `:443` after the host).
 * That refuses what the parser would change before the server fetched it: a `.` or `..` segment
 * (including `%2e` and a backslash), a tab, newline or carriage return the parser strips, leading or
 * trailing spaces, an uppercase scheme or host, and a Unicode host the server fetches as punycode.
 * @param {unknown} value
 * @returns {string | undefined}
 */
export function clientIdUrlProblem(value) {
  if (typeof value !== 'string' || value === '') return 'is missing';
  let url;
  try {
    url = new URL(value);
  } catch {
    return 'is not a URL';
  }
  if (url.protocol !== 'https:') return 'is not an https URL';
  if (value.includes('#')) return 'has a fragment';
  if (url.username !== '' || url.password !== '') return 'has a username or password';
  if (url.pathname === '/') return 'has no path other than /';
  // The parser drops a default :443, which §3 still counts as a distinct, valid URL.
  const withPort = `${url.protocol}//${url.host}:443${url.pathname}${url.search}`;
  if (value !== url.href && !(url.port === '' && value === withPort)) return 'is not written as the URL parser writes it';
  return undefined;
}

/**
 * @param {unknown} method
 * @param {string} member
 */
function refuseSecretMethod(method, member) {
  if (typeof method !== 'string' || method === '') {
    throw new ValidationError(`${member} in a Client ID Metadata Document must be an authentication method name`);
  }
  if (SECRET_AUTH_METHODS.has(method)) {
    throw new ValidationError(`a Client ID Metadata Document must not use ${member} ${method}`);
  }
}

/**
 * A Client ID Metadata Document: the same metadata, published at the client's `client_id` URL
 * (draft-ietf-oauth-client-id-metadata-document-03). `client_id` is required and must be that https URL
 * (§3, §4). `token_endpoint_auth_method` and `token_endpoint_auth_methods_supported` are both optional
 * (§5): with neither, the document describes a public client. A shared secret cannot be established this
 * way, so `client_secret`, `client_secret_expires_at` and a secret method, in either member, are refused.
 * The profiles list follows the same rule as {@link dynamicRegistrationMetadata}.
 * @param {Record<string, any>} [fields]
 * @param {{ authorizationGrantProfilesSupported?: readonly string[] }} [options]
 * @returns {Record<string, any>}
 */
export function clientIdMetadataDocument(fields = {}, options = {}) {
  const doc = applyProfiles(metadataObject(fields), options.authorizationGrantProfilesSupported);
  const problem = clientIdUrlProblem(doc.client_id);
  if (problem) throw new ValidationError(`a Client ID Metadata Document's client_id ${problem}`);
  if (Object.hasOwn(doc, 'client_secret') || Object.hasOwn(doc, 'client_secret_expires_at')) {
    throw new ValidationError('a Client ID Metadata Document must not include a client secret');
  }
  if (Object.hasOwn(doc, 'token_endpoint_auth_method')) {
    refuseSecretMethod(doc.token_endpoint_auth_method, 'token_endpoint_auth_method');
  }
  if (Object.hasOwn(doc, 'token_endpoint_auth_methods_supported')) {
    const methods = doc.token_endpoint_auth_methods_supported;
    if (!Array.isArray(methods) || methods.length === 0) {
      throw new ValidationError('token_endpoint_auth_methods_supported in a Client ID Metadata Document must be a non-empty list');
    }
    for (const method of methods) refuseSecretMethod(method, 'token_endpoint_auth_methods_supported');
  }
  return doc;
}
