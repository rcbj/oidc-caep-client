import { SUPPORTED_ID_TOKEN_ALGS } from './algs.js';
import { dynamicRegistrationMetadata } from './client-metadata.js';
import { OIDCClientError, ValidationError } from './errors.js';
import { httpRequest, readJson } from './http.js';
import { isSecureUrl } from './util.js';

/**
 * Client metadata values the server must honour exactly as requested; if it registers something else
 * (OIDC Dynamic Client Registration 1.0 §3.2 allows substitution) the registration is rejected.
 */
const MUST_MATCH = ['id_token_signed_response_alg', 'token_endpoint_auth_method'];

/**
 * @typedef {object} ClientRegistration  Client Information Response (RFC 7591 §3.2.1 / OIDC DCR §3.2)
 * @property {string} client_id
 * @property {string} [client_secret]
 * @property {number} [client_secret_expires_at]
 * @property {string} [registration_access_token]  RFC 7592 / OIDC DCR §3.2
 * @property {string} [registration_client_uri]
 * @property {string} [id_token_signed_response_alg]
 * @property {string} [token_endpoint_auth_method]
 */

/**
 * Registers a client with an OpenID Provider (OpenID Connect Dynamic Client Registration 1.0, RFC 7591).
 *
 * @param {Record<string, any>} providerMetadata  OP metadata; must advertise `registration_endpoint`.
 * @param {Record<string, any>} clientMetadata    e.g. { redirect_uris, id_token_signed_response_alg, grant_types, ... }
 * @param {{ initialAccessToken?: string, allowInsecureRequests?: boolean, timeoutMs?: number, fetch?: typeof fetch }} [opts]
 * @returns {Promise<ClientRegistration>}
 */
export async function registerClient(providerMetadata, clientMetadata, { initialAccessToken, allowInsecureRequests = false, ...httpOpts } = {}) {
  const endpoint = providerMetadata?.registration_endpoint;
  if (!endpoint) throw new OIDCClientError('OpenID Provider does not advertise a registration_endpoint', { code: 'registration_not_supported' });
  // The request may carry an initial access token, and the answer is this client's identity.
  if (!allowInsecureRequests && !isSecureUrl(endpoint)) {
    throw new ValidationError(`registration_endpoint must use https: ${endpoint}`, { code: 'insecure_endpoint' });
  }
  // Drops a profiles list that was not set, and refuses an ID-JAG advertisement without its grant types.
  const metadata = dynamicRegistrationMetadata(clientMetadata);
  if (!Array.isArray(metadata.redirect_uris) || !metadata.redirect_uris.length) {
    throw new TypeError('clientMetadata.redirect_uris is required');
  }
  const alg = metadata.id_token_signed_response_alg;
  if (alg && !SUPPORTED_ID_TOKEN_ALGS.includes(alg)) {
    throw new ValidationError(`Refusing to register id_token_signed_response_alg ${alg}: this library cannot verify it`);
  }
  const advertised = providerMetadata.id_token_signing_alg_values_supported;
  if (alg && Array.isArray(advertised) && !advertised.includes(alg)) {
    throw new ValidationError(`OpenID Provider does not support id_token_signed_response_alg ${alg}`);
  }

  const headers = { 'content-type': 'application/json', accept: 'application/json' };
  if (initialAccessToken) headers.authorization = `Bearer ${initialAccessToken}`;
  const res = await httpRequest(endpoint, { ...httpOpts, method: 'POST', headers, body: JSON.stringify(metadata) });
  const registration = await readJson(res);
  if (!registration?.client_id) throw new ValidationError('Registration response is missing client_id', { response: registration });

  for (const key of MUST_MATCH) {
    if (metadata[key] !== undefined && registration[key] !== undefined && registration[key] !== metadata[key]) {
      throw new ValidationError(
        `The OP registered ${key}=${registration[key]} instead of the requested ${metadata[key]}`,
        { code: 'registration_mismatch', response: registration },
      );
    }
  }
  return registration;
}

/**
 * Reads the current registration (OIDC DCR §4 / RFC 7592 §2.1).
 * @param {ClientRegistration} registration
 * @param {{ allowInsecureRequests?: boolean, timeoutMs?: number, fetch?: typeof fetch }} [opts]
 */
export async function readClientRegistration(registration, { allowInsecureRequests, ...opts } = {}) {
  const { uri, token } = managementCredentials(registration, allowInsecureRequests);
  const res = await httpRequest(uri, { ...opts, headers: { authorization: `Bearer ${token}`, accept: 'application/json' } });
  return readJson(res);
}

/**
 * Deletes a registration (RFC 7592 §2.3).
 * @param {ClientRegistration} registration
 * @param {{ allowInsecureRequests?: boolean, timeoutMs?: number, fetch?: typeof fetch }} [opts]
 */
export async function deleteClientRegistration(registration, { allowInsecureRequests, ...opts } = {}) {
  const { uri, token } = managementCredentials(registration, allowInsecureRequests);
  const res = await httpRequest(uri, { ...opts, method: 'DELETE', headers: { authorization: `Bearer ${token}` } });
  if (!res.ok) await readJson(res);
  else await res.body?.cancel();
}

// The registration access token goes to registration_client_uri, so that must use TLS (RFC 7592 §5).
function managementCredentials(registration, allowInsecureRequests = false) {
  if (!registration?.registration_client_uri || !registration.registration_access_token) {
    throw new OIDCClientError('Registration has no registration_client_uri / registration_access_token', { code: 'registration_not_manageable' });
  }
  if (!allowInsecureRequests && !isSecureUrl(registration.registration_client_uri)) {
    throw new ValidationError(`registration_client_uri must use https: ${registration.registration_client_uri}`, { code: 'insecure_endpoint' });
  }
  return { uri: registration.registration_client_uri, token: registration.registration_access_token };
}
