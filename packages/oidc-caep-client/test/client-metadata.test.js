// authorization_grant_profiles_supported on a public client: omitted unless the application sets it.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ID_JAG_GRANT_PROFILE, OIDCClient, ValidationError, clientIdMetadataDocument, dynamicRegistrationMetadata,
} from '../src/index.js';

const PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const GRANTS = ['authorization_code', TOKEN_EXCHANGE, JWT_BEARER];
const DOCUMENT_URL = 'https://app.example/client.json';
const DOC = { client_id: DOCUMENT_URL, token_endpoint_auth_method: 'none' };
const SECRET_METHODS = ['client_secret_basic', 'client_secret_post', 'client_secret_jwt'];
const refused = (pattern) => (err) => err instanceof ValidationError && pattern.test(err.message);

describe('authorization grant profiles', () => {
  it('names the ID-JAG profile the application can advertise', () => {
    assert.equal(ID_JAG_GRANT_PROFILE, PROFILE);
  });

  it('omits the member until the application sets it', () => {
    const registered = dynamicRegistrationMetadata({ redirect_uris: ['https://app.example/callback'] });
    assert.equal(Object.hasOwn(registered, 'authorization_grant_profiles_supported'), false);
    const document = clientIdMetadataDocument({
      client_id: 'https://app.example/client.json',
      redirect_uris: ['https://app.example/callback'],
      token_endpoint_auth_method: 'none',
    });
    assert.equal(Object.hasOwn(document, 'authorization_grant_profiles_supported'), false);
  });

  it('advertises the ID-JAG profile only with both grant types', () => {
    const fields = {
      redirect_uris: ['https://app.example/callback'],
      grant_types: GRANTS,
      authorization_grant_profiles_supported: [` ${PROFILE} `],
    };
    const registered = dynamicRegistrationMetadata(fields);
    assert.deepEqual(registered.authorization_grant_profiles_supported, [PROFILE]);
    assert.equal(Object.hasOwn(registered, 'authorizationGrantProfilesSupported'), false);
    assert.throws(() => dynamicRegistrationMetadata({ authorization_grant_profiles_supported: [PROFILE] }), ValidationError);
    assert.throws(() => clientIdMetadataDocument({
      ...DOC,
      authorizationGrantProfilesSupported: [PROFILE],
      grant_types: [TOKEN_EXCHANGE],
    }), /jwt-bearer/);
  });

  it('refuses an empty list, a blank entry, and two names that disagree', () => {
    assert.throws(() => dynamicRegistrationMetadata({ authorizationGrantProfilesSupported: [] }), TypeError);
    assert.throws(() => dynamicRegistrationMetadata({ authorization_grant_profiles_supported: [' '] }), TypeError);
    assert.throws(() => dynamicRegistrationMetadata({
      authorizationGrantProfilesSupported: ['urn:example:a'],
      authorization_grant_profiles_supported: ['urn:example:b'],
    }), ValidationError);
  });

  it('keeps none on a Client ID Metadata Document and refuses a secret', () => {
    const document = clientIdMetadataDocument(DOC);
    assert.equal(document.token_endpoint_auth_method, 'none');
    assert.equal(clientIdMetadataDocument({ ...DOC, token_endpoint_auth_method: 'private_key_jwt' }).token_endpoint_auth_method,
      'private_key_jwt');
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_secret: 'secret' }), refused(/client secret/));
    for (const method of SECRET_METHODS) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_method: method }),
        refused(new RegExp(`token_endpoint_auth_method ${method}`)));
    }
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_secret_expires_at: 0 }), refused(/client secret/));
  });

  it('accepts a document with either authentication member, or with neither (a public client)', () => {
    const neither = clientIdMetadataDocument({ client_id: DOCUMENT_URL });
    assert.equal(Object.hasOwn(neither, 'token_endpoint_auth_method'), false);
    assert.equal(Object.hasOwn(neither, 'token_endpoint_auth_methods_supported'), false);
    const listOnly = clientIdMetadataDocument({ client_id: DOCUMENT_URL, token_endpoint_auth_methods_supported: ['none'] });
    assert.deepEqual(listOnly.token_endpoint_auth_methods_supported, ['none']);
    assert.equal(Object.hasOwn(listOnly, 'token_endpoint_auth_method'), false);
    assert.equal(clientIdMetadataDocument({ client_id: DOCUMENT_URL, token_endpoint_auth_method: 'none' })
      .token_endpoint_auth_method, 'none');
    assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_method: 7 }), refused(/authentication method name/));
  });

  it('refuses a secret method in token_endpoint_auth_methods_supported', () => {
    for (const method of SECRET_METHODS) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: ['none', method] }),
        refused(new RegExp(`token_endpoint_auth_methods_supported ${method}`)));
    }
    assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: [] }), refused(/non-empty list/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: 'none' }), refused(/non-empty list/));
    const listed = clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: ['none'] });
    assert.deepEqual(listed.token_endpoint_auth_methods_supported, ['none']);
  });

  it('requires client_id to be the https URL of the document', () => {
    const { client_id: _omitted, ...noClientId } = DOC;
    assert.throws(() => clientIdMetadataDocument(noClientId), refused(/client_id is missing/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'spa' }), refused(/client_id is not a URL/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'http://app.example/client.json' }), refused(/not an https URL/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'https://app.example/client.json#x' }), refused(/fragment/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'https://me:pw@app.example/client.json' }),
      refused(/username or password/));
    const canonical = /is not written as the URL parser writes it/;
    for (const changed of [
      'https://app.example/a/../client.json', 'https://app.example/a/%2E%2e/client.json',
      'https://app.example/a\\..\\client.json', 'https://app.example/./client.json',
      'https://app.example/a/.\t./client.json', 'https://app.example/a/.\n./client.json',
      'https://app.example/a/.\r./client.json', ' https://app.example/client.json',
      'https://app.example/client.json ', 'HTTPS://app.example/client.json', 'https://App.example/client.json',
      'https://bücher.example/client.json',
    ]) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: changed }), refused(canonical), JSON.stringify(changed));
    }
    for (const bare of ['https://app.example', 'https://app.example/', 'https://app.example:443/']) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: bare }), refused(/no path other than \//));
    }
    for (const accepted of ['https://app.example:443/c', 'https://app.example:8443/c', 'https://xn--bcher-kva.example/c']) {
      assert.equal(clientIdMetadataDocument({ ...DOC, client_id: accepted }).client_id, accepted);
    }
    const longQuery = `https://app.example/client.json${'?'.repeat(100000)}`;
    assert.equal(clientIdMetadataDocument({ ...DOC, client_id: longQuery }).client_id, longQuery);
    assert.equal(clientIdMetadataDocument({ ...DOC, client_id: 'https://app.example/client.json?a=..' }).client_id,
      'https://app.example/client.json?a=..');
    assert.equal(clientIdMetadataDocument(DOC).client_id, DOCUMENT_URL);
  });

  it('builds a document from the client, and stores the list under the configuration name', () => {
    const plain = new OIDCClient({ issuer: 'https://idp.example', clientId: DOCUMENT_URL });
    assert.equal(Object.hasOwn(plain.clientIdMetadataDocument(), 'authorization_grant_profiles_supported'), false);
    assert.equal(Object.hasOwn(plain.config, 'authorizationGrantProfilesSupported'), false);
    assert.equal(plain.clientIdMetadataDocument().token_endpoint_auth_method, 'none');
    assert.equal(plain.clientIdMetadataDocument().client_id, DOCUMENT_URL);

    const client = new OIDCClient({
      issuer: 'https://idp.example',
      clientId: DOCUMENT_URL,
      redirectUri: 'https://app.example/callback',
      postLogoutRedirectUri: 'https://app.example/',
      scope: 'openid',
      authorization_grant_profiles_supported: [PROFILE],
    });
    assert.deepEqual(client.config.authorizationGrantProfilesSupported, [PROFILE]);
    assert.throws(() => client.clientIdMetadataDocument(), /token-exchange/);
    const document = client.clientIdMetadataDocument({ grant_types: GRANTS });
    assert.equal(document.client_id, DOCUMENT_URL);
    assert.deepEqual(document.redirect_uris, ['https://app.example/callback']);
    assert.deepEqual(document.post_logout_redirect_uris, ['https://app.example/']);
    assert.equal(document.scope, 'openid');
    assert.equal(document.token_endpoint_auth_method, 'none');
    assert.deepEqual(document.token_endpoint_auth_methods_supported, ['none']);
    assert.deepEqual(document.authorization_grant_profiles_supported, [PROFILE]);
    const replaced = client.clientIdMetadataDocument({ authorization_grant_profiles_supported: ['urn:example:other'] });
    assert.deepEqual(replaced.authorization_grant_profiles_supported, ['urn:example:other']);
  });

  it('refuses a client document when clientId is not an https URL, and fields that change client_id or the method', () => {
    const plain = new OIDCClient({ issuer: 'https://idp.example', clientId: 'spa' });
    assert.throws(() => plain.clientIdMetadataDocument(), refused(/client_id is not a URL/));
    const insecure = new OIDCClient({ issuer: 'https://idp.example', clientId: 'http://app.example/client.json' });
    assert.throws(() => insecure.clientIdMetadataDocument(), refused(/not an https URL/));
    const client = new OIDCClient({ issuer: 'https://idp.example', clientId: DOCUMENT_URL });
    assert.throws(() => client.clientIdMetadataDocument({ client_id: 'https://other.example/client.json' }), refused(/configured clientId/));
    for (const method of ['private_key_jwt', ...SECRET_METHODS]) {
      assert.throws(() => client.clientIdMetadataDocument({ token_endpoint_auth_method: method }), refused(/must be none/));
    }
    for (const listed of [['private_key_jwt', 'none'], ['private_key_jwt'], ['client_secret_post'], [], 'none']) {
      assert.throws(() => client.clientIdMetadataDocument({ token_endpoint_auth_methods_supported: listed }),
        refused(/must be \[none\]/));
    }
    assert.throws(() => client.clientIdMetadataDocument({ client_id: `${DOCUMENT_URL} ` }), refused(/configured clientId/));
    const bare = new OIDCClient({ issuer: 'https://idp.example', clientId: 'https://app.example/' });
    assert.throws(() => bare.clientIdMetadataDocument(), refused(/no path other than \//));
    const same = client.clientIdMetadataDocument({
      client_id: DOCUMENT_URL,
      token_endpoint_auth_method: 'none',
      token_endpoint_auth_methods_supported: ['none'],
    });
    assert.equal(same.token_endpoint_auth_method, 'none');
    assert.deepEqual(same.token_endpoint_auth_methods_supported, ['none']);
  });
});
