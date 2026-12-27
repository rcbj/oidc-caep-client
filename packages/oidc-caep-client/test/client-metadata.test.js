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
    const document = clientIdMetadataDocument({ token_endpoint_auth_method: 'none' });
    assert.equal(document.token_endpoint_auth_method, 'none');
    assert.throws(() => clientIdMetadataDocument({ client_secret: 'secret' }), /client secret/);
    assert.throws(() => clientIdMetadataDocument({ token_endpoint_auth_method: 'client_secret_basic' }), /client_secret_basic/);
    assert.throws(() => clientIdMetadataDocument({ client_secret_expires_at: 0 }), /client secret/);
  });

  it('builds a document from the client, and stores the list under the configuration name', () => {
    const plain = new OIDCClient({ issuer: 'https://idp.example', clientId: 'spa' });
    assert.equal(Object.hasOwn(plain.clientIdMetadataDocument(), 'authorization_grant_profiles_supported'), false);
    assert.equal(Object.hasOwn(plain.config, 'authorizationGrantProfilesSupported'), false);
    assert.equal(plain.clientIdMetadataDocument().token_endpoint_auth_method, 'none');
    assert.equal(Object.hasOwn(plain.clientIdMetadataDocument(), 'client_id'), false);

    const client = new OIDCClient({
      issuer: 'https://idp.example',
      clientId: 'https://app.example/client.json',
      redirectUri: 'https://app.example/callback',
      postLogoutRedirectUri: 'https://app.example/',
      scope: 'openid',
      authorization_grant_profiles_supported: [PROFILE],
    });
    assert.deepEqual(client.config.authorizationGrantProfilesSupported, [PROFILE]);
    assert.throws(() => client.clientIdMetadataDocument(), /token-exchange/);
    const document = client.clientIdMetadataDocument({ grant_types: GRANTS });
    assert.equal(document.client_id, 'https://app.example/client.json');
    assert.deepEqual(document.redirect_uris, ['https://app.example/callback']);
    assert.deepEqual(document.post_logout_redirect_uris, ['https://app.example/']);
    assert.equal(document.scope, 'openid');
    assert.equal(document.token_endpoint_auth_method, 'none');
    assert.deepEqual(document.authorization_grant_profiles_supported, [PROFILE]);
    const replaced = client.clientIdMetadataDocument({ authorization_grant_profiles_supported: ['urn:example:other'] });
    assert.deepEqual(replaced.authorization_grant_profiles_supported, ['urn:example:other']);
  });
});
