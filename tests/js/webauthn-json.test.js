import vm from 'node:vm';
import {
	decodeBase64Url,
	encodeBase64Url,
	isWebAuthnAuthenticationAvailable,
	isWebAuthnRegistrationAvailable,
	parseCreationOptions,
	parseRequestOptions,
	requestJson,
	serializeCredential,
} from '../../features/passkeys/src/js/shared/webauthn';

describe( 'WebAuthn helpers', () => {
	test( 'parses creation and request options deterministically without browser JSON parsers', () => {
		const creation = parseCreationOptions( {
			challenge: 'AQI',
			rp: { id: 'example.test' },
			user: { id: 'AwQ', name: 'person' },
			excludeCredentials: [ { id: 'BQY', type: 'public-key' } ],
		} );
		const request = parseRequestOptions( {
			challenge: 'Bwg',
			allowCredentials: [ { id: 'CQo', type: 'public-key' } ],
		} );

		expect( Array.from( new Uint8Array( creation.challenge ) ) ).toEqual( [
			1, 2,
		] );
		expect( Array.from( new Uint8Array( creation.user.id ) ) ).toEqual( [
			3, 4,
		] );
		expect(
			Array.from( new Uint8Array( creation.excludeCredentials[ 0 ].id ) )
		).toEqual( [ 5, 6 ] );
		expect( creation.rp.id ).toBe( 'example.test' );
		expect( Array.from( new Uint8Array( request.challenge ) ) ).toEqual( [
			7, 8,
		] );
		expect(
			Array.from( new Uint8Array( request.allowCredentials[ 0 ].id ) )
		).toEqual( [ 9, 10 ] );
	} );

	test.each( [ '***', 'a', 'a=b', 'AB', '', 7 ] )(
		'rejects invalid base64url input %#',
		( value ) => {
			expect( () => decodeBase64Url( value ) ).toThrow(
				'Invalid base64url value.'
			);
		}
	);

	test( 'serializes typed-array subviews and normalizes empty userHandle to null', () => {
		const backing = new Uint8Array( [ 99, 1, 2, 99 ] );
		const subview = new Uint8Array( backing.buffer, 1, 2 );
		expect( encodeBase64Url( subview ) ).toBe( 'AQI' );

		const credential = {
			id: 'credential',
			rawId: subview,
			type: 'public-key',
			authenticatorAttachment: 'platform',
			response: {
				clientDataJSON: new Uint8Array( [ 3 ] ).buffer,
				authenticatorData: new Uint8Array( [ 4 ] ).buffer,
				signature: new Uint8Array( [ 5 ] ).buffer,
				userHandle: new ArrayBuffer( 0 ),
			},
			getClientExtensionResults: () => ( {} ),
		};

		expect( serializeCredential( credential ) ).toEqual( {
			id: 'credential',
			rawId: 'AQI',
			type: 'public-key',
			authenticatorAttachment: 'platform',
			response: {
				clientDataJSON: 'Aw',
				authenticatorData: 'BA',
				signature: 'BQ',
				userHandle: null,
			},
			clientExtensionResults: {},
		} );
	} );

	test( 'avoids proxied credential.toJSON() Illegal invocation failures like 1Password', () => {
		const throwingToJson = jest.fn( () => {
			throw new TypeError( 'Illegal invocation' );
		} );
		const credential = {
			id: 'onepassword-cred',
			rawId: new Uint8Array( [ 1, 2 ] ).buffer,
			type: 'public-key',
			authenticatorAttachment: 'platform',
			toJSON: throwingToJson,
			response: {
				clientDataJSON: new Uint8Array( [ 3 ] ).buffer,
				authenticatorData: new Uint8Array( [ 4 ] ).buffer,
				signature: new Uint8Array( [ 5 ] ).buffer,
				userHandle: new Uint8Array( [ 6, 7 ] ),
			},
			getClientExtensionResults() {
				throw new TypeError( 'Illegal invocation' );
			},
		};

		expect( serializeCredential( credential ) ).toEqual( {
			id: 'onepassword-cred',
			rawId: 'AQI',
			type: 'public-key',
			authenticatorAttachment: 'platform',
			response: {
				clientDataJSON: 'Aw',
				authenticatorData: 'BA',
				signature: 'BQ',
				userHandle: 'Bgc',
			},
			clientExtensionResults: {},
		} );
		expect( throwingToJson ).not.toHaveBeenCalled();
	} );

	test( 'serializes registration attestation fields and handles cross-realm ArrayBuffer instances', () => {
		const fakeCrossRealmBuffer = vm.runInNewContext(
			'new Uint8Array( [ 6 ] ).buffer'
		);
		expect( fakeCrossRealmBuffer instanceof ArrayBuffer ).toBe( false );
		expect( Object.prototype.toString.call( fakeCrossRealmBuffer ) ).toBe(
			'[object ArrayBuffer]'
		);

		const credential = {
			id: 'registration-credential',
			rawId: fakeCrossRealmBuffer,
			type: 'public-key',
			authenticatorAttachment: 'cross-platform',
			response: {
				clientDataJSON: new Uint8Array( [ 1 ] ).buffer,
				attestationObject: new Uint8Array( [ 2 ] ).buffer,
				getTransports: () => [ 'internal', 'hybrid' ],
				getPublicKeyAlgorithm: () => -7,
				getPublicKey: () => new Uint8Array( [ 3, 4 ] ).buffer,
				getAuthenticatorData: () => new Uint8Array( [ 5 ] ).buffer,
			},
			getClientExtensionResults: () => ( { credProps: { rk: true } } ),
		};

		expect( serializeCredential( credential ) ).toEqual( {
			id: 'registration-credential',
			rawId: 'Bg',
			type: 'public-key',
			authenticatorAttachment: 'cross-platform',
			response: {
				clientDataJSON: 'AQ',
				attestationObject: 'Ag',
				transports: [ 'internal', 'hybrid' ],
				publicKeyAlgorithm: -7,
				publicKey: 'AwQ',
				authenticatorData: 'BQ',
			},
			clientExtensionResults: { credProps: { rk: true } },
		} );
	} );

	test( 'rejects malformed credential buffers and non-object JSON responses', async () => {
		expect( () =>
			serializeCredential( {
				id: 'registration-credential',
				rawId: new Uint8Array( [ 1 ] ).buffer,
				type: 'public-key',
				response: {
					clientDataJSON: 'not-an-array-buffer',
					attestationObject: new Uint8Array( [ 2 ] ).buffer,
				},
			} )
		).toThrow( 'Invalid WebAuthn credential.' );

		const fetcher = jest.fn( () =>
			Promise.resolve( {
				ok: true,
				json: () => Promise.resolve( [] ),
			} )
		);
		await expect(
			requestJson( fetcher, 'https://example.test/route', { ok: true } )
		).rejects.toThrow( 'Passkey request failed.' );
	} );

	test( 'checks authentication and registration capabilities separately', () => {
		const credentialApi = {};
		const authenticationOnly = { get: jest.fn() };
		const registrationOnly = { create: jest.fn() };

		expect(
			isWebAuthnAuthenticationAvailable(
				authenticationOnly,
				credentialApi
			)
		).toBe( true );
		expect(
			isWebAuthnRegistrationAvailable( authenticationOnly, credentialApi )
		).toBe( false );
		expect(
			isWebAuthnAuthenticationAvailable( registrationOnly, credentialApi )
		).toBe( false );
		expect(
			isWebAuthnRegistrationAvailable( registrationOnly, credentialApi )
		).toBe( true );
	} );
} );
