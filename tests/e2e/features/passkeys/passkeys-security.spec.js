const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const {
	adminAccess,
	confirmPassword,
	enrollFromProfile,
	mutateServerState,
	passwordLogin,
	resetServerState,
	runWpCli,
	stateWithAdminAccess,
} = require( './helpers' );
const { addVirtualAuthenticator, resignAssertion } = require( './webauthn' );

test.describe.configure( { mode: 'serial' } );

async function enrollCredential( page, admin, label = 'Security test' ) {
	await passwordLogin( page );
	await admin.visitAdminPage( 'profile.php' );
	await confirmPassword( page );
	await enrollFromProfile( page, label );
	const access = await adminAccess( page );
	await page.context().clearCookies();
	await page.goto( '/wp-login.php?action=lostpassword' );
	return access;
}

async function startAuthentication( page ) {
	return page.evaluate( async () => {
		const response = await fetch(
			'/wp-json/pwsec/v1/passkeys/authentication/start',
			{
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify( { remember: false, redirect: '' } ),
			}
		);
		return response.json();
	} );
}

async function startAssertion( page ) {
	const started = await startAuthentication( page );
	const assertion = await page.evaluate( async ( options ) => {
		const publicKey =
			globalThis.PublicKeyCredential.parseRequestOptionsFromJSON(
				options
			);
		const credential = await navigator.credentials.get( {
			publicKey,
			mediation: 'required',
		} );
		return credential.toJSON();
	}, started.options );
	return {
		token: started.token,
		response: assertion,
	};
}

async function finishAssertion( page, body ) {
	return page.evaluate( async ( payload ) => {
		const response = await fetch(
			'/wp-json/pwsec/v1/passkeys/authentication/finish',
			{
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify( payload ),
			}
		);
		return {
			body: await response.json(),
			status: response.status,
		};
	}, body );
}

async function finishAssertionTwice( baseURL, browser, payloads ) {
	const contexts = await Promise.all(
		payloads.map( () => browser.newContext( { baseURL } ) )
	);
	try {
		const pages = await Promise.all(
			contexts.map( ( context ) => context.newPage() )
		);
		await Promise.all(
			pages.map( ( candidate ) =>
				candidate.goto( '/wp-login.php?action=lostpassword' )
			)
		);
		return await Promise.all(
			pages.map( ( candidate, index ) =>
				finishAssertion( candidate, payloads[ index ] )
			)
		);
	} finally {
		await Promise.all( contexts.map( ( context ) => context.close() ) );
	}
}

async function startRegistration( page, label = 'Duplicate test' ) {
	return page.evaluate( async ( credentialLabel ) => {
		const root = document.querySelector( '[data-pwsec-passkeys]' );
		const nonce = root.dataset.restNonce;
		const response = await fetch(
			'/wp-json/pwsec/v1/passkeys/registration/start',
			{
				method: 'POST',
				credentials: 'same-origin',
				headers: {
					'Content-Type': 'application/json',
					'X-WP-Nonce': nonce,
				},
				body: JSON.stringify( { label: credentialLabel } ),
			}
		);
		const started = await response.json();
		const publicKey =
			globalThis.PublicKeyCredential.parseCreationOptionsFromJSON(
				started.options
			);
		const credential = await navigator.credentials.create( { publicKey } );
		return {
			nonce,
			response: credential.toJSON(),
			status: response.status,
			token: started.token,
		};
	}, label );
}

async function finishRegistration( page, registration, token ) {
	return page.evaluate(
		async ( input ) => {
			const response = await fetch(
				'/wp-json/pwsec/v1/passkeys/registration/finish',
				{
					method: 'POST',
					credentials: 'same-origin',
					headers: {
						'Content-Type': 'application/json',
						'X-WP-Nonce': input.nonce,
					},
					body: JSON.stringify( {
						token: input.token,
						response: input.credential,
					} ),
				}
			);
			return {
				body: await response.json(),
				status: response.status,
			};
		},
		{
			credential: registration.response,
			nonce: registration.nonce,
			token,
		}
	);
}

function decodeBase64Url( value ) {
	return Buffer.from(
		value.replace( /-/g, '+' ).replace( /_/g, '/' ),
		'base64'
	);
}

function encodeBase64Url( value ) {
	return Buffer.from( value )
		.toString( 'base64' )
		.replace( /\+/g, '-' )
		.replace( /\//g, '_' )
		.replace( /=+$/u, '' );
}

test.describe( 'PressWOW passkey attack resistance', () => {
	let authenticator;

	test.beforeAll( () => {
		runWpCli( [ 'plugin', 'activate', 'presswow-security' ] );
	} );

	test.beforeEach( async ( { page } ) => {
		resetServerState();
		await page.context().clearCookies();
		authenticator = await addVirtualAuthenticator( page );
	} );

	test.afterEach( async () => {
		await authenticator?.remove();
		authenticator = null;
	} );

	test( 'burns malformed ceremonies and rejects a successful assertion replay', async ( {
		page,
		admin,
	} ) => {
		const access = await enrollCredential( page, admin );
		const baseline = ( await stateWithAdminAccess( page, access ) )
			.consumed_ceremonies;

		const assertion = await startAssertion( page );
		const malformed = await finishAssertion( page, {
			token: assertion.token,
			response: {},
		} );
		expect( malformed.status ).toBe( 400 );
		expect(
			( await stateWithAdminAccess( page, access ) ).consumed_ceremonies
		).toBe( baseline + 1 );
		const burned = await finishAssertion( page, assertion );
		expect( burned.status ).toBe( 400 );
		expect( burned.body.code ).toBe( 'pwsec_authentication_failed' );
		expect(
			( await stateWithAdminAccess( page, access ) ).consumed_ceremonies
		).toBe( baseline + 1 );

		const valid = await startAssertion( page );
		const success = await finishAssertion( page, valid );
		expect( success.status ).toBe( 200 );
		expect(
			( await stateWithAdminAccess( page, access ) ).consumed_ceremonies
		).toBe( baseline + 2 );
		const replay = await finishAssertion( page, valid );
		expect( replay.status ).toBe( 400 );
		expect( replay.body.code ).toBe( 'pwsec_authentication_failed' );
		expect(
			( await stateWithAdminAccess( page, access ) ).consumed_ceremonies
		).toBe( baseline + 2 );
	} );

	test( 'rejects bogus signatures, missing presence, and missing verification', async ( {
		page,
		admin,
	} ) => {
		await enrollCredential( page, admin );

		for ( const override of [
			{ isBogusSignature: true, isBadUP: false, isBadUV: false },
			{ isBogusSignature: false, isBadUP: true, isBadUV: false },
			{ isBogusSignature: false, isBadUP: false, isBadUV: true },
		] ) {
			await authenticator.session.send(
				'WebAuthn.setResponseOverrideBits',
				{
					authenticatorId: authenticator.authenticatorId,
					...override,
				}
			);
			const assertion = await startAssertion( page );
			const rejected = await finishAssertion( page, assertion );
			expect( rejected.status ).toBe( 400 );
		}

		await authenticator.session.send( 'WebAuthn.setResponseOverrideBits', {
			authenticatorId: authenticator.authenticatorId,
			isBadUP: false,
			isBadUV: false,
			isBogusSignature: false,
		} );
	} );

	test( 'rejects altered origin, RP data, user handle, and mismatched IDs', async ( {
		page,
		admin,
	} ) => {
		await enrollCredential( page, admin );
		const [ credential ] = await authenticator.credentials();

		const mutations = [
			( assertionResponse ) => {
				const client = JSON.parse(
					decodeBase64Url(
						assertionResponse.response.clientDataJSON
					).toString( 'utf8' )
				);
				client.origin = 'https://attacker.example';
				assertionResponse.response.clientDataJSON = encodeBase64Url(
					JSON.stringify( client )
				);
			},
			( assertionResponse ) => {
				const data = decodeBase64Url(
					assertionResponse.response.authenticatorData
				);
				data[ 0 ] = 255 === data[ 0 ] ? 0 : data[ 0 ] + 1;
				assertionResponse.response.authenticatorData =
					encodeBase64Url( data );
			},
			( assertionResponse ) => {
				const handle = decodeBase64Url(
					assertionResponse.response.userHandle
				);
				handle[ 0 ] = 255 === handle[ 0 ] ? 0 : handle[ 0 ] + 1;
				assertionResponse.response.userHandle =
					encodeBase64Url( handle );
			},
			( assertionResponse ) => {
				assertionResponse.id = encodeBase64Url(
					Buffer.from( 'different-credential-id' )
				);
			},
		];

		for ( const [ index, mutate ] of mutations.entries() ) {
			const assertion = await startAssertion( page );
			mutate( assertion.response );
			if ( index < 2 ) {
				resignAssertion( assertion.response, credential );
			}
			const rejected = await finishAssertion( page, assertion );
			expect( rejected.status ).toBe( 400 );
			expect( rejected.body.code ).toBe( 'pwsec_authentication_failed' );
		}
	} );

	test( 'rejects cross-origin metadata and oversized request bodies', async ( {
		page,
		admin,
	} ) => {
		await enrollCredential( page, admin );
		const [ credential ] = await authenticator.credentials();

		for ( const metadata of [
			{ crossOrigin: true },
			{ crossOrigin: false, topOrigin: 'https://attacker.example' },
		] ) {
			const assertion = await startAssertion( page );
			const client = JSON.parse(
				decodeBase64Url(
					assertion.response.response.clientDataJSON
				).toString( 'utf8' )
			);
			Object.assign( client, metadata );
			assertion.response.response.clientDataJSON = encodeBase64Url(
				JSON.stringify( client )
			);
			resignAssertion( assertion.response, credential );
			expect( ( await finishAssertion( page, assertion ) ).status ).toBe(
				400
			);
		}

		const scalarAssertion = await startAssertion( page );
		const oversizedScalar = structuredClone( scalarAssertion );
		oversizedScalar.response.clientExtensionResults = {
			vendor: { opaque: 'x'.repeat( 4097 ) },
		};
		expect(
			Buffer.byteLength( JSON.stringify( oversizedScalar ), 'utf8' )
		).toBeLessThan( 65_536 );
		const scalarRejected = await finishAssertion( page, oversizedScalar );
		expect( scalarRejected.status ).toBe( 400 );
		expect(
			( await finishAssertion( page, scalarAssertion ) ).status
		).toBe( 400 );

		const oversized = await page.evaluate( async () => {
			const response = await fetch(
				'/wp-json/pwsec/v1/passkeys/authentication/finish',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify( { value: 'x'.repeat( 70_000 ) } ),
				}
			);
			return response.status;
		} );
		expect( oversized ).toBe( 400 );
	} );

	test( 'rejects expired, wrong-purpose, and mismatched-token ceremonies after consuming them', async ( {
		page,
		admin,
	} ) => {
		const access = await enrollCredential( page, admin );
		const baseline = ( await stateWithAdminAccess( page, access ) )
			.consumed_ceremonies;

		const expiredAssertion = await startAssertion( page );
		await mutateServerState( page, access, 'expire_ceremony', {
			token: expiredAssertion.token,
		} );
		const expiredRejected = await finishAssertion( page, expiredAssertion );
		expect( expiredRejected.status ).toBe( 400 );
		expect( expiredRejected.body.code ).toBe(
			'pwsec_authentication_failed'
		);

		const purposeAssertion = await startAssertion( page );
		await mutateServerState( page, access, 'set_ceremony_purpose', {
			purpose: 'registration',
			token: purposeAssertion.token,
		} );
		const purposeRejected = await finishAssertion( page, purposeAssertion );
		expect( purposeRejected.status ).toBe( 400 );
		expect( purposeRejected.body.code ).toBe(
			'pwsec_authentication_failed'
		);

		const challengeAssertion = await startAssertion( page );
		const otherStarted = await startAuthentication( page );
		const mismatchedRejected = await finishAssertion( page, {
			token: otherStarted.token,
			response: challengeAssertion.response,
		} );
		expect( mismatchedRejected.status ).toBe( 400 );
		expect( mismatchedRejected.body.code ).toBe(
			'pwsec_authentication_failed'
		);

		const state = await stateWithAdminAccess( page, access );
		expect( state.consumed_ceremonies ).toBe( baseline + 3 );
	} );

	test( 'returns equivalent failures for an unknown credential and a bogus signature', async ( {
		page,
		admin,
	} ) => {
		await enrollCredential( page, admin );

		await authenticator.session.send( 'WebAuthn.setResponseOverrideBits', {
			authenticatorId: authenticator.authenticatorId,
			isBadUP: false,
			isBadUV: false,
			isBogusSignature: true,
		} );
		const bogus = await finishAssertion(
			page,
			await startAssertion( page )
		);
		await authenticator.session.send( 'WebAuthn.setResponseOverrideBits', {
			authenticatorId: authenticator.authenticatorId,
			isBadUP: false,
			isBadUV: false,
			isBogusSignature: false,
		} );

		const unknownAssertion = await startAssertion( page );
		const unknownId = encodeBase64Url(
			Buffer.from( 'unknown-credential-id' )
		);
		unknownAssertion.response.id = unknownId;
		unknownAssertion.response.rawId = unknownId;
		const unknown = await finishAssertion( page, unknownAssertion );
		expect( {
			body: unknown.body,
			status: unknown.status,
		} ).toEqual( {
			body: bogus.body,
			status: bogus.status,
		} );
	} );

	test( 'rejects a valid assertion after its server credential is deleted', async ( {
		page,
		admin,
	} ) => {
		const access = await enrollCredential( page, admin );
		const assertion = await startAssertion( page );
		await mutateServerState( page, access, 'delete_credential', {
			record_id: access.recordId,
			user_id: access.userId,
		} );
		const rejected = await finishAssertion( page, assertion );
		expect( rejected.status ).toBe( 400 );
		expect( rejected.body.code ).toBe( 'pwsec_authentication_failed' );
		expect(
			( await stateWithAdminAccess( page, access ) ).credentials
		).toBe( 0 );
	} );

	test( 'rejects duplicate registration after full attestation validation', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		const registration = await startRegistration( page );
		expect( registration.status ).toBe( 200 );
		const access = await adminAccess( page );
		const cloned = await mutateServerState(
			page,
			access,
			'clone_ceremony',
			{
				token: registration.token,
			}
		);
		expect(
			(
				await finishRegistration(
					page,
					registration,
					registration.token
				)
			).status
		).toBe( 201 );
		const duplicate = await finishRegistration(
			page,
			registration,
			cloned.token
		);
		expect( duplicate.status ).toBe( 400 );
		expect( duplicate.body.code ).toBe( 'pwsec_request_failed' );
	} );

	test( 'rejects a decreasing nonzero signature counter', async ( {
		page,
		admin,
	} ) => {
		const access = await enrollCredential( page, admin );
		let credential = ( await authenticator.credentials() )[ 0 ];
		await authenticator.replaceCredential( credential, 10 );
		expect(
			( await finishAssertion( page, await startAssertion( page ) ) )
				.status
		).toBe( 200 );
		expect(
			( await stateWithAdminAccess( page, access ) ).signature_counter
		).toBe( 11 );

		credential = ( await authenticator.credentials() )[ 0 ];
		await authenticator.replaceCredential( credential, 5 );
		const regression = await finishAssertion(
			page,
			await startAssertion( page )
		);
		expect( regression.status ).toBe( 400 );
		expect( regression.body.code ).toBe( 'pwsec_authentication_failed' );
		expect(
			( await stateWithAdminAccess( page, access ) ).signature_counter
		).toBe( 11 );
	} );

	test( 'allows exactly one of two parallel verifications to update credential state', async ( {
		page,
		admin,
		browser,
	} ) => {
		const access = await enrollCredential( page, admin );
		const baseline = ( await stateWithAdminAccess( page, access ) )
			.consumed_ceremonies;
		const assertion = await startAssertion( page );
		const cloned = await mutateServerState(
			page,
			access,
			'clone_ceremony',
			{
				token: assertion.token,
			}
		);
		const results = await finishAssertionTwice(
			new URL( page.url() ).origin,
			browser,
			[
				assertion,
				{
					token: cloned.token,
					response: assertion.response,
				},
			]
		);
		expect( results.map( ( result ) => result.status ).sort() ).toEqual( [
			200, 400,
		] );
		expect(
			( await stateWithAdminAccess( page, access ) ).consumed_ceremonies
		).toBe( baseline + 2 );
	} );

	test( 'enforces network and global rate limits and recovers at the exact expiry boundary', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		const access = await adminAccess( page );
		await page.context().clearCookies();
		await page.goto( '/wp-login.php?action=lostpassword' );
		const startStatus = () =>
			page.evaluate( async () => {
				const response = await fetch(
					'/wp-json/pwsec/v1/passkeys/authentication/start',
					{
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: '{"remember":false,"redirect":""}',
					}
				);
				return response.status;
			} );

		await mutateServerState( page, access, 'seed_rate_bucket', {
			bucket: 'auth_start',
			scope: 'network',
		} );
		expect( await startStatus() ).toBe( 429 );
		const networkStartBoundary = await mutateServerState(
			page,
			access,
			'probe_rate_boundary',
			{
				bucket: 'auth_start',
				scope: 'network',
			}
		);
		expect( networkStartBoundary.boundary_allowed ).toBe( true );
		expect( await startStatus() ).toBe( 200 );

		await mutateServerState( page, access, 'seed_rate_bucket', {
			bucket: 'auth_start',
			scope: 'global',
		} );
		expect( await startStatus() ).toBe( 429 );
		const globalStartBoundary = await mutateServerState(
			page,
			access,
			'probe_rate_boundary',
			{
				bucket: 'auth_start',
				scope: 'global',
			}
		);
		expect( globalStartBoundary.boundary_allowed ).toBe( true );
		expect( await startStatus() ).toBe( 200 );

		await mutateServerState( page, access, 'seed_rate_bucket', {
			bucket: 'auth_finish',
			scope: 'network',
		} );
		expect( ( await finishAssertion( page, {} ) ).status ).toBe( 429 );
		const networkFinishBoundary = await mutateServerState(
			page,
			access,
			'probe_rate_boundary',
			{
				bucket: 'auth_finish',
				scope: 'network',
			}
		);
		expect( networkFinishBoundary.boundary_allowed ).toBe( true );
		expect( ( await finishAssertion( page, {} ) ).status ).toBe( 400 );

		await mutateServerState( page, access, 'seed_rate_bucket', {
			bucket: 'auth_finish',
			scope: 'global',
		} );
		expect( ( await finishAssertion( page, {} ) ).status ).toBe( 429 );
		const globalFinishBoundary = await mutateServerState(
			page,
			access,
			'probe_rate_boundary',
			{
				bucket: 'auth_finish',
				scope: 'global',
			}
		);
		expect( globalFinishBoundary.boundary_allowed ).toBe( true );
		expect( ( await finishAssertion( page, {} ) ).status ).toBe( 400 );
	} );
} );
