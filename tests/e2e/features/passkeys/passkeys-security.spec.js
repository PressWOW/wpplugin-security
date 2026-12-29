const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const { attachRuntimeGuards } = require( '../../helpers/runtime-guards' );
const {
	confirmPassword,
	credentialMeta,
	enrollFromProfile,
	mutateServerState,
	passwordLogin,
	pluginState,
	resetRateLimits,
	resetServerState,
} = require( './helpers' );
const { addVirtualAuthenticator, resignAssertion } = require( './webauthn' );

const decodeBase64Url = ( value ) =>
	Buffer.from( value.replace( /-/g, '+' ).replace( /_/g, '/' ), 'base64' );

const encodeBase64Url = ( value ) =>
	Buffer.from( value )
		.toString( 'base64' )
		.replace( /\+/g, '-' )
		.replace( /\//g, '_' )
		.replace( /=+$/u, '' );

async function enrollCredential( page, admin, label = 'Security test' ) {
	await passwordLogin( page );
	await admin.visitAdminPage( 'profile.php' );
	await confirmPassword( page );
	await enrollFromProfile( page, label );
	const meta = await credentialMeta( page );
	await page.context().clearCookies();
	await page.goto( '/wp-login.php?action=lostpassword' );
	return meta;
}

async function startAuthentication( page ) {
	return page.evaluate( async () => {
		const res = await fetch(
			'/wp-json/pwsec/v1/passkeys/authentication/start',
			{
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify( { remember: false, redirect: '' } ),
			}
		);
		return res.json();
	} );
}

async function startAssertion( page ) {
	const started = await startAuthentication( page );
	const assertion = await page.evaluate( async ( options ) => {
		const publicKey =
			globalThis.PublicKeyCredential.parseRequestOptionsFromJSON(
				options
			);
		const cred = await navigator.credentials.get( {
			publicKey,
			mediation: 'required',
		} );
		return cred.toJSON();
	}, started.options );
	return { token: started.token, response: assertion };
}

async function finishAssertion( page, body ) {
	return page.evaluate( async ( payload ) => {
		const res = await fetch(
			'/wp-json/pwsec/v1/passkeys/authentication/finish',
			{
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify( payload ),
			}
		);
		return { body: await res.json(), status: res.status };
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

test.describe( 'PressWOW passkey attack resistance', () => {
	let authenticator;
	let guards;

	test.beforeEach( async ( { page, requestUtils } ) => {
		await resetServerState( requestUtils );
		await page.context().clearCookies();
		guards = attachRuntimeGuards( page );
		authenticator = await addVirtualAuthenticator( page );
	} );

	test.afterEach( async () => {
		await authenticator?.remove();
		authenticator = null;
		guards?.assertClean();
		guards?.detach();
		guards = null;
	} );

	test( 'burns malformed ceremonies and rejects replay, expired, wrong-purpose, mismatched-token, and deleted-credential assertions', async ( {
		page,
		admin,
		requestUtils,
	} ) => {
		const meta = await enrollCredential( page, admin );
		await resetRateLimits( requestUtils );
		const baseline = ( await pluginState( requestUtils ) )
			.consumed_ceremonies;

		// Malformed finish burns the ceremony token.
		const assertion = await startAssertion( page );
		expect(
			(
				await finishAssertion( page, {
					token: assertion.token,
					response: {},
				} )
			).status
		).toBe( 400 );
		const burned = await finishAssertion( page, assertion );
		expect( burned.status ).toBe( 400 );
		expect( burned.body.code ).toBe( 'pwsec_authentication_failed' );

		// Successful assertion cannot be replayed.
		const valid = await startAssertion( page );
		expect( ( await finishAssertion( page, valid ) ).status ).toBe( 200 );
		const replay = await finishAssertion( page, valid );
		expect( replay.status ).toBe( 400 );
		expect( replay.body.code ).toBe( 'pwsec_authentication_failed' );

		// Expired, wrong-purpose, and mismatched-token ceremonies are rejected after consumption.
		const expired = await startAssertion( page );
		await mutateServerState( requestUtils, 'expire_ceremony', {
			token: expired.token,
		} );
		expect( ( await finishAssertion( page, expired ) ).status ).toBe( 400 );

		const wrongPurpose = await startAssertion( page );
		await mutateServerState( requestUtils, 'set_ceremony_purpose', {
			purpose: 'registration',
			token: wrongPurpose.token,
		} );
		expect( ( await finishAssertion( page, wrongPurpose ) ).status ).toBe(
			400
		);

		const mismatch = await startAssertion( page );
		const other = await startAuthentication( page );
		expect(
			(
				await finishAssertion( page, {
					token: other.token,
					response: mismatch.response,
				} )
			).status
		).toBe( 400 );
		expect(
			( await pluginState( requestUtils ) ).consumed_ceremonies
		).toBe( baseline + 5 );

		// Deleting credential mid-ceremony rejects assertion.
		const deletedTarget = await startAssertion( page );
		await mutateServerState( requestUtils, 'delete_credential', {
			record_id: meta.recordId,
			user_id: meta.userId,
		} );
		const deletedResult = await finishAssertion( page, deletedTarget );
		expect( deletedResult.status ).toBe( 400 );
		expect( deletedResult.body.code ).toBe( 'pwsec_authentication_failed' );
		expect( ( await pluginState( requestUtils ) ).credentials ).toBe( 0 );
	} );

	test( 'rejects bogus signatures, missing UP/UV, tampered/cross-origin assertions, oversized payloads, and preserves error equivalence', async ( {
		page,
		admin,
		requestUtils,
	} ) => {
		await enrollCredential( page, admin );
		await resetRateLimits( requestUtils );
		const [ credential ] = await authenticator.credentials();

		// CDP override bits: bogus signature, missing UP, missing UV.
		let bogusResult;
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
			const rejected = await finishAssertion(
				page,
				await startAssertion( page )
			);
			expect( rejected.status ).toBe( 400 );
			if ( override.isBogusSignature ) {
				bogusResult = rejected;
			}
		}
		await authenticator.session.send( 'WebAuthn.setResponseOverrideBits', {
			authenticatorId: authenticator.authenticatorId,
			isBadUP: false,
			isBadUV: false,
			isBogusSignature: false,
		} );

		// Unknown credential returns identical status + body as bogus signature (no user enumeration).
		const unknownAssertion = await startAssertion( page );
		const unknownId = encodeBase64Url(
			Buffer.from( 'unknown-credential-id' )
		);
		unknownAssertion.response.id = unknownId;
		unknownAssertion.response.rawId = unknownId;
		const unknownResult = await finishAssertion( page, unknownAssertion );
		expect( unknownResult ).toEqual( bogusResult );

		// Tampered origin, RP hash, user handle, ID, and cross-origin metadata.
		const mutations = [
			[
				true,
				( r ) => {
					const c = JSON.parse(
						decodeBase64Url( r.response.clientDataJSON ).toString(
							'utf8'
						)
					);
					c.origin = 'https://attacker.example';
					r.response.clientDataJSON = encodeBase64Url(
						JSON.stringify( c )
					);
				},
			],
			[
				true,
				( r ) => {
					const d = decodeBase64Url( r.response.authenticatorData );
					d[ 0 ] = 255 === d[ 0 ] ? 0 : d[ 0 ] + 1;
					r.response.authenticatorData = encodeBase64Url( d );
				},
			],
			[
				false,
				( r ) => {
					const h = decodeBase64Url( r.response.userHandle );
					h[ 0 ] = 255 === h[ 0 ] ? 0 : h[ 0 ] + 1;
					r.response.userHandle = encodeBase64Url( h );
				},
			],
			[
				false,
				( r ) => {
					r.id = encodeBase64Url(
						Buffer.from( 'different-credential-id' )
					);
				},
			],
			[
				true,
				( r ) => {
					const c = JSON.parse(
						decodeBase64Url( r.response.clientDataJSON ).toString(
							'utf8'
						)
					);
					c.crossOrigin = true;
					r.response.clientDataJSON = encodeBase64Url(
						JSON.stringify( c )
					);
				},
			],
			[
				true,
				( r ) => {
					const c = JSON.parse(
						decodeBase64Url( r.response.clientDataJSON ).toString(
							'utf8'
						)
					);
					c.crossOrigin = false;
					c.topOrigin = 'https://attacker.example';
					r.response.clientDataJSON = encodeBase64Url(
						JSON.stringify( c )
					);
				},
			],
		];

		for ( const [ shouldResign, mutate ] of mutations ) {
			await resetRateLimits( requestUtils );
			const assertion = await startAssertion( page );
			mutate( assertion.response );
			if ( shouldResign ) {
				resignAssertion( assertion.response, credential );
			}
			const rejected = await finishAssertion( page, assertion );
			expect( rejected.status ).toBe( 400 );
			expect( rejected.body.code ).toBe( 'pwsec_authentication_failed' );
		}

		// Oversized scalar burns ceremony; oversized body rejected with 400.
		await resetRateLimits( requestUtils );
		const scalarAssertion = await startAssertion( page );
		const oversizedScalar = structuredClone( scalarAssertion );
		oversizedScalar.response.clientExtensionResults = {
			vendor: { opaque: 'x'.repeat( 4097 ) },
		};
		expect(
			( await finishAssertion( page, oversizedScalar ) ).status
		).toBe( 400 );
		expect(
			( await finishAssertion( page, scalarAssertion ) ).status
		).toBe( 400 );

		const oversizedStatus = await page.evaluate( async () => {
			const res = await fetch(
				'/wp-json/pwsec/v1/passkeys/authentication/finish',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify( { value: 'x'.repeat( 70_000 ) } ),
				}
			);
			return res.status;
		} );
		expect( oversizedStatus ).toBe( 400 );
	} );

	test( 'rejects duplicate registration, counter regression, and concurrent assertion race', async ( {
		page,
		admin,
		browser,
		requestUtils,
	} ) => {
		// Duplicate registration using a cloned ceremony.
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		const registration = await page.evaluate( async () => {
			const nonce = document.querySelector( '[data-pwsec-passkeys]' )
				.dataset.restNonce;
			const startRes = await fetch(
				'/wp-json/pwsec/v1/passkeys/registration/start',
				{
					method: 'POST',
					credentials: 'same-origin',
					headers: {
						'Content-Type': 'application/json',
						'X-WP-Nonce': nonce,
					},
					body: JSON.stringify( { label: 'Duplicate test' } ),
				}
			);
			const started = await startRes.json();
			const publicKey =
				globalThis.PublicKeyCredential.parseCreationOptionsFromJSON(
					started.options
				);
			const cred = await navigator.credentials.create( { publicKey } );
			return { nonce, response: cred.toJSON(), token: started.token };
		} );
		const clonedReg = await mutateServerState(
			requestUtils,
			'clone_ceremony',
			{ token: registration.token }
		);
		const finishReg = ( token ) =>
			page.evaluate(
				async ( input ) => {
					const res = await fetch(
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
								response: input.response,
							} ),
						}
					);
					return { body: await res.json(), status: res.status };
				},
				{ ...registration, token }
			);

		expect( ( await finishReg( registration.token ) ).status ).toBe( 201 );
		const duplicate = await finishReg( clonedReg.token );
		expect( duplicate.status ).toBe( 400 );
		expect( duplicate.body.code ).toBe( 'pwsec_request_failed' );

		// Counter regression rejected on real virtual authenticator.
		await resetRateLimits( requestUtils );
		await page.context().clearCookies();
		await page.goto( '/wp-login.php?action=lostpassword' );
		let credential = ( await authenticator.credentials() )[ 0 ];
		await authenticator.replaceCredential( credential, 10 );
		expect(
			( await finishAssertion( page, await startAssertion( page ) ) )
				.status
		).toBe( 200 );
		expect( ( await pluginState( requestUtils ) ).signature_counter ).toBe(
			11
		);

		credential = ( await authenticator.credentials() )[ 0 ];
		await authenticator.replaceCredential( credential, 5 );
		const regression = await finishAssertion(
			page,
			await startAssertion( page )
		);
		expect( regression.status ).toBe( 400 );
		expect( ( await pluginState( requestUtils ) ).signature_counter ).toBe(
			11
		);

		// True parallel HTTP race: exactly one of two simultaneous assertions updates state.
		await authenticator.replaceCredential( credential, 12 );
		const baseline = ( await pluginState( requestUtils ) )
			.consumed_ceremonies;
		const assertion = await startAssertion( page );
		const clonedAuth = await mutateServerState(
			requestUtils,
			'clone_ceremony',
			{ token: assertion.token }
		);
		const results = await finishAssertionTwice(
			new URL( page.url() ).origin,
			browser,
			[
				assertion,
				{ token: clonedAuth.token, response: assertion.response },
			]
		);
		expect( results.map( ( r ) => r.status ).sort() ).toEqual( [
			200, 400,
		] );
		expect(
			( await pluginState( requestUtils ) ).consumed_ceremonies
		).toBe( baseline + 2 );
	} );

	test( 'enforces network and global rate limits and recovers at exact expiry boundary', async ( {
		page,
		requestUtils,
	} ) => {
		await page.goto( '/wp-login.php?action=lostpassword' );
		const startStatus = () =>
			page.evaluate( async () => {
				const res = await fetch(
					'/wp-json/pwsec/v1/passkeys/authentication/start',
					{
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: '{"remember":false,"redirect":""}',
					}
				);
				return res.status;
			} );

		for ( const [ bucket, expectedOk, call ] of [
			[ 'auth_start', 200, startStatus ],
			[
				'auth_finish',
				400,
				async () => ( await finishAssertion( page, {} ) ).status,
			],
		] ) {
			for ( const scope of [ 'network', 'global' ] ) {
				await mutateServerState( requestUtils, 'seed_rate_bucket', {
					bucket,
					scope,
				} );
				expect( await call() ).toBe( 429 );
				const boundary = await mutateServerState(
					requestUtils,
					'probe_rate_boundary',
					{ bucket, scope }
				);
				expect( boundary.boundary_allowed ).toBe( true );
				expect( await call() ).toBe( expectedOk );
			}
		}
	} );
} );
