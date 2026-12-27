import {
	initializeLogin,
	resolveSafeRedirect,
} from '../../features/passkeys/src/js/login';

function markup() {
	document.body.innerHTML = `
		<form id="loginform">
			<input id="user_login" autocomplete="username">
			<input id="user_pass" type="password">
			<input id="rememberme" type="checkbox">
			<input name="redirect_to" value="/wp-admin/profile.php">
			<div data-pwsec-passkey-login hidden>
				<button type="button" data-pwsec-passkey-submit>Sign in with passkey</button>
				<p data-pwsec-passkey-error hidden></p>
			</div>
		</form>`;
}

function response( body, ok = true ) {
	return Promise.resolve( {
		ok,
		json: () => Promise.resolve( body ),
	} );
}

function deferred() {
	let resolve;
	const promise = new Promise( ( settle ) => {
		resolve = settle;
	} );
	return { promise, resolve };
}

function mockCredential() {
	return {
		id: 'opaque',
		rawId: new Uint8Array( [ 1 ] ).buffer,
		type: 'public-key',
		authenticatorAttachment: 'platform',
		response: {
			clientDataJSON: new Uint8Array( [ 2 ] ).buffer,
			authenticatorData: new Uint8Array( [ 3 ] ).buffer,
			signature: new Uint8Array( [ 4 ] ).buffer,
			userHandle: new Uint8Array( [ 5 ] ).buffer,
		},
		getClientExtensionResults: () => ( {} ),
	};
}

function runtime( overrides = {} ) {
	return {
		document,
		location: {
			href: 'https://example.test/wp-login.php',
			origin: 'https://example.test',
			assign: jest.fn(),
		},
		fetch: jest
			.fn()
			.mockImplementationOnce( () =>
				response( {
					token: 'ceremony-token',
					options: { challenge: 'AQ' },
				} )
			)
			.mockImplementationOnce( () =>
				response( { redirect: '/wp-admin/profile.php' } )
			),
		credentials: {
			get: jest.fn( () => Promise.resolve( mockCredential() ) ),
		},
		credentialApi: {},
		...overrides,
	};
}

const config = {
	startUrl:
		'https://example.test/wp-json/pwsec/v1/passkeys/authentication/start',
	finishUrl:
		'https://example.test/wp-json/pwsec/v1/passkeys/authentication/finish',
	interimSuccessUrl:
		'https://example.test/wp-login.php?interim-login=1&pwsec-passkey-interim-success=1',
	loginError:
		'Passkey sign-in failed. Try again or use your WordPress password.',
};

function button() {
	return document.querySelector( '[data-pwsec-passkey-submit]' );
}

function errorEl() {
	return document.querySelector( '[data-pwsec-passkey-error]' );
}

function expectPasswordLoginAvailable() {
	expect( document.querySelector( '#user_login' ).disabled ).toBe( false );
	expect( document.querySelector( '#user_pass' ).disabled ).toBe( false );
	expect( document.querySelector( '#rememberme' ).checked ).toBe( false );
	expect( document.querySelector( '#user_login' ).autocomplete ).toBe(
		'username'
	);
}

afterEach( () => {
	document.body.textContent = '';
	jest.restoreAllMocks();
} );

describe( 'passkey login', () => {
	test( 'reveals controls on init and never starts WebAuthn automatically', async () => {
		markup();
		const localRuntime = runtime();
		const controller = initializeLogin( config, localRuntime );

		await Promise.resolve();

		expect( controller.start ).toEqual( expect.any( Function ) );
		expect( button().closest( '[data-pwsec-passkey-login]' ).hidden ).toBe(
			false
		);
		expect( errorEl().hidden ).toBe( true );
		expect( localRuntime.fetch ).not.toHaveBeenCalled();
		expect( localRuntime.credentials.get ).not.toHaveBeenCalled();
		expectPasswordLoginAvailable();
	} );

	test( 'sends JSON ceremony token and serialized response when clicked', async () => {
		markup();
		const localRuntime = runtime();
		const controller = initializeLogin( config, localRuntime );

		button().click();
		await controller.start();

		expect( localRuntime.credentials.get ).toHaveBeenCalledWith( {
			publicKey: { challenge: expect.any( ArrayBuffer ) },
			mediation: 'required',
		} );
		expect(
			JSON.parse( localRuntime.fetch.mock.calls[ 0 ][ 1 ].body )
		).toEqual( {
			remember: true,
			redirect: '/wp-admin/profile.php',
		} );
		expect(
			JSON.parse( localRuntime.fetch.mock.calls[ 1 ][ 1 ].body )
		).toEqual( {
			token: 'ceremony-token',
			response: {
				id: 'opaque',
				rawId: 'AQ',
				type: 'public-key',
				authenticatorAttachment: 'platform',
				response: {
					clientDataJSON: 'Ag',
					authenticatorData: 'Aw',
					signature: 'BA',
					userHandle: 'BQ',
				},
				clientExtensionResults: {},
			},
		} );
		expect( localRuntime.location.assign ).toHaveBeenCalledWith(
			'https://example.test/wp-admin/profile.php'
		);
		expect( button().disabled ).toBe( false );
		expect( errorEl().hidden ).toBe( true );
		expectPasswordLoginAvailable();
	} );

	test( 'suppresses duplicate clicks while an authentication ceremony is in flight', async () => {
		markup();
		const gate = deferred();
		const observed = deferred();
		const localRuntime = runtime( {
			credentials: {
				get: jest.fn( () => {
					observed.resolve();
					return gate.promise;
				} ),
			},
		} );
		const controller = initializeLogin( config, localRuntime );

		button().click();
		const first = controller.start();
		button().click();
		await observed.promise;

		expect( button().disabled ).toBe( true );
		expect( localRuntime.fetch ).toHaveBeenCalledTimes( 1 );
		expect( localRuntime.credentials.get ).toHaveBeenCalledTimes( 1 );
		gate.resolve( null );
		await first;
		expect( button().disabled ).toBe( false );
	} );

	test.each( [ 'AbortError', 'NotAllowedError' ] )(
		'stays silent on user prompt cancellation (%s) and allows retrying',
		async ( errorName ) => {
			markup();
			const localRuntime = runtime( {
				fetch: jest
					.fn()
					.mockImplementationOnce( () =>
						response( {
							token: 'first-token',
							options: { challenge: 'AQ' },
						} )
					)
					.mockImplementationOnce( () =>
						response( {
							token: 'second-token',
							options: { challenge: 'Ag' },
						} )
					)
					.mockImplementationOnce( () =>
						response( { redirect: '/wp-admin/' } )
					),
				credentials: {
					get: jest
						.fn()
						.mockRejectedValueOnce(
							Object.assign( new Error( 'Cancelled' ), {
								name: errorName,
							} )
						)
						.mockResolvedValueOnce( mockCredential() ),
				},
			} );
			const controller = initializeLogin( config, localRuntime );

			await controller.start();
			expect( errorEl().hidden ).toBe( true );
			expect( errorEl().textContent ).toBe( '' );

			await controller.start();
			expect( localRuntime.location.assign ).toHaveBeenCalledWith(
				'https://example.test/wp-admin/'
			);
		}
	);

	test( 'keeps all passkey UI hidden when WebAuthn is unsupported', async () => {
		markup();
		const localRuntime = runtime( { credentialApi: undefined } );
		const controller = initializeLogin( config, localRuntime );

		await controller.start();

		expect( button().closest( '[data-pwsec-passkey-login]' ).hidden ).toBe(
			true
		);
		expect( localRuntime.fetch ).not.toHaveBeenCalled();
		expectPasswordLoginAvailable();
	} );

	test( 'loads the WordPress-compatible completion page after interim authentication', async () => {
		markup();
		document
			.querySelector( '#loginform' )
			.insertAdjacentHTML(
				'beforeend',
				'<input name="interim-login" value="1"><input name="customize-login" value="1">'
			);
		const localRuntime = runtime();

		await initializeLogin( config, localRuntime ).start();

		expect( localRuntime.location.assign ).toHaveBeenCalledWith(
			'https://example.test/wp-login.php?interim-login=1&pwsec-passkey-interim-success=1&customize-login=1'
		);
	} );

	test.each( [
		[
			'a rejected start request',
			{ fetch: jest.fn( () => Promise.reject() ) },
		],
		[
			'a failed finish response',
			{
				fetch: jest
					.fn()
					.mockImplementationOnce( () =>
						response( {
							token: 't',
							options: { challenge: 'AQ' },
						} )
					)
					.mockImplementationOnce( () =>
						response(
							{ code: 'pwsec_authentication_failed' },
							false
						)
					),
			},
		],
		[
			'an unsafe redirect',
			{
				fetch: jest
					.fn()
					.mockImplementationOnce( () =>
						response( {
							token: 't',
							options: { challenge: 'AQ' },
						} )
					)
					.mockImplementationOnce( () =>
						response( { redirect: 'https://attacker.example/' } )
					),
			},
		],
	] )(
		'shows inline login error on %s and clears it on next click while keeping password login usable',
		async ( _label, overrides ) => {
			markup();
			const localRuntime = runtime( overrides );
			const controller = initializeLogin( config, localRuntime );

			await controller.start();

			expect( localRuntime.location.assign ).not.toHaveBeenCalled();
			expect( errorEl().hidden ).toBe( false );
			expect( errorEl().textContent ).toBe( config.loginError );
			expect( button().disabled ).toBe( false );
			expectPasswordLoginAvailable();

			const gate = deferred();
			localRuntime.fetch.mockImplementationOnce( () => gate.promise );
			const second = controller.start();
			expect( errorEl().hidden ).toBe( true );
			expect( errorEl().textContent ).toBe( '' );
			gate.resolve( response( {}, false ) );
			await second;
		}
	);

	test( 'does not initialize without the WordPress login form', async () => {
		markup();
		document.querySelector( '#loginform' ).removeAttribute( 'id' );
		const localRuntime = runtime();

		await initializeLogin( config, localRuntime ).start();

		expect( localRuntime.fetch ).not.toHaveBeenCalled();
		expect( button().closest( '[data-pwsec-passkey-login]' ).hidden ).toBe(
			true
		);
	} );
} );

describe( 'safe redirects', () => {
	test.each( [
		[ '/wp-admin/', 'https://example.test/wp-admin/' ],
		[
			'https://example.test/wp-admin/profile.php',
			'https://example.test/wp-admin/profile.php',
		],
	] )( 'accepts same-origin redirect %s', ( value, expected ) => {
		expect(
			resolveSafeRedirect( value, {
				href: 'https://example.test/wp-login.php',
				origin: 'https://example.test',
			} )
		).toBe( expected );
	} );

	test.each( [
		'https://attacker.example/',
		'//attacker.example/',
		'javascript:alert(1)',
		'',
	] )( 'rejects unsafe redirect %s', ( value ) => {
		expect(
			resolveSafeRedirect( value, {
				href: 'https://example.test/wp-login.php',
				origin: 'https://example.test',
			} )
		).toBeNull();
	} );
} );
