import {
	initializeProfile,
	resolveProfileRestRoot,
} from '../../features/passkeys/src/js/profile';

const flushPromises = () => new Promise( ( resolve ) => setTimeout( resolve ) );

const config = {
	restRoot: 'https://example.test/wp-json/pwsec/v1/passkeys/',
	genericError: 'The passkey request could not be completed.',
	confirmError: 'Identity confirmation failed.',
	addError: 'The passkey couldn’t be added.',
	renameError: 'The passkey name couldn’t be saved.',
	deleteError: 'The passkey couldn’t be deleted.',
	adminDeleteError:
		'The passkey couldn’t be deleted. Refresh the page and try again.',
	unsupported: 'Passkeys aren’t available in this browser.',
	unlabelled: 'Unlabelled passkey',
	labelAccessible: 'Passkey label for %s',
	renameAccessible: 'Rename %s',
	deleteAccessible: 'Delete %s',
	deleteConfirm: 'Delete this passkey?',
	waiting: 'Follow your browser’s passkey prompt.',
};

const response = ( body = {}, ok = true ) =>
	Promise.resolve( { ok, json: () => Promise.resolve( body ) } );

const fakeCredential = () => ( {
	toJSON: () => ( {
		id: 'never-added-to-a-route',
		rawId: 'AQ',
		type: 'public-key',
		response: {},
	} ),
} );

function lockedMarkup() {
	document.body.innerHTML = `
		<div data-pwsec-passkeys data-user-id="17" data-rest-nonce="nonce" data-owner="true">
			<div data-pwsec-status></div>
			<div data-pwsec-error></div>
			<input data-pwsec-current-password value="secret">
			<button data-pwsec-confirm-password>Confirm with password</button>
			<button data-pwsec-confirm-passkey>Confirm with a passkey</button>
			<table><tbody data-pwsec-credential-list>
				<tr data-pwsec-credential data-credential-id="42"><td>Laptop</td></tr>
			</tbody></table>
		</div>`;
}

function editableMarkup() {
	document.body.innerHTML = `
		<div data-pwsec-passkeys data-user-id="17" data-rest-nonce="nonce" data-owner="true">
			<div data-pwsec-status></div>
			<div data-pwsec-error></div>
			<input data-pwsec-new-label value="Phone">
			<button data-pwsec-add-passkey>Add passkey</button>
			<table><tbody data-pwsec-credential-list>
				<tr data-pwsec-credential data-credential-id="42">
					<td>
						<label data-pwsec-label-description>Passkey label for Laptop</label>
						<input data-pwsec-label value="Laptop">
					</td>
					<td><button data-pwsec-rename aria-label="Rename Laptop">Rename</button></td>
					<td><button data-pwsec-delete aria-label="Delete Laptop">Delete</button></td>
				</tr>
			</tbody></table>
		</div>`;
}

function runtime( overrides = {} ) {
	return {
		document,
		location: {
			href: 'https://example.test/wp-admin/profile.php',
			origin: 'https://example.test',
		},
		fetch: jest.fn( () => response( { message: 'Done.' } ) ),
		credentials: {
			create: jest.fn( () => Promise.resolve( fakeCredential() ) ),
			get: jest.fn( () => Promise.resolve( fakeCredential() ) ),
		},
		credentialApi: {
			parseCreationOptionsFromJSON: ( value ) => value,
			parseRequestOptionsFromJSON: ( value ) => value,
		},
		confirm: jest.fn( () => true ),
		reload: jest.fn(),
		...overrides,
	};
}

const ceremonyFetch = ( finishBody ) =>
	jest
		.fn()
		.mockImplementationOnce( () =>
			response( {
				token: 'token',
				options: { challenge: 'AQ', user: { id: 'Aw' } },
			} )
		)
		.mockImplementationOnce( () => response( finishBody ) );

const dispatchEnter = ( element ) =>
	element.dispatchEvent(
		new window.KeyboardEvent( 'keydown', {
			key: 'Enter',
			bubbles: true,
			cancelable: true,
		} )
	);

afterEach( () => {
	document.body.textContent = '';
	jest.restoreAllMocks();
} );

describe( 'passkey profile', () => {
	test.each( [
		[
			'https://example.test/wp-json/pwsec/v1/passkeys/',
			'https://example.test/wp-json/pwsec/v1/passkeys/',
		],
		[
			'https://example.test/?rest_route=/pwsec/v1/passkeys/',
			'https://example.test/?rest_route=/pwsec/v1/passkeys/',
		],
		[
			'https://example.test/?rest_route=/pwsec/v1/passkeys/&extra=1',
			null,
		],
		[ 'https://attacker.test/pwsec/v1/passkeys/', null ],
		[ 'https://example.test/wp-json/pwsec/v10/passkeys/', null ],
		[ 'javascript:alert(1)', null ],
	] )( 'validates REST root %s', ( restRoot, expected ) => {
		const loc = {
			href: 'https://example.test/wp-admin/profile.php',
			origin: 'https://example.test',
		};
		expect( resolveProfileRestRoot( restRoot, loc ) ).toBe( expected );
	} );

	test( 'rejects an unsafe REST root before registering handlers', () => {
		lockedMarkup();
		const localRuntime = runtime();
		const controller = initializeProfile(
			{ ...config, restRoot: 'https://attacker.test/pwsec/v1/passkeys/' },
			localRuntime
		);

		document.querySelector( '[data-pwsec-confirm-password]' ).click();

		expect( controller ).toEqual( {} );
		expect( localRuntime.fetch ).not.toHaveBeenCalled();
		expect(
			document.querySelector( '[data-pwsec-current-password]' ).value
		).toBe( 'secret' );
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.genericError );
	} );

	test.each( [
		[
			'https://example.test/wp-json/pwsec/v1/passkeys/',
			'https://example.test/wp-json/pwsec/v1/passkeys/recent-authentication/password',
		],
		[
			'https://example.test/?rest_route=/pwsec/v1/passkeys/',
			'https://example.test/?rest_route=/pwsec/v1/passkeys/recent-authentication/password',
		],
	] )(
		'confirms with password and REST nonce against %s',
		async ( restRoot, expected ) => {
			lockedMarkup();
			const localRuntime = runtime();
			const controller = initializeProfile(
				{ ...config, restRoot },
				localRuntime
			);
			const button = document.querySelector(
				'[data-pwsec-confirm-password]'
			);

			const promise = controller.confirmPassword( button );
			expect( button.disabled ).toBe( true );
			await promise;

			expect( localRuntime.fetch ).toHaveBeenCalledWith(
				expected,
				expect.objectContaining( {
					credentials: 'same-origin',
					headers: expect.objectContaining( {
						'X-WP-Nonce': 'nonce',
					} ),
					body: JSON.stringify( { password: 'secret' } ),
				} )
			);
			expect( button.disabled ).toBe( false );
			expect( localRuntime.reload ).toHaveBeenCalledTimes( 1 );
			expect(
				document.querySelector( '[data-pwsec-current-password]' ).value
			).toBe( '' );
		}
	);

	test( 'confirms recent authentication with a passkey', async () => {
		lockedMarkup();
		const localRuntime = runtime( {
			fetch: ceremonyFetch( { message: 'Authentication confirmed.' } ),
		} );
		const controller = initializeProfile( config, localRuntime );

		await controller.confirmPasskey(
			document.querySelector( '[data-pwsec-confirm-passkey]' )
		);

		expect( localRuntime.credentials.get ).toHaveBeenCalled();
		expect( localRuntime.fetch ).toHaveBeenLastCalledWith(
			'https://example.test/wp-json/pwsec/v1/passkeys/recent-authentication/passkey/finish',
			expect.objectContaining( {
				body: expect.stringContaining( '"token":"token"' ),
			} )
		);
		expect( localRuntime.reload ).toHaveBeenCalledTimes( 1 );
	} );

	test.each( [
		[ 'confirmPassword', '[data-pwsec-confirm-password]' ],
		[ 'confirmPasskey', '[data-pwsec-confirm-passkey]' ],
	] )(
		'failed %s leaves controls usable and writes error via textContent only',
		async ( method, selector ) => {
			lockedMarkup();
			const localRuntime = runtime( {
				fetch: jest.fn( () => response( {}, false ) ),
			} );
			const error = document.querySelector( '[data-pwsec-error]' );
			const innerHtmlSetter = jest.spyOn( error, 'innerHTML', 'set' );
			const controller = initializeProfile( config, localRuntime );

			await controller[ method ]( document.querySelector( selector ) );

			expect(
				[
					document.querySelector( '[data-pwsec-confirm-password]' ),
					document.querySelector( '[data-pwsec-confirm-passkey]' ),
				].every( ( el ) => ! el.disabled )
			).toBe( true );
			expect( localRuntime.reload ).not.toHaveBeenCalled();
			expect( error.textContent ).toBe( config.confirmError );
			expect( innerHtmlSetter ).not.toHaveBeenCalled();
		}
	);

	test( 'registers a passkey and prevents duplicate registration from repeated Enter and click', async () => {
		editableMarkup();
		let resolveStart;
		const localRuntime = runtime( {
			fetch: jest
				.fn()
				.mockImplementationOnce(
					() =>
						new Promise( ( resolve ) => {
							resolveStart = resolve;
						} )
				)
				.mockImplementationOnce( () =>
					response( { id: 42, message: 'Passkey added.' } )
				),
		} );
		initializeProfile( config, localRuntime );
		const label = document.querySelector( '[data-pwsec-new-label]' );
		const button = document.querySelector( '[data-pwsec-add-passkey]' );

		expect( dispatchEnter( label ) ).toBe( false );
		expect( dispatchEnter( label ) ).toBe( false );
		button.click();

		expect( button.disabled ).toBe( true );
		expect( localRuntime.fetch ).toHaveBeenCalledTimes( 1 );
		expect( localRuntime.fetch ).toHaveBeenNthCalledWith(
			1,
			'https://example.test/wp-json/pwsec/v1/passkeys/registration/start',
			expect.objectContaining( {
				body: JSON.stringify( { label: 'Phone' } ),
			} )
		);

		resolveStart( {
			ok: true,
			json: () =>
				Promise.resolve( {
					token: 'token',
					options: { challenge: 'AQ', user: { id: 'Aw' } },
				} ),
		} );
		await flushPromises();
		await flushPromises();

		expect( localRuntime.fetch ).toHaveBeenCalledTimes( 2 );
		expect( localRuntime.credentials.create ).toHaveBeenCalledTimes( 1 );
		expect( localRuntime.reload ).toHaveBeenCalledTimes( 1 );
	} );

	test( 'handles Enter in password field without submitting the profile form', async () => {
		lockedMarkup();
		const localRuntime = runtime();
		initializeProfile( config, localRuntime );

		expect(
			dispatchEnter(
				document.querySelector( '[data-pwsec-current-password]' )
			)
		).toBe( false );
		await flushPromises();

		expect( localRuntime.fetch ).toHaveBeenCalledWith(
			expect.stringContaining( 'recent-authentication/password' ),
			expect.any( Object )
		);
	} );

	test( 'renames by numeric record ID and updates accessible row labels including special replacement chars', async () => {
		editableMarkup();
		const localRuntime = runtime();
		const controller = initializeProfile( config, localRuntime );
		const row = document.querySelector( '[data-pwsec-credential]' );
		const input = row.querySelector( '[data-pwsec-label]' );
		const renameBtn = row.querySelector( '[data-pwsec-rename]' );
		const deleteBtn = row.querySelector( '[data-pwsec-delete]' );

		input.value = '  $& key  ';
		await controller.renameCredential( renameBtn, row );

		const [ url, options ] = localRuntime.fetch.mock.calls[ 0 ];
		expect( url ).toBe(
			'https://example.test/wp-json/pwsec/v1/passkeys/credentials/17/42/rename'
		);
		expect( url ).not.toContain( 'never-added-to-a-route' );
		expect( options.body ).toBe( JSON.stringify( { label: '$& key' } ) );
		expect( input.value ).toBe( '$& key' );
		expect(
			row.querySelector( '[data-pwsec-label-description]' ).textContent
		).toBe( 'Passkey label for $& key' );
		expect( renameBtn.getAttribute( 'aria-label' ) ).toBe(
			'Rename $& key'
		);
		expect( deleteBtn.getAttribute( 'aria-label' ) ).toBe(
			'Delete $& key'
		);

		input.value = '   ';
		await controller.renameCredential( renameBtn, row );
		expect( input.value ).toBe( '' );
		expect( renameBtn.getAttribute( 'aria-label' ) ).toBe(
			'Rename Unlabelled passkey'
		);
		expect( deleteBtn.getAttribute( 'aria-label' ) ).toBe(
			'Delete Unlabelled passkey'
		);
	} );

	test( 'deletes only after confirmation and shows administrator guidance on non-owner failure', async () => {
		editableMarkup();
		const cancelled = runtime( { confirm: jest.fn( () => false ) } );
		const row = document.querySelector( '[data-pwsec-credential]' );
		const btn = row.querySelector( '[data-pwsec-delete]' );
		await initializeProfile( config, cancelled ).deleteCredential(
			btn,
			row
		);
		expect( cancelled.fetch ).not.toHaveBeenCalled();

		const accepted = runtime();
		await initializeProfile( config, accepted ).deleteCredential(
			btn,
			row
		);
		expect( accepted.fetch ).toHaveBeenCalledWith(
			'https://example.test/wp-json/pwsec/v1/passkeys/credentials/17/42/delete',
			expect.objectContaining( { body: '{}' } )
		);
		expect( accepted.reload ).toHaveBeenCalled();

		document.querySelector( '[data-pwsec-passkeys]' ).dataset.owner =
			'false';
		const failedAdmin = runtime( {
			fetch: jest.fn( () => response( {}, false ) ),
		} );
		await initializeProfile( config, failedAdmin ).deleteCredential(
			btn,
			row
		);
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.adminDeleteError );
		expect( failedAdmin.reload ).not.toHaveBeenCalled();
		expect( btn.disabled ).toBe( false );
	} );

	test.each( [
		[
			'missing WebAuthn',
			lockedMarkup,
			{ credentials: undefined, credentialApi: undefined },
			'confirmPasskey',
			'[data-pwsec-confirm-passkey]',
		],
		[
			'registration without create()',
			editableMarkup,
			{ credentials: { get: jest.fn() } },
			'addPasskey',
			'[data-pwsec-add-passkey]',
		],
		[
			'authentication without get()',
			lockedMarkup,
			{ credentials: { create: jest.fn() } },
			'confirmPasskey',
			'[data-pwsec-confirm-passkey]',
		],
	] )(
		'reports unsupported browser for %s without calling fetch',
		async ( _label, setup, overrides, method, selector ) => {
			setup();
			const localRuntime = runtime( overrides );
			await initializeProfile( config, localRuntime )[ method ](
				document.querySelector( selector )
			);

			expect(
				document.querySelector( '[data-pwsec-error]' ).textContent
			).toBe( config.unsupported );
			expect( localRuntime.fetch ).not.toHaveBeenCalled();
			expect( localRuntime.reload ).not.toHaveBeenCalled();
		}
	);
} );
