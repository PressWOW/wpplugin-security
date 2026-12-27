import {
	initializeProfile,
	resolveProfileRestRoot,
} from '../../features/passkeys/src/js/profile';

const flushPromises = () => new Promise( ( resolve ) => setTimeout( resolve ) );

function lockedMarkup() {
	document.body.innerHTML = `
		<div
			data-pwsec-passkeys
			data-user-id="17"
			data-rest-nonce="nonce"
			data-owner="true"
		>
			<div data-pwsec-status></div>
			<div data-pwsec-error></div>
			<input data-pwsec-current-password value="secret">
			<button data-pwsec-confirm-password>Confirm with password</button>
			<button data-pwsec-confirm-passkey>Confirm with a passkey</button>
			<table><tbody data-pwsec-credential-list>
				<tr data-pwsec-credential data-credential-id="42">
					<td>Laptop</td>
				</tr>
			</tbody></table>
		</div>`;
}

function editableMarkup() {
	document.body.innerHTML = `
		<div
			data-pwsec-passkeys
			data-user-id="17"
			data-rest-nonce="nonce"
			data-owner="true"
		>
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

function confirmationControls() {
	return [
		document.querySelector( '[data-pwsec-confirm-password]' ),
		document.querySelector( '[data-pwsec-confirm-passkey]' ),
	];
}

function response( body = {}, ok = true ) {
	return Promise.resolve( {
		ok,
		json: () => Promise.resolve( body ),
	} );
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
			create: jest.fn( () =>
				Promise.resolve( {
					toJSON: () => ( {
						id: 'never-added-to-a-route',
						rawId: 'AQ',
						type: 'public-key',
						response: {},
					} ),
				} )
			),
			get: jest.fn( () =>
				Promise.resolve( {
					toJSON: () => ( {
						id: 'never-added-to-a-route',
						rawId: 'AQ',
						type: 'public-key',
						response: {},
					} ),
				} )
			),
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

afterEach( () => {
	document.body.textContent = '';
	jest.restoreAllMocks();
} );

describe( 'passkey profile', () => {
	test.each( [
		'https://attacker.test/pwsec/v1/passkeys/',
		'javascript:alert(1)',
		'https://example.test/wp-json/pwsec/v10/passkeys/',
	] )(
		'rejects an unsafe REST root before registering handlers: %s',
		( restRoot ) => {
			lockedMarkup();
			const localRuntime = runtime();
			const controller = initializeProfile(
				{ ...config, restRoot },
				localRuntime
			);
			const button = document.querySelector(
				'[data-pwsec-confirm-password]'
			);

			button.click();

			expect( controller ).toEqual( {} );
			expect( localRuntime.fetch ).not.toHaveBeenCalled();
			expect(
				document.querySelector( '[data-pwsec-current-password]' ).value
			).toBe( 'secret' );
			expect(
				document.querySelector( '[data-pwsec-error]' ).textContent
			).toBe( config.genericError );
		}
	);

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
		'accepts a valid same-origin REST root: %s',
		async ( restRoot, expected ) => {
			lockedMarkup();
			const localRuntime = runtime();
			const controller = initializeProfile(
				{ ...config, restRoot },
				localRuntime
			);

			await controller.confirmPassword(
				document.querySelector( '[data-pwsec-confirm-password]' )
			);

			expect( localRuntime.fetch ).toHaveBeenCalledWith(
				expected,
				expect.any( Object )
			);
		}
	);

	test( 'confirms recent authentication with a password and REST nonce', async () => {
		lockedMarkup();
		const localRuntime = runtime();
		const controller = initializeProfile( config, localRuntime );
		const button = document.querySelector(
			'[data-pwsec-confirm-password]'
		);

		const promise = controller.confirmPassword( button );
		expect( button.disabled ).toBe( true );
		await promise;

		expect( localRuntime.fetch ).toHaveBeenCalledWith(
			'https://example.test/wp-json/pwsec/v1/passkeys/recent-authentication/password',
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
	} );

	test( 'confirms recent authentication with a passkey', async () => {
		lockedMarkup();
		const localRuntime = runtime( {
			fetch: jest
				.fn()
				.mockImplementationOnce( () =>
					response( {
						token: 'token',
						options: {
							challenge: 'AQ',
							user: { id: 'Aw' },
						},
					} )
				)
				.mockImplementationOnce( () =>
					response( { message: 'Authentication confirmed.' } )
				),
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

	test( 'failed password confirmation leaves confirmation controls usable', async () => {
		lockedMarkup();
		const localRuntime = runtime( {
			fetch: jest.fn( () => response( {}, false ) ),
		} );
		const controller = initializeProfile( config, localRuntime );

		await controller.confirmPassword(
			document.querySelector( '[data-pwsec-confirm-password]' )
		);

		expect(
			confirmationControls().every( ( control ) => ! control.disabled )
		).toBe( true );
		expect( localRuntime.reload ).not.toHaveBeenCalled();
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.confirmError );
	} );

	test( 'failed passkey confirmation leaves confirmation controls usable', async () => {
		lockedMarkup();
		const localRuntime = runtime( {
			fetch: jest.fn( () => response( {}, false ) ),
		} );
		const controller = initializeProfile( config, localRuntime );

		await controller.confirmPasskey(
			document.querySelector( '[data-pwsec-confirm-passkey]' )
		);

		expect(
			confirmationControls().every( ( control ) => ! control.disabled )
		).toBe( true );
		expect( localRuntime.reload ).not.toHaveBeenCalled();
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.confirmError );
	} );

	test( 'registers a passkey and refreshes the profile', async () => {
		editableMarkup();
		const localRuntime = runtime( {
			fetch: jest
				.fn()
				.mockImplementationOnce( () =>
					response( {
						token: 'token',
						options: {
							challenge: 'AQ',
							user: { id: 'Aw' },
						},
					} )
				)
				.mockImplementationOnce( () =>
					response( { id: 42, message: 'Passkey added.' }, true )
				),
		} );
		const controller = initializeProfile( config, localRuntime );

		await controller.addPasskey(
			document.querySelector( '[data-pwsec-add-passkey]' )
		);

		expect( localRuntime.fetch ).toHaveBeenNthCalledWith(
			1,
			'https://example.test/wp-json/pwsec/v1/passkeys/registration/start',
			expect.objectContaining( {
				body: JSON.stringify( { label: 'Phone' } ),
			} )
		);
		expect( localRuntime.credentials.create ).toHaveBeenCalled();
		expect( localRuntime.reload ).toHaveBeenCalled();
	} );

	test( 'renames by internal numeric record ID only', async () => {
		editableMarkup();
		const localRuntime = runtime();
		const controller = initializeProfile( config, localRuntime );
		const row = document.querySelector( '[data-pwsec-credential]' );

		await controller.renameCredential(
			document.querySelector( '[data-pwsec-rename]' ),
			row
		);

		const [ url, options ] = localRuntime.fetch.mock.calls[ 0 ];
		expect( url ).toBe(
			'https://example.test/wp-json/pwsec/v1/passkeys/credentials/17/42/rename'
		);
		expect( url ).not.toContain( 'never-added-to-a-route' );
		expect( options.body ).toBe( JSON.stringify( { label: 'Laptop' } ) );
	} );

	test( 'updates accessible row names immediately after rename', async () => {
		editableMarkup();
		const localRuntime = runtime();
		const controller = initializeProfile( config, localRuntime );
		const row = document.querySelector( '[data-pwsec-credential]' );
		const input = row.querySelector( '[data-pwsec-label]' );
		input.value = '  $& key  ';

		await controller.renameCredential(
			row.querySelector( '[data-pwsec-rename]' ),
			row
		);

		expect( input.value ).toBe( '$& key' );
		expect(
			row.querySelector( '[data-pwsec-label-description]' ).textContent
		).toBe( 'Passkey label for $& key' );
		expect(
			row
				.querySelector( '[data-pwsec-rename]' )
				.getAttribute( 'aria-label' )
		).toBe( 'Rename $& key' );
		expect(
			row
				.querySelector( '[data-pwsec-delete]' )
				.getAttribute( 'aria-label' )
		).toBe( 'Delete $& key' );

		input.value = '   ';
		await controller.renameCredential(
			row.querySelector( '[data-pwsec-rename]' ),
			row
		);
		expect( input.value ).toBe( '' );
		expect(
			row
				.querySelector( '[data-pwsec-rename]' )
				.getAttribute( 'aria-label' )
		).toBe( 'Rename Unlabelled passkey' );
		expect(
			row
				.querySelector( '[data-pwsec-delete]' )
				.getAttribute( 'aria-label' )
		).toBe( 'Delete Unlabelled passkey' );
	} );

	test( 'requires confirmation and permits deleting the final row', async () => {
		editableMarkup();
		const localRuntime = runtime();
		const controller = initializeProfile( config, localRuntime );
		const row = document.querySelector( '[data-pwsec-credential]' );

		await controller.deleteCredential(
			document.querySelector( '[data-pwsec-delete]' ),
			row
		);

		expect( localRuntime.confirm ).toHaveBeenCalledWith(
			config.deleteConfirm
		);
		expect( localRuntime.fetch ).toHaveBeenCalledWith(
			'https://example.test/wp-json/pwsec/v1/passkeys/credentials/17/42/delete',
			expect.objectContaining( { body: '{}' } )
		);
		expect( localRuntime.reload ).toHaveBeenCalled();
	} );

	test( 'does nothing when passkey deletion is cancelled', async () => {
		editableMarkup();
		const localRuntime = runtime( {
			confirm: jest.fn( () => false ),
		} );
		const controller = initializeProfile( config, localRuntime );
		const row = document.querySelector( '[data-pwsec-credential]' );

		await controller.deleteCredential(
			document.querySelector( '[data-pwsec-delete]' ),
			row
		);

		expect( localRuntime.confirm ).toHaveBeenCalledWith(
			config.deleteConfirm
		);
		expect( localRuntime.fetch ).not.toHaveBeenCalled();
		expect( localRuntime.reload ).not.toHaveBeenCalled();
		expect( document.body.contains( row ) ).toBe( true );
	} );

	test( 'failed non-owner deletion keeps the row usable and shows administrator guidance', async () => {
		editableMarkup();
		const root = document.querySelector( '[data-pwsec-passkeys]' );
		root.dataset.owner = 'false';
		const localRuntime = runtime( {
			fetch: jest.fn( () => response( {}, false ) ),
		} );
		const controller = initializeProfile( config, localRuntime );
		const row = document.querySelector( '[data-pwsec-credential]' );
		const button = row.querySelector( '[data-pwsec-delete]' );

		await controller.deleteCredential( button, row );

		expect( localRuntime.confirm ).toHaveBeenCalledWith(
			config.deleteConfirm
		);
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.adminDeleteError );
		expect( localRuntime.reload ).not.toHaveBeenCalled();
		expect( document.body.contains( row ) ).toBe( true );
		expect( button.disabled ).toBe( false );
	} );

	test( 'keeps the clicked action isolated and renders errors with textContent', async () => {
		lockedMarkup();
		let settle;
		const localRuntime = runtime( {
			fetch: jest.fn(
				() =>
					new Promise( ( resolve ) => {
						settle = () =>
							resolve( { ok: false, json: () => ( {} ) } );
					} )
			),
		} );
		const error = document.querySelector( '[data-pwsec-error]' );
		const innerHtmlSetter = jest.spyOn( error, 'innerHTML', 'set' );
		const controller = initializeProfile( config, localRuntime );
		const passwordButton = document.querySelector(
			'[data-pwsec-confirm-password]'
		);

		const promise = controller.confirmPassword( passwordButton );
		expect( passwordButton.disabled ).toBe( true );
		expect(
			document.querySelector( '[data-pwsec-add-passkey]' )
		).toBeNull();
		expect(
			document.querySelector( '[data-pwsec-current-password]' ).value
		).toBe( '' );
		settle();
		await promise;

		expect( passwordButton.disabled ).toBe( false );
		expect( error.textContent ).toBe( config.confirmError );
		expect( innerHtmlSetter ).not.toHaveBeenCalled();
	} );

	test( 'prevents duplicate registration from repeated Enter and click', async () => {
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
		const enter = () =>
			label.dispatchEvent(
				new window.KeyboardEvent( 'keydown', {
					key: 'Enter',
					bubbles: true,
					cancelable: true,
				} )
			);

		expect( enter() ).toBe( false );
		expect( enter() ).toBe( false );
		button.click();

		expect( button.disabled ).toBe( true );
		expect( localRuntime.fetch ).toHaveBeenCalledTimes( 1 );
		expect( localRuntime.credentials.create ).not.toHaveBeenCalled();

		resolveStart( {
			ok: true,
			json: () =>
				Promise.resolve( {
					token: 'token',
					options: {
						challenge: 'AQ',
						user: { id: 'Aw' },
					},
				} ),
		} );
		await flushPromises();
		await flushPromises();

		expect( localRuntime.fetch ).toHaveBeenCalledTimes( 2 );
		expect( localRuntime.credentials.create ).toHaveBeenCalledTimes( 1 );
		expect( localRuntime.reload ).toHaveBeenCalledTimes( 1 );
	} );

	test( 'handles Enter in the password field without submitting the profile form', async () => {
		lockedMarkup();
		const localRuntime = runtime();
		initializeProfile( config, localRuntime );
		const password = document.querySelector(
			'[data-pwsec-current-password]'
		);
		const event = new window.KeyboardEvent( 'keydown', {
			key: 'Enter',
			bubbles: true,
			cancelable: true,
		} );

		expect( password.dispatchEvent( event ) ).toBe( false );
		await Promise.resolve();
		await Promise.resolve();

		expect( localRuntime.fetch ).toHaveBeenCalledWith(
			expect.stringContaining( 'recent-authentication/password' ),
			expect.any( Object )
		);
	} );

	test( 'handles Enter in the label field as an add action', async () => {
		editableMarkup();
		const localRuntime = runtime( {
			fetch: jest
				.fn()
				.mockImplementationOnce( () =>
					response( {
						token: 'token',
						options: {
							challenge: 'AQ',
							user: { id: 'Aw' },
						},
					} )
				)
				.mockImplementationOnce( () =>
					response( { id: 42, message: 'Passkey added.' } )
				),
		} );
		initializeProfile( config, localRuntime );
		const label = document.querySelector( '[data-pwsec-new-label]' );
		const event = new window.KeyboardEvent( 'keydown', {
			key: 'Enter',
			bubbles: true,
			cancelable: true,
		} );

		expect( label.dispatchEvent( event ) ).toBe( false );
		await Promise.resolve();
		await Promise.resolve();
		await Promise.resolve();

		expect( localRuntime.fetch ).toHaveBeenCalledWith(
			expect.stringContaining( 'registration/start' ),
			expect.any( Object )
		);
	} );

	test( 'keeps the unsupported-browser message distinct', async () => {
		lockedMarkup();
		const localRuntime = runtime( {
			credentials: undefined,
			credentialApi: undefined,
		} );
		const controller = initializeProfile( config, localRuntime );

		await controller.confirmPasskey(
			document.querySelector( '[data-pwsec-confirm-passkey]' )
		);

		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.unsupported );
		expect( localRuntime.reload ).not.toHaveBeenCalled();
		expect(
			confirmationControls().every( ( control ) => ! control.disabled )
		).toBe( true );
		expect( localRuntime.fetch ).not.toHaveBeenCalled();
	} );

	test( 'rejects partial WebAuthn implementations by action', async () => {
		editableMarkup();
		const registrationRuntime = runtime( {
			credentials: { get: jest.fn() },
		} );
		const registrationController = initializeProfile(
			config,
			registrationRuntime
		);
		await registrationController.addPasskey(
			document.querySelector( '[data-pwsec-add-passkey]' )
		);
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.unsupported );
		expect( registrationRuntime.fetch ).not.toHaveBeenCalled();

		lockedMarkup();
		const authenticationRuntime = runtime( {
			credentials: { create: jest.fn() },
		} );
		const authenticationController = initializeProfile(
			config,
			authenticationRuntime
		);
		await authenticationController.confirmPasskey(
			document.querySelector( '[data-pwsec-confirm-passkey]' )
		);
		expect(
			document.querySelector( '[data-pwsec-error]' ).textContent
		).toBe( config.unsupported );
		expect( authenticationRuntime.fetch ).not.toHaveBeenCalled();
		expect( authenticationRuntime.reload ).not.toHaveBeenCalled();
	} );

	test( 'validates same-origin REST roots strictly', () => {
		const location = {
			href: 'https://example.test/wp-admin/profile.php',
			origin: 'https://example.test',
		};
		expect(
			resolveProfileRestRoot(
				'https://example.test/wp-json/pwsec/v1/passkeys/',
				location
			)
		).toBe( 'https://example.test/wp-json/pwsec/v1/passkeys/' );
		expect(
			resolveProfileRestRoot(
				'https://example.test/?rest_route=/pwsec/v1/passkeys/',
				location
			)
		).toBe( 'https://example.test/?rest_route=/pwsec/v1/passkeys/' );
		expect(
			resolveProfileRestRoot(
				'https://example.test/?rest_route=/pwsec/v1/passkeys/&extra=1',
				location
			)
		).toBeNull();
		expect(
			resolveProfileRestRoot(
				'https://attacker.example/wp-json/pwsec/v1/passkeys/',
				location
			)
		).toBeNull();
	} );
} );
