const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const {
	ADMIN_PASSWORD,
	confirmPasskey,
	confirmPassword,
	enrollFromProfile,
	ensureUser,
	passkeyLogin,
	passwordLogin,
	pluginState,
	resetRateLimits,
	resetServerState,
	runWpCli,
	submitPasswordLogin,
} = require( './helpers' );
const { addVirtualAuthenticator } = require( './webauthn' );

test.describe.configure( { mode: 'serial' } );

async function elementsAppearInOrder( root, selectors ) {
	return root.evaluate( ( element, orderedSelectors ) => {
		const descendants = [ ...element.querySelectorAll( '*' ) ];
		const positions = orderedSelectors.map( ( selector ) =>
			descendants.indexOf( element.querySelector( selector ) )
		);
		return positions.every(
			( position, index ) =>
				position >= 0 &&
				( 0 === index || position > positions[ index - 1 ] )
		);
	}, selectors );
}

test.describe( 'PressWOW passkey workflows', () => {
	let authenticator;

	test.beforeAll( () => {
		runWpCli( [ 'plugin', 'activate', 'presswow-security' ] );
		runWpCli( [
			'option',
			'update',
			'pwsec_active_features',
			'["passkeys"]',
			'--format=json',
		] );
	} );

	test.beforeEach( async ( { page } ) => {
		resetServerState();
		authenticator = await addVirtualAuthenticator( page );
	} );

	test.afterEach( async () => {
		await authenticator?.remove();
		authenticator = null;
	} );

	test( 'activates through the canonical feature table and leaves other login actions untouched', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'tools.php' );

		const row = page.locator( '#pwsec-feature-passkeys' );
		await expect( page.locator( '#pwsec-features' ) ).toBeVisible();
		await expect( row ).toContainText( 'Passkeys' );
		await expect(
			row.getByRole( 'link', { name: 'Deactivate' } )
		).toBeVisible();

		await page.context().clearCookies();
		await page.goto( '/wp-login.php?action=lostpassword' );
		await expect(
			page.locator( '[data-pwsec-passkey-login]' )
		).toHaveCount( 0 );
		await expect( page.locator( '#user_login' ) ).not.toHaveAttribute(
			'autocomplete',
			/.*webauthn.*/
		);

		await page.goto( '/wp-login.php?action=register' );
		await expect(
			page.locator( '[data-pwsec-passkey-login]' )
		).toHaveCount( 0 );

		await page.goto( '/wp-login.php' );
		await expect(
			page.locator( '[data-pwsec-passkey-login]' )
		).toBeVisible();
		await expect(
			page.locator( '[data-pwsec-passkey-submit]' )
		).toBeVisible();
		await expect(
			page.locator( '[data-pwsec-passkey-error]' )
		).toHaveCount( 1 );
		await expect(
			page.locator( '[data-pwsec-passkey-error]' )
		).toBeHidden();
		await expect( page.locator( '#user_login' ) ).toBeVisible();
		await expect( page.locator( '#user_pass' ) ).toBeVisible();
		await expect( page.locator( '#wp-submit' ) ).toBeVisible();
		await expect( page.locator( '#rememberme' ) ).toBeVisible();
	} );

	test( 'starts required mediation only on button click and reports real failures inline', async ( {
		page,
	} ) => {
		await page.addInitScript( () => {
			globalThis.__pwsecLoginGets = [];
			const prototype = Object.getPrototypeOf(
				globalThis.navigator.credentials
			);
			Object.defineProperty( prototype, 'get', {
				configurable: true,
				value( options ) {
					const publicKey = options.publicKey;
					globalThis.__pwsecLoginGets.push( {
						allowCredentialsLength: Array.isArray(
							publicKey?.allowCredentials
						)
							? publicKey.allowCredentials.length
							: null,
						challengeBytes: publicKey?.challenge?.byteLength ?? 0,
						challengeIsArrayBuffer:
							publicKey?.challenge instanceof ArrayBuffer,
						hasAbortSignal: 'signal' in options,
						mediation: options.mediation,
						rpId: publicKey?.rpId,
						userVerification: publicKey?.userVerification,
					} );
					return Promise.reject(
						new DOMException( 'No credential', 'NotAllowedError' )
					);
				},
			} );
		} );

		await page.goto( '/wp-login.php' );
		await expect(
			page.locator( '[data-pwsec-passkey-submit]' )
		).toBeVisible();
		expect(
			await page.evaluate(
				() => globalThis.__pwsecLoginGets?.length ?? 0
			)
		).toBe( 0 );

		await page.locator( '[data-pwsec-passkey-submit]' ).click();
		await expect
			.poll( () =>
				page.evaluate( () => globalThis.__pwsecLoginGets?.length ?? 0 )
			)
			.toBe( 1 );
		const invocation = await page.evaluate(
			() => globalThis.__pwsecLoginGets[ 0 ]
		);
		expect( invocation ).toEqual( {
			allowCredentialsLength: 0,
			challengeBytes: 32,
			challengeIsArrayBuffer: true,
			hasAbortSignal: false,
			mediation: 'required',
			rpId: 'localhost',
			userVerification: 'required',
		} );
		await expect(
			page.locator( '[data-pwsec-passkey-error]' )
		).toBeHidden();

		const startUrl = '**/wp-json/pwsec/v1/passkeys/authentication/start';
		const failStart = ( route ) =>
			route.fulfill( {
				body: '{}',
				contentType: 'application/json',
				status: 500,
			} );
		await page.route( startUrl, failStart );
		try {
			await page.locator( '[data-pwsec-passkey-submit]' ).click();
			await expect(
				page.locator( '[data-pwsec-passkey-error]' )
			).toBeVisible();
			await expect(
				page.locator( '[data-pwsec-passkey-error]' )
			).toHaveText(
				'Passkey sign-in failed. Try again or use your WordPress password.'
			);
			await expect( page.locator( '#wp-submit' ) ).toBeEnabled();
		} finally {
			await page.unroute( startUrl, failStart );
		}
	} );

	test( 'hides passkey controls when WebAuthn is unsupported', async ( {
		page,
	} ) => {
		await page.addInitScript( () => {
			Object.defineProperty( globalThis, 'PublicKeyCredential', {
				configurable: true,
				value: undefined,
			} );
		} );

		await page.goto( '/wp-login.php' );

		await expect(
			page.locator( '[data-pwsec-passkey-login]' )
		).toBeHidden();
		await expect( page.locator( '#loginform' ) ).toBeVisible();
		await expect( page.locator( '#wp-submit' ) ).toBeVisible();
	} );

	test( 'completes reauthentication and the WordPress session-expiry popup', async ( {
		page,
		admin,
	} ) => {
		await page.addInitScript( () => {
			const prototype = Object.getPrototypeOf(
				globalThis.navigator.credentials
			);
			const originalGet = prototype.get;
			Object.defineProperty( prototype, 'get', {
				configurable: true,
				value( options ) {
					const count = Number(
						globalThis.localStorage.getItem(
							'pwsec-e2e-authentication-count'
						) || 0
					);
					globalThis.localStorage.setItem(
						'pwsec-e2e-authentication-count',
						String( count + 1 )
					);
					return originalGet.call( this, options );
				},
			} );
		} );
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		await enrollFromProfile( page, 'Login contexts' );
		await page.evaluate( () => {
			globalThis.localStorage.setItem(
				'pwsec-e2e-authentication-count',
				'0'
			);
		} );

		resetRateLimits();
		await page.goto(
			'/wp-login.php?reauth=1&redirect_to=%2Fwp-admin%2Fprofile.php'
		);
		await page.locator( '[data-pwsec-passkey-submit]' ).click();
		await page.waitForURL( /\/wp-admin\/profile\.php/u, {
			timeout: 30_000,
			waitUntil: 'load',
		} );
		await expect
			.poll( () =>
				page.evaluate( () =>
					Number(
						globalThis.localStorage.getItem(
							'pwsec-e2e-authentication-count'
						) || 0
					)
				)
			)
			.toBe( 1 );
		await admin.visitAdminPage( 'index.php' );
		await page.context().clearCookies( { name: /^wordpress/u } );
		await page.locator( '#wp-auth-check-form' ).evaluate( ( form ) => {
			const source = new URL(
				form.dataset.src,
				globalThis.location.href
			);
			source.searchParams.set( 'customize-login', '1' );
			form.dataset.src = source.href;
		} );
		const completionResponse = page.waitForResponse( ( response ) =>
			response.url().includes( 'pwsec-passkey-interim-success=1' )
		);
		const frameAttached = page.waitForSelector( '#wp-auth-check-frame' );
		await page.evaluate( () => {
			globalThis
				.jQuery( document )
				.trigger( 'heartbeat-tick.wp-auth-check', [
					{ 'wp-auth-check': false },
				] );
		} );
		await frameAttached;
		const interimButton = page
			.frameLocator( '#wp-auth-check-frame' )
			.locator( '[data-pwsec-passkey-submit]' );
		await expect( interimButton ).toBeVisible();
		expect(
			await page.evaluate( () =>
				Number(
					globalThis.localStorage.getItem(
						'pwsec-e2e-authentication-count'
					) || 0
				)
			)
		).toBe( 1 );
		await interimButton.click();
		await expect( page.locator( '#wp-auth-check-frame' ) ).toHaveCount( 0, {
			timeout: 30_000,
		} );
		await expect( page.locator( '#wp-auth-check-wrap' ) ).toHaveClass(
			/\bhidden\b/u
		);
		const completionHtml = await ( await completionResponse ).text();
		expect( completionHtml ).toContain( 'interim-login-success' );
		expect( completionHtml ).toContain( 'customize-base' );
		expect( completionHtml ).toContain( 'wp.customize.Messenger' );
		expect( completionHtml ).not.toContain(
			'features/passkeys/build/login/index.js'
		);
		expect(
			await page.evaluate( () =>
				Number(
					globalThis.localStorage.getItem(
						'pwsec-e2e-authentication-count'
					) || 0
				)
			)
		).toBe( 2 );
	} );

	test( 'profile owner without credentials moves from locked to editable mode', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );

		const root = page.locator( '[data-pwsec-passkeys]' );
		const confirmation = page.locator( '.pwsec-passkeys__confirmation' );
		const newLabel = page.locator( '[data-pwsec-new-label]' );
		const addButton = page.locator( '[data-pwsec-add-passkey]' );
		const passwordInput = page.locator( '[data-pwsec-current-password]' );
		const confirmButton = page.locator( '[data-pwsec-confirm-password]' );
		const recoveryCopy = page.getByText(
			'If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.',
			{ exact: true }
		);

		await expect( confirmation ).toBeVisible();
		await expect(
			page.locator( '[data-pwsec-confirm-passkey]' )
		).toHaveCount( 0 );
		await expect(
			page.locator( '.pwsec-passkeys__enrollment' )
		).toHaveCount( 0 );
		await expect( newLabel ).toHaveCount( 0 );
		await expect( addButton ).toHaveCount( 0 );
		await expect( page.locator( '.pwsec-passkeys__table' ) ).toHaveCount(
			0
		);
		await expect( page.locator( '[data-pwsec-credential]' ) ).toHaveCount(
			0
		);
		await expect( passwordInput ).toBeEnabled();
		await expect( confirmButton ).toBeEnabled();
		await expect( recoveryCopy ).toBeVisible();
		expect(
			await elementsAppearInOrder( root, [
				'.pwsec-passkeys__confirmation',
				'p:last-child',
			] )
		).toBe( true );

		await passwordInput.fill( 'wrong-password' );
		await confirmButton.click();
		await expect( page.locator( '[data-pwsec-error]' ) ).toHaveText(
			'Identity confirmation failed. Try again.'
		);
		await expect( confirmation ).toBeVisible();

		await confirmPassword( page );
		await expect( confirmation ).toHaveCount( 0 );
		await expect(
			page.locator( '.pwsec-passkeys__enrollment' )
		).toBeVisible();
		await expect( newLabel ).toBeEnabled();
		await expect( addButton ).toBeEnabled();
		await expect( page.locator( '.pwsec-passkeys__table' ) ).toHaveCount(
			0
		);

		await page.goto( '/wp-admin/profile.php' );
		await expect( confirmation ).toHaveCount( 0 );
		await expect( newLabel ).toBeEnabled();
		await expect( addButton ).toBeEnabled();
		await expect( recoveryCopy ).toBeVisible();
		expect(
			await elementsAppearInOrder( root, [
				'.pwsec-passkeys__enrollment',
				'p:last-child',
			] )
		).toBe( true );
	} );

	test( 'profile owner with a credential moves from read-only to editable management', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		await enrollFromProfile( page, 'Primary device' );

		expect( await authenticator.credentials() ).toHaveLength( 1 );
		runWpCli( [
			'user',
			'meta',
			'delete',
			'admin',
			'_pwsec_recent_authentication',
		] );
		await page.reload( { waitUntil: 'domcontentloaded' } );
		let primary = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Primary device' } );
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toBeVisible();
		await expect(
			page.locator( '.pwsec-passkeys__enrollment' )
		).toHaveCount( 0 );
		await expect( page.locator( '.pwsec-passkeys__table' ) ).toBeVisible();
		await expect( primary.locator( '[data-pwsec-label]' ) ).toHaveCount(
			0
		);
		await expect( primary.locator( '[data-pwsec-rename]' ) ).toHaveCount(
			0
		);
		await expect( primary.locator( '[data-pwsec-delete]' ) ).toHaveCount(
			0
		);
		await expect(
			page.getByRole( 'columnheader', { name: 'Actions' } )
		).toHaveCount( 0 );
		await expect(
			page.getByText(
				'If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.',
				{ exact: true }
			)
		).toBeVisible();
		expect(
			await elementsAppearInOrder(
				page.locator( '[data-pwsec-passkeys]' ),
				[
					'.pwsec-passkeys__confirmation',
					'.pwsec-passkeys__table',
					'p:last-child',
				]
			)
		).toBe( true );
		expect(
			await page
				.locator( '.pwsec-passkeys__controls' )
				.evaluate( ( controls ) =>
					[ ...controls.children ].map( ( element ) => {
						if (
							element.matches( '[data-pwsec-confirm-passkey]' )
						) {
							return 'passkey';
						}
						if ( element.matches( '.pwsec-passkeys__separator' ) ) {
							return `separator:${ element.textContent.trim() }:${ element.getAttribute(
								'aria-hidden'
							) }`;
						}
						if (
							element.matches( '[data-pwsec-confirm-password]' )
						) {
							return 'password-button';
						}
						return element.querySelector(
							'[data-pwsec-current-password]'
						)
							? 'password-input'
							: 'other';
					} )
				)
		).toEqual( [
			'passkey',
			'separator:|:true',
			'password-input',
			'password-button',
		] );

		await confirmPasskey( page );
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toHaveCount( 0 );
		await expect(
			page.locator( '.pwsec-passkeys__enrollment' )
		).toBeVisible();
		primary = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Primary device' } );
		await expect( primary.locator( '[data-pwsec-label]' ) ).toBeEnabled();
		await expect( primary.locator( '[data-pwsec-rename]' ) ).toBeEnabled();
		await expect( primary.locator( '[data-pwsec-delete]' ) ).toBeEnabled();
		await expect(
			page.getByText(
				'If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.',
				{ exact: true }
			)
		).toBeVisible();
		expect(
			await elementsAppearInOrder(
				page.locator( '[data-pwsec-passkeys]' ),
				[
					'.pwsec-passkeys__enrollment',
					'.pwsec-passkeys__table',
					'p:last-child',
				]
			)
		).toBe( true );

		page.once( 'dialog', ( dialog ) => dialog.dismiss() );
		await primary.locator( '[data-pwsec-delete]' ).click();
		await expect( primary ).toBeVisible();
		expect( ( await pluginState( page ) ).credentials ).toBe( 1 );

		await authenticator.remove();
		authenticator = await addVirtualAuthenticator( page );
		await enrollFromProfile( page, 'Backup device' );
		expect( await authenticator.credentials() ).toHaveLength( 1 );
		expect( ( await pluginState( page ) ).credentials ).toBe( 2 );

		primary = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Primary device' } );
		const primaryId = await primary.getAttribute( 'data-credential-id' );
		const primaryRow = page.locator(
			`[data-pwsec-credential][data-credential-id="${ primaryId }"]`
		);
		await primaryRow.locator( '[data-pwsec-label]' ).fill( '$& laptop' );
		await primaryRow.locator( '[data-pwsec-rename]' ).click();
		await expect( page.locator( '[data-pwsec-status]' ) ).toHaveText(
			'Passkey renamed.'
		);
		await expect(
			primaryRow.locator( '[data-pwsec-label-description]' )
		).toHaveText( 'Passkey label for $& laptop' );
		await expect(
			primaryRow.locator( '[data-pwsec-rename]' )
		).toHaveAttribute( 'aria-label', 'Rename $& laptop' );

		await passkeyLogin( page );
		await expect( page ).toHaveURL( /wp-admin/ );
		expect(
			( await page.context().cookies() ).some(
				( cookie ) =>
					'pwsec_passkey_hint' === cookie.name ||
					'pwsec_passkey_auth' === cookie.name
			)
		).toBe( false );

		resetRateLimits();
		await admin.visitAdminPage( 'profile.php' );
		page.once( 'dialog', ( dialog ) => dialog.accept() );
		await Promise.all( [
			page.waitForLoadState( 'domcontentloaded' ),
			page
				.locator( '[data-pwsec-credential]' )
				.filter( { hasText: '$& laptop' } )
				.locator( '[data-pwsec-delete]' )
				.click(),
		] );
		await expect( page.locator( '[data-pwsec-credential]' ) ).toHaveCount(
			1
		);

		page.once( 'dialog', ( dialog ) => dialog.accept() );
		await Promise.all( [
			page.waitForLoadState( 'domcontentloaded' ),
			page.locator( '[data-pwsec-delete]' ).click(),
		] );
		await expect( page.locator( '[data-pwsec-credential]' ) ).toHaveCount(
			0
		);
		expect( ( await pluginState( page ) ).credentials ).toBe( 0 );
	} );

	test( 'retains credentials while the feature is inactive and keeps password fallback', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		await enrollFromProfile( page, 'Retained credential' );
		expect( ( await pluginState( page ) ).credentials ).toBe( 1 );

		await admin.visitAdminPage( 'tools.php' );
		await page
			.locator( '#pwsec-feature-passkeys' )
			.getByRole( 'link', { name: 'Deactivate' } )
			.click();
		await expect( page.locator( '#pwsec-feature-passkeys' ) ).toHaveClass(
			/inactive/
		);
		await admin.visitAdminPage( 'profile.php' );
		await expect( page.locator( '[data-pwsec-passkeys]' ) ).toHaveCount(
			0
		);

		await admin.visitAdminPage( 'tools.php' );
		await page
			.locator( '#pwsec-feature-passkeys' )
			.getByRole( 'link', { name: 'Activate' } )
			.click();
		await admin.visitAdminPage( 'profile.php' );
		await expect(
			page
				.locator( '[data-pwsec-credential]' )
				.filter( { hasText: 'Retained credential' } )
		).toBeVisible();

		await page.context().clearCookies();
		await page.goto( '/wp-login.php' );
		await expect(
			page.locator( '[data-pwsec-passkey-login]' )
		).toBeVisible();
		await expect(
			page.locator( '[data-pwsec-passkey-error]' )
		).toBeHidden();
		await submitPasswordLogin( page, 'admin', ADMIN_PASSWORD );
		await expect( page ).toHaveURL( /wp-admin/ );
	} );

	test( 'persists click login and rejects an external redirect target', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		await enrollFromProfile( page, 'Session credential' );

		resetRateLimits();
		await page.context().clearCookies( { name: /^wordpress/u } );
		await page.goto( '/wp-login.php' );
		await expect( page.locator( '#rememberme' ) ).not.toBeChecked();
		await Promise.all( [
			page.waitForURL( /wp-admin/ ),
			page.locator( '[data-pwsec-passkey-submit]' ).click(),
		] );
		const cookies = await page.context().cookies();
		const cookie = cookies.find( ( item ) =>
			item.name.startsWith( 'wordpress_logged_in_' )
		);
		expect( cookie ).toBeDefined();
		expect( cookie.expires ).toBeGreaterThan(
			Math.floor( Date.now() / 1000 ) + 24 * 60 * 60
		);
		expect(
			cookies.some(
				( item ) =>
					'pwsec_passkey_auth' === item.name ||
					'pwsec_passkey_hint' === item.name
			)
		).toBe( false );

		await page.context().clearCookies( { name: /^wordpress/u } );
		await page.goto(
			'/wp-login.php?redirect_to=https%3A%2F%2Fattacker.example%2Fstolen'
		);
		await Promise.all( [
			page.waitForURL(
				( url ) => url.pathname.startsWith( '/wp-admin' ),
				{
					timeout: 30_000,
				}
			),
			page.locator( '[data-pwsec-passkey-submit]' ).click(),
		] );
		expect( new URL( page.url() ).origin ).toBe( 'http://localhost:8989' );
		expect( new URL( page.url() ).pathname ).toMatch( /^\/wp-admin\/?/u );
	} );

	test( 'lets an administrator view and delete another user’s passkey', async ( {
		page,
	} ) => {
		const userId = ensureUser( 'pwsec-member', 'member-password' );
		await passwordLogin( page, 'pwsec-member', 'member-password' );
		await page.goto( '/wp-admin/profile.php' );
		await confirmPassword( page, 'member-password' );
		await enrollFromProfile( page, 'Member credential' );

		await page.context().clearCookies();
		await passwordLogin( page );
		await page.goto( `/wp-admin/user-edit.php?user_id=${ userId }` );
		const row = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Member credential' } );
		await expect( row ).toBeVisible();
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toHaveCount( 0 );
		await expect(
			page.locator( '.pwsec-passkeys__enrollment' )
		).toHaveCount( 0 );
		await expect( page.locator( '[data-pwsec-new-label]' ) ).toHaveCount(
			0
		);
		await expect( page.locator( '[data-pwsec-add-passkey]' ) ).toHaveCount(
			0
		);
		await expect( row.locator( '[data-pwsec-label]' ) ).toHaveCount( 0 );
		await expect( row.locator( '[data-pwsec-rename]' ) ).toHaveCount( 0 );
		await expect( row.locator( '[data-pwsec-delete]' ) ).toBeVisible();
		await expect( row.getByRole( 'button' ) ).toHaveCount( 1 );
		await expect(
			page.getByText(
				'If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.',
				{ exact: true }
			)
		).toHaveCount( 0 );

		page.once( 'dialog', ( dialog ) => dialog.accept() );
		await Promise.all( [
			page.waitForLoadState( 'domcontentloaded' ),
			row.locator( '[data-pwsec-delete]' ).click(),
		] );
		await expect( page.locator( '[data-pwsec-credential]' ) ).toHaveCount(
			0
		);
	} );

	test( 'administrator profile view without credentials shows only the empty state', async ( {
		page,
	} ) => {
		const userId = ensureUser( 'pwsec-empty-member', 'member-password' );
		await passwordLogin( page );
		await page.goto( `/wp-admin/user-edit.php?user_id=${ userId }` );

		const root = page.locator( '[data-pwsec-passkeys]' );
		await expect( root ).toBeVisible();
		await expect(
			root.getByText( 'No passkeys are registered.', { exact: true } )
		).toBeVisible();
		await expect( root.locator( '.pwsec-passkeys__table' ) ).toHaveCount(
			0
		);
		await expect(
			root.locator( '.pwsec-passkeys__confirmation' )
		).toHaveCount( 0 );
		await expect(
			root.locator( '.pwsec-passkeys__enrollment' )
		).toHaveCount( 0 );
		await expect( root.locator( '[data-pwsec-new-label]' ) ).toHaveCount(
			0
		);
		await expect( root.locator( '[data-pwsec-rename]' ) ).toHaveCount( 0 );
		await expect( root.locator( '[data-pwsec-delete]' ) ).toHaveCount( 0 );
		await expect(
			root.getByText(
				'If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.',
				{ exact: true }
			)
		).toHaveCount( 0 );
	} );
} );
