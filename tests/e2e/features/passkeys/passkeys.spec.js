const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const { attachRuntimeGuards } = require( '../../helpers/runtime-guards' );
const {
	ADMIN_PASSWORD,
	clearRecentAuth,
	confirmPasskey,
	confirmPassword,
	enrollFromProfile,
	ensureUser,
	passkeyLogin,
	passwordLogin,
	pluginState,
	resetRateLimits,
	resetServerState,
	submitPasswordLogin,
} = require( './helpers' );
const { addVirtualAuthenticator } = require( './webauthn' );

test.describe( 'PressWOW passkey workflows', () => {
	let authenticator;
	let guards;

	test.beforeEach( async ( { page, requestUtils } ) => {
		await resetServerState( requestUtils );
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

	test( 'scopes login controls to login action and hides them when WebAuthn is unsupported', async ( {
		page,
		admin,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'tools.php' );

		const row = page.locator( '#pwsec-feature-passkeys' );
		await expect( page.locator( '#pwsec-features' ) ).toBeVisible();
		await expect( row ).toHaveClass( /active/ );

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
		).toBeHidden();
		await expect( page.locator( '#wp-submit' ) ).toBeVisible();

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
		await expect( page.locator( '#wp-submit' ) ).toBeVisible();
	} );

	test( 'starts required mediation only on click and reports server failures inline', async ( {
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
		expect(
			await page.evaluate( () => globalThis.__pwsecLoginGets[ 0 ] )
		).toEqual( {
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
			).not.toBeEmpty();
			await expect( page.locator( '#wp-submit' ) ).toBeEnabled();
		} finally {
			await page.unroute( startUrl, failStart );
		}
	} );

	test( 'completes owner profile lifecycle, passkey login, persistent cookie, and safe redirects', async ( {
		page,
		admin,
		requestUtils,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );

		// Locked owner without credentials cannot enroll until password-confirmed.
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toBeVisible();
		await expect(
			page.locator( '[data-pwsec-confirm-passkey]' )
		).toHaveCount( 0 );
		await expect( page.locator( '[data-pwsec-add-passkey]' ) ).toHaveCount(
			0
		);

		await page
			.locator( '[data-pwsec-current-password]' )
			.fill( 'wrong-password' );
		await page.locator( '[data-pwsec-confirm-password]' ).click();
		await expect( page.locator( '[data-pwsec-error]' ) ).not.toBeEmpty();
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toBeVisible();

		await confirmPassword( page );
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toHaveCount( 0 );
		await enrollFromProfile( page, 'Primary device' );
		expect( await authenticator.credentials() ).toHaveLength( 1 );

		// Clearing recent-auth returns owner to read-only mode, unlockable via passkey.
		await clearRecentAuth( requestUtils );
		await page.reload( { waitUntil: 'load' } );
		let primary = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Primary device' } );
		await expect(
			page.locator( '[data-pwsec-confirm-passkey]' )
		).toBeVisible();
		await expect( primary.locator( '[data-pwsec-rename]' ) ).toHaveCount(
			0
		);
		await expect( primary.locator( '[data-pwsec-delete]' ) ).toHaveCount(
			0
		);

		await confirmPasskey( page );
		primary = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Primary device' } );
		await expect( primary.locator( '[data-pwsec-rename]' ) ).toBeEnabled();

		// Dismissing delete confirmation preserves credential.
		page.once( 'dialog', ( dialog ) => dialog.dismiss() );
		await primary.locator( '[data-pwsec-delete]' ).click();
		expect( ( await pluginState( requestUtils ) ).credentials ).toBe( 1 );

		// Second authenticator enrolls backup; rename handles replacement tokens safely.
		await authenticator.remove();
		authenticator = await addVirtualAuthenticator( page );
		await enrollFromProfile( page, 'Backup device' );
		expect( ( await pluginState( requestUtils ) ).credentials ).toBe( 2 );

		const primaryId = await page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Primary device' } )
			.getAttribute( 'data-credential-id' );
		const primaryRow = page.locator(
			`[data-pwsec-credential][data-credential-id="${ primaryId }"]`
		);
		await primaryRow.locator( '[data-pwsec-label]' ).fill( '$& laptop' );
		await primaryRow.locator( '[data-pwsec-rename]' ).click();
		await expect( page.locator( '[data-pwsec-status]' ) ).not.toBeEmpty();
		await expect(
			primaryRow.locator( '[data-pwsec-rename]' )
		).toHaveAttribute( 'aria-label', /\$& laptop/u );

		// Click-to-start login sets persistent cookie, no hint/auth cookies, and rejects external redirect_to.
		await resetRateLimits( requestUtils );
		await passkeyLogin( page );
		const cookies = await page.context().cookies();
		const loggedIn = cookies.find( ( item ) =>
			item.name.startsWith( 'wordpress_logged_in_' )
		);
		expect( loggedIn ).toBeDefined();
		expect( loggedIn.expires ).toBeGreaterThan(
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

		// Delete both credentials cleanly.
		await resetRateLimits( requestUtils );
		await admin.visitAdminPage( 'profile.php' );
		for ( const remaining of [ 1, 0 ] ) {
			page.once( 'dialog', ( dialog ) => dialog.accept() );
			await Promise.all( [
				page.waitForNavigation( { waitUntil: 'load' } ),
				page.locator( '[data-pwsec-delete]' ).first().click(),
			] );
			await expect(
				page.locator( '[data-pwsec-credential]' )
			).toHaveCount( remaining );
		}
		expect( ( await pluginState( requestUtils ) ).credentials ).toBe( 0 );
	} );

	test( 'completes reauthentication and the WordPress interim session-expiry popup', async ( {
		page,
		admin,
		requestUtils,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		await enrollFromProfile( page, 'Login contexts' );

		await resetRateLimits( requestUtils );
		await page.goto(
			'/wp-login.php?reauth=1&redirect_to=%2Fwp-admin%2Fprofile.php'
		);
		await page.locator( '[data-pwsec-passkey-submit]' ).click();
		await page.waitForURL( /\/wp-admin\/profile\.php/u, {
			timeout: 30_000,
			waitUntil: 'load',
		} );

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
		expect( completionHtml ).not.toContain(
			'features/passkeys/build/login/index.js'
		);
	} );

	test( 'retains credentials across deactivation and preserves password fallback', async ( {
		page,
		admin,
		requestUtils,
	} ) => {
		await passwordLogin( page );
		await admin.visitAdminPage( 'profile.php' );
		await confirmPassword( page );
		await enrollFromProfile( page, 'Retained credential' );
		expect( ( await pluginState( requestUtils ) ).credentials ).toBe( 1 );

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
		await submitPasswordLogin( page, 'admin', ADMIN_PASSWORD );
		await expect( page ).toHaveURL( /wp-admin/ );
	} );

	test( 'administrator profile view supports empty state and delete-only management', async ( {
		page,
		requestUtils,
	} ) => {
		const emptyId = await ensureUser(
			requestUtils,
			'pwsec-empty-member',
			'member-password'
		);
		const memberId = await ensureUser(
			requestUtils,
			'pwsec-member',
			'member-password'
		);

		await passwordLogin( page, 'pwsec-member', 'member-password' );
		await page.goto( '/wp-admin/profile.php' );
		await confirmPassword( page, 'member-password' );
		await enrollFromProfile( page, 'Member credential' );

		await page.context().clearCookies();
		await passwordLogin( page );

		await page.goto( `/wp-admin/user-edit.php?user_id=${ emptyId }` );
		const emptyRoot = page.locator( '[data-pwsec-passkeys]' );
		await expect( emptyRoot ).toBeVisible();
		await expect(
			emptyRoot.locator( '.pwsec-passkeys__table' )
		).toHaveCount( 0 );
		await expect(
			emptyRoot.locator( '[data-pwsec-add-passkey]' )
		).toHaveCount( 0 );

		await page.goto( `/wp-admin/user-edit.php?user_id=${ memberId }` );
		const row = page
			.locator( '[data-pwsec-credential]' )
			.filter( { hasText: 'Member credential' } );
		await expect( row ).toBeVisible();
		await expect(
			page.locator( '.pwsec-passkeys__confirmation' )
		).toHaveCount( 0 );
		await expect( page.locator( '[data-pwsec-add-passkey]' ) ).toHaveCount(
			0
		);
		await expect( row.locator( '[data-pwsec-rename]' ) ).toHaveCount( 0 );
		await expect( row.locator( '[data-pwsec-delete]' ) ).toBeVisible();

		page.once( 'dialog', ( dialog ) => dialog.accept() );
		await Promise.all( [
			page.waitForNavigation( { waitUntil: 'load' } ),
			row.locator( '[data-pwsec-delete]' ).click(),
		] );
		await expect( page.locator( '[data-pwsec-credential]' ) ).toHaveCount(
			0
		);
	} );
} );
