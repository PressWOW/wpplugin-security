const fs = require( 'fs' );
const path = require( 'path' );
const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const { attachRuntimeGuards } = require( './helpers/runtime-guards' );
const { addVirtualAuthenticator } = require( './features/passkeys/webauthn' );

const RELEASE_ROOT = process.env.PWSEC_RELEASE_ROOT;

test( 'ships an isolated production archive that enrolls and authenticates', async ( {
	page,
	admin,
} ) => {
	expect( RELEASE_ROOT ).toBeTruthy();
	const releaseRoot = path.resolve( RELEASE_ROOT );
	const archivePaths = fs.readdirSync( releaseRoot, { recursive: true } );
	expect(
		archivePaths.filter( ( relative ) =>
			/parsedown|plugin-update-checker/i.test( relative )
		)
	).toEqual( [] );

	const pluginSource = fs.readFileSync(
		path.join( releaseRoot, 'presswow-security.php' ),
		'utf8'
	);
	const versionMatch = pluginSource.match( /^ \* Version: (\S+)$/m );
	expect( versionMatch ).not.toBeNull();
	const expectedVersion = versionMatch[ 1 ];

	for ( const relative of [
		'presswow-security.php',
		'features/maintenance-mode/feature.json',
		'features/maintenance-mode/settings.json',
		'features/maintenance-mode/src/Feature.php',
		'features/maintenance-mode/src/Maintenance_Controller.php',
		'features/maintenance-mode/src/Settings.php',
		'features/secret-preview-link/feature.json',
		'features/secret-preview-link/src/Endpoints.php',
		'features/secret-preview-link/src/Feature.php',
		'features/secret-preview-link/src/Preview_Link.php',
		'features/secret-preview-link/build/editor/index.js',
		'features/secret-preview-link/build/editor/index.asset.php',
		'features/passkeys/build/login/index.js',
		'features/passkeys/build/login/index.asset.php',
		'features/passkeys/build/login/index.css',
		'features/passkeys/build/login/index-rtl.css',
		'features/passkeys/build/profile/index.js',
		'features/passkeys/build/profile/index.asset.php',
		'vendor-prefixed/autoload.php',
		'vendor-prefixed/web-auth/webauthn-lib/src/PublicKeyCredential.php',
		'src/Generated/Console_Update_Client.php',
		'release-fixtures/artifacts-safe/dist-safe/release.local.php.txt',
	] ) {
		expect(
			fs.existsSync( path.join( releaseRoot, relative ) ),
			relative
		).toBe( true );
	}

	const classMap = fs.readFileSync(
		path.join(
			releaseRoot,
			'vendor-prefixed/composer/autoload_classmap.php'
		),
		'utf8'
	);
	for ( const [ className, relative ] of [
		[
			'PressWOW\\\\Security\\\\Features\\\\Passkeys\\\\Login_Page',
			'/features/passkeys/src/Login_Page.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\Passkeys\\\\WebAuthn_Service',
			'/features/passkeys/src/WebAuthn_Service.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\MaintenanceMode\\\\Feature',
			'/features/maintenance-mode/src/Feature.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\MaintenanceMode\\\\Maintenance_Controller',
			'/features/maintenance-mode/src/Maintenance_Controller.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\MaintenanceMode\\\\Settings',
			'/features/maintenance-mode/src/Settings.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\SecretPreviewLink\\\\Endpoints',
			'/features/secret-preview-link/src/Endpoints.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\SecretPreviewLink\\\\Feature',
			'/features/secret-preview-link/src/Feature.php',
		],
		[
			'PressWOW\\\\Security\\\\Features\\\\SecretPreviewLink\\\\Preview_Link',
			'/features/secret-preview-link/src/Preview_Link.php',
		],
	] ) {
		expect( classMap ).toContain(
			`'${ className }' => $baseDir . '${ relative }'`
		);
	}

	for ( const relative of [
		'artifacts',
		'dist',
		'release-secrets.local.php',
		'release-fixtures/artifacts',
		'release-fixtures/dist',
		'release-fixtures/config/release-secrets.local.php',
		'vendor',
		'vendor-prefixed/yahnis-elsts/plugin-update-checker',
		'node_modules',
		'tests',
		'qa',
		'docs',
		'bin',
		'features/passkeys/src/js',
		'features/passkeys/src/css',
		'features/secret-preview-link/src/js',
		'scoper.inc.php',
		'composer.json',
		'composer.lock',
		'package.json',
		'package-lock.json',
		'pnpm-lock.yaml',
		'pnpm-workspace.yaml',
		'phpunit.xml.dist',
		'phpunit-multilingual.xml.dist',
		'playwright.config.js',
	] ) {
		expect(
			fs.existsSync( path.join( releaseRoot, relative ) ),
			relative
		).toBe( false );
	}

	const guards = attachRuntimeGuards( page );
	const authenticator = await addVirtualAuthenticator( page );
	try {
		await page.goto( '/wp-login.php' );
		await page.locator( '#user_login' ).fill( 'admin' );
		await page.locator( '#user_pass' ).fill( 'password' );
		await Promise.all( [
			page.waitForURL( /wp-admin/ ),
			page.locator( '#wp-submit' ).click(),
		] );
		await admin.visitAdminPage( 'profile.php' );

		const nonce = await page
			.locator( '[data-pwsec-passkeys]' )
			.getAttribute( 'data-rest-nonce' );
		const pluginInformation = await page.evaluate( async ( restNonce ) => {
			const res = await fetch(
				'/?rest_route=/pwsec-e2e/v1/plugin-information',
				{
					credentials: 'same-origin',
					headers: { 'X-WP-Nonce': restNonce },
				}
			);
			return res.json();
		}, nonce );
		expect( pluginInformation ).toEqual( {
			is_stdclass: true,
			name: 'PressWOW Security & Privacy',
			slug: 'presswow-security',
			version: expectedVersion,
			sections: {
				changelog: '<h2>Archive release</h2><p>Packaged details.</p>',
				description: 'Security and privacy features for WordPress.',
			},
		} );

		await page
			.locator( '[data-pwsec-current-password]' )
			.fill( 'password' );
		await Promise.all( [
			page.waitForNavigation( { waitUntil: 'load' } ),
			page.locator( '[data-pwsec-confirm-password]' ).click(),
		] );
		await page
			.locator( '[data-pwsec-new-label]' )
			.fill( 'Release archive' );
		await Promise.all( [
			page.waitForNavigation( { waitUntil: 'load' } ),
			page.locator( '[data-pwsec-add-passkey]' ).click(),
		] );
		await expect(
			page
				.locator( '[data-pwsec-credential]' )
				.filter( { hasText: 'Release archive' } )
		).toBeVisible();

		const runtime = await page.evaluate( async ( restNonce ) => {
			const res = await fetch( '/?rest_route=/pwsec-e2e/v1/runtime', {
				credentials: 'same-origin',
				headers: { 'X-WP-Nonce': restNonce },
			} );
			return res.json();
		}, nonce );
		expect( runtime.scoped ).toEqual( {
			cbor: true,
			cose: true,
			psr: true,
			symfony: true,
			webauthn: true,
		} );
		expect( runtime.unscoped ).toEqual( {
			cbor: false,
			cose: false,
			psr: false,
			symfony: false,
			webauthn: false,
		} );

		await page.context().clearCookies();
		await page.goto( '/wp-login.php' );
		await Promise.all( [
			page.waitForURL(
				( url ) => url.pathname.startsWith( '/wp-admin' ),
				{
					timeout: 30_000,
				}
			),
			page.locator( '[data-pwsec-passkey-submit]' ).click(),
		] );
		guards.assertClean();
	} finally {
		guards.detach();
		await authenticator.remove();
	}
} );
