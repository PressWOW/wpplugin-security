const path = require( 'path' );
const { execFileSync } = require( 'child_process' );
const { expect } = require( '@wordpress/e2e-test-utils-playwright' );

const PLUGIN_ROOT = path.resolve( __dirname, '../../../..' );
const ADMIN_USER = 'admin';
const ADMIN_PASSWORD = 'password';

function runWpCli( args ) {
	return execFileSync(
		'npm',
		[
			'run',
			'wp-env',
			'--',
			'--config=.wp-env.test.json',
			'run',
			'cli',
			'wp',
			...args,
		],
		{
			cwd: PLUGIN_ROOT,
			encoding: 'utf8',
			stdio: [ 'ignore', 'pipe', 'pipe' ],
		}
	).trim();
}

function resetServerState() {
	runWpCli( [
		'eval',
		`
global $wpdb;
foreach ( array(
	$wpdb->prefix . 'pwsec_passkey_credentials',
	$wpdb->prefix . 'pwsec_passkey_users',
	$wpdb->prefix . 'pwsec_passkey_ceremonies',
	$wpdb->prefix . 'pwsec_passkey_rate_limits'
) as $table ) {
	$wpdb->query( "DELETE FROM {$table}" );
}
delete_metadata( 'user', 0, '_pwsec_recent_authentication', '', true );
update_option( 'pwsec_active_features', array( 'passkeys' ), false );
update_option( 'users_can_register', 1, false );
wp_set_password( 'password', 1 );
`,
	] );
}

function resetRateLimits() {
	runWpCli( [
		'eval',
		'global $wpdb; $wpdb->query( "DELETE FROM {$wpdb->prefix}pwsec_passkey_rate_limits" );',
	] );
}

function ensureUser( login, password, role = 'subscriber' ) {
	let existing = '';
	try {
		existing = runWpCli( [ 'user', 'get', login, '--field=ID' ] );
	} catch {
		// The deterministic fixture is created below when it does not exist.
	}
	if ( existing ) {
		const match = existing.match( /(?:^|\n)([1-9][0-9]*)$/u );
		if ( ! match ) {
			throw new Error( 'Could not resolve the E2E user ID.' );
		}
		runWpCli( [
			'user',
			'update',
			match[ 1 ],
			`--user_pass=${ password }`,
		] );
		return Number( match[ 1 ] );
	}

	const created = runWpCli( [
		'user',
		'create',
		login,
		`${ login }@example.test`,
		`--role=${ role }`,
		`--user_pass=${ password }`,
		'--porcelain',
	] );
	const match = created.match( /(?:^|\n)([1-9][0-9]*)$/u );
	if ( ! match ) {
		throw new Error( 'Could not create the E2E user.' );
	}
	return Number( match[ 1 ] );
}

async function submitPasswordLogin(
	page,
	username = ADMIN_USER,
	password = ADMIN_PASSWORD
) {
	const usernameField = page.locator( '#user_login' );
	const passwordField = page.locator( '#user_pass' );
	await usernameField.evaluate( ( field ) =>
		field.setAttribute( 'autocomplete', 'off' )
	);
	await passwordField.evaluate( ( field ) =>
		field.setAttribute( 'autocomplete', 'off' )
	);
	await expect( async () => {
		await passwordField.fill( password );
		await usernameField.fill( username );
		await expect( usernameField ).toHaveValue( username );
		await expect( passwordField ).toHaveValue( password );
	} ).toPass();
	await Promise.all( [
		page.waitForURL( /wp-admin/ ),
		page.locator( '#wp-submit' ).click(),
	] );
}

async function passwordLogin(
	page,
	username = ADMIN_USER,
	password = ADMIN_PASSWORD
) {
	await page.goto( '/wp-login.php' );
	await submitPasswordLogin( page, username, password );
}

async function clearLogin( page ) {
	await page.context().clearCookies();
	await page.goto( '/wp-login.php' );
}

async function confirmPassword( page, password = ADMIN_PASSWORD ) {
	await page.locator( '[data-pwsec-current-password]' ).fill( password );
	await Promise.all( [
		page.waitForNavigation( { waitUntil: 'domcontentloaded' } ),
		page.locator( '[data-pwsec-confirm-password]' ).click(),
	] );
}

async function confirmPasskey( page ) {
	await Promise.all( [
		page.waitForNavigation( { waitUntil: 'domcontentloaded' } ),
		page.locator( '[data-pwsec-confirm-passkey]' ).click(),
	] );
}

async function enrollFromProfile( page, label ) {
	await page.locator( '[data-pwsec-new-label]' ).fill( label );
	await Promise.all( [
		page.waitForLoadState( 'domcontentloaded' ),
		page.locator( '[data-pwsec-add-passkey]' ).click(),
	] );
	await expect(
		page.locator( '[data-pwsec-credential]' ).filter( { hasText: label } )
	).toBeVisible();
}

async function passkeyLogin( page ) {
	await page.context().clearCookies( { name: /^wordpress/u } );
	await page.goto( '/wp-login.php' );
	await Promise.all( [
		page.waitForURL( ( url ) => url.pathname.startsWith( '/wp-admin' ), {
			timeout: 30_000,
		} ),
		page.locator( '[data-pwsec-passkey-submit]' ).click(),
	] );
}

async function pluginState( page ) {
	const root = page.locator( '[data-pwsec-passkeys]' );
	const nonce = await root.getAttribute( 'data-rest-nonce' );
	return page.evaluate( async ( restNonce ) => {
		const response = await fetch( '/?rest_route=/pwsec-e2e/v1/state', {
			headers: {
				'X-WP-Nonce': restNonce,
			},
			credentials: 'same-origin',
		} );
		return response.json();
	}, nonce );
}

async function adminAccess( page ) {
	const root = page.locator( '[data-pwsec-passkeys]' );
	const nonce = await root.getAttribute( 'data-rest-nonce' );
	const userId = Number( await root.getAttribute( 'data-user-id' ) );
	const credential = page.locator( '[data-pwsec-credential]' ).last();
	const recordId =
		0 === ( await credential.count() )
			? null
			: Number( await credential.getAttribute( 'data-credential-id' ) );
	expect( nonce ).toMatch( /^[a-f0-9]+$/u );
	expect( userId ).toBeGreaterThan( 0 );
	return {
		cookies: ( await page.context().cookies() ).filter( ( cookie ) =>
			cookie.name.startsWith( 'wordpress_' )
		),
		nonce,
		recordId,
		userId,
	};
}

async function withAdminAccess( page, access, callback ) {
	const context = page.context();
	const originalCookies = await context.cookies();
	await context.addCookies( access.cookies );
	try {
		return await callback( access.nonce );
	} finally {
		await context.clearCookies();
		if ( originalCookies.length > 0 ) {
			await context.addCookies( originalCookies );
		}
	}
}

async function mutateServerState( page, access, action, payload = {} ) {
	return withAdminAccess( page, access, async ( nonce ) =>
		page.evaluate(
			async ( mutation ) => {
				const response = await fetch(
					'/?rest_route=/pwsec-e2e/v1/mutate',
					{
						method: 'POST',
						credentials: 'same-origin',
						headers: {
							'Content-Type': 'application/json',
							'X-WP-Nonce': mutation.nonce,
						},
						body: JSON.stringify( {
							action: mutation.action,
							...mutation.payload,
						} ),
					}
				);
				const body = await response.json();
				if ( ! response.ok ) {
					throw new Error( JSON.stringify( body ) );
				}
				if ( ! body.token && true !== body.mutated ) {
					throw new Error( 'E2E mutation did not change state.' );
				}
				return body;
			},
			{ action, nonce, payload }
		)
	);
}

async function stateWithAdminAccess( page, access ) {
	return withAdminAccess( page, access, async ( nonce ) =>
		page.evaluate( async ( restNonce ) => {
			const response = await fetch( '/?rest_route=/pwsec-e2e/v1/state', {
				headers: { 'X-WP-Nonce': restNonce },
				credentials: 'same-origin',
			} );
			if ( ! response.ok ) {
				throw new Error( 'Could not read E2E state.' );
			}
			return response.json();
		}, nonce )
	);
}

module.exports = {
	ADMIN_PASSWORD,
	ADMIN_USER,
	adminAccess,
	clearLogin,
	confirmPasskey,
	confirmPassword,
	enrollFromProfile,
	ensureUser,
	mutateServerState,
	passkeyLogin,
	passwordLogin,
	pluginState,
	resetRateLimits,
	resetServerState,
	runWpCli,
	stateWithAdminAccess,
	submitPasswordLogin,
};
