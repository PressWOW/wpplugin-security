const { expect } = require( '@wordpress/e2e-test-utils-playwright' );

const ADMIN_USER = 'admin';
const ADMIN_PASSWORD = 'password';

async function resetServerState( requestUtils, options = {} ) {
	await requestUtils.rest( {
		path: '/pwsec-test/v1/reset',
		method: 'POST',
		data: options,
	} );
}

async function resetRateLimits( requestUtils ) {
	await resetServerState( requestUtils, { rate_limits_only: true } );
}

async function clearRecentAuth( requestUtils, login = ADMIN_USER ) {
	await resetServerState( requestUtils, { clear_recent_auth: login } );
}

async function ensureUser(
	requestUtils,
	login,
	password,
	role = 'subscriber'
) {
	const result = await requestUtils.rest( {
		path: '/pwsec-test/v1/ensure-user',
		method: 'POST',
		data: { login, password, role },
	} );
	return Number( result.id );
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

async function confirmPassword( page, password = ADMIN_PASSWORD ) {
	await page.locator( '[data-pwsec-current-password]' ).fill( password );
	await Promise.all( [
		page.waitForNavigation( { waitUntil: 'load' } ),
		page.locator( '[data-pwsec-confirm-password]' ).click(),
	] );
}

async function confirmPasskey( page ) {
	await Promise.all( [
		page.waitForNavigation( { waitUntil: 'load' } ),
		page.locator( '[data-pwsec-confirm-passkey]' ).click(),
	] );
}

async function enrollFromProfile( page, label ) {
	await page.locator( '[data-pwsec-new-label]' ).fill( label );
	await Promise.all( [
		page.waitForNavigation( { waitUntil: 'load' } ),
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

async function pluginState( requestUtils ) {
	return requestUtils.rest( {
		path: '/pwsec-e2e/v1/state',
		method: 'GET',
	} );
}

async function mutateServerState( requestUtils, action, payload = {} ) {
	return requestUtils.rest( {
		path: '/pwsec-e2e/v1/mutate',
		method: 'POST',
		data: { action, ...payload },
	} );
}

async function credentialMeta( page ) {
	const root = page.locator( '[data-pwsec-passkeys]' );
	const userId = Number( await root.getAttribute( 'data-user-id' ) );
	const credential = page.locator( '[data-pwsec-credential]' ).last();
	const recordId =
		0 === ( await credential.count() )
			? null
			: Number( await credential.getAttribute( 'data-credential-id' ) );
	return { recordId, userId };
}

module.exports = {
	ADMIN_PASSWORD,
	ADMIN_USER,
	clearRecentAuth,
	confirmPasskey,
	confirmPassword,
	credentialMeta,
	enrollFromProfile,
	ensureUser,
	mutateServerState,
	passkeyLogin,
	passwordLogin,
	pluginState,
	resetRateLimits,
	resetServerState,
	submitPasswordLogin,
};
