const { expect } = require( '@wordpress/e2e-test-utils-playwright' );

async function resetSiteAccessState( requestUtils ) {
	await requestUtils.rest( {
		path: '/pwsec-test/v1/reset',
		method: 'POST',
		data: {
			active_features: [],
			clear_site_access: true,
		},
	} );
}

async function createFixturePage( requestUtils, { title, status, content } ) {
	return requestUtils.rest( {
		path: '/pwsec-test/v1/fixture-page',
		method: 'POST',
		data: { title, status, content },
	} );
}

async function refreshAdminSession( page, requestUtils ) {
	await requestUtils.login();
	const { cookies } = await requestUtils.request.storageState();
	await page.context().clearCookies();
	await page.context().addCookies( cookies );
}

async function activateFeature( page, admin, slug ) {
	await admin.visitAdminPage( 'tools.php' );
	const row = page.locator( `#pwsec-feature-${ slug }` );
	await Promise.all( [
		page.waitForURL( new RegExp( `#pwsec-feature-${ slug }$`, 'u' ) ),
		row.getByRole( 'link', { name: 'Activate' } ).click(),
	] );
	await expect( row ).toHaveClass( /active/ );
}

async function deactivateFeature( page, admin, slug ) {
	await admin.visitAdminPage( 'tools.php' );
	const row = page.locator( `#pwsec-feature-${ slug }` );
	await Promise.all( [
		page.waitForURL( new RegExp( `#pwsec-feature-${ slug }$`, 'u' ) ),
		row.getByRole( 'link', { name: 'Deactivate' } ).click(),
	] );
	await expect( row ).toHaveClass( /inactive/ );
}

async function openFeatureSettings( page, admin, slug ) {
	await admin.visitAdminPage( 'tools.php' );
	const row = page.locator( `#pwsec-feature-${ slug }` );
	const settingsLink = row.locator( `a[href*="pwsec_settings=${ slug }"]` );
	await settingsLink.click();
	await expect( page ).toHaveURL(
		new RegExp( `pwsec_settings=${ slug }.*#pwsec-feature-${ slug }`, 'u' )
	);
	const form = page.locator( '.pwsec-feature-settings-form' );
	await expect( form ).toBeVisible();
	return form;
}

async function saveFeatureSettings( page, form ) {
	await Promise.all( [
		page.waitForURL( /pwsec_saved=1/u ),
		form.locator( 'button[type="submit"], input[type="submit"]' ).click(),
	] );
	await expect( page ).toHaveURL( /pwsec_settings=[^&]+.*pwsec_saved=1/u );
}

async function createPrivateBrowserPage( browser, baseURL ) {
	const context = await browser.newContext( {
		baseURL,
		storageState: { cookies: [], origins: [] },
	} );
	const page = await context.newPage();
	return { context, page };
}

module.exports = {
	activateFeature,
	createFixturePage,
	createPrivateBrowserPage,
	deactivateFeature,
	openFeatureSettings,
	refreshAdminSession,
	resetSiteAccessState,
	saveFeatureSettings,
};
