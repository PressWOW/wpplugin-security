const path = require( 'path' );
const { execFileSync } = require( 'child_process' );
const { expect } = require( '@wordpress/e2e-test-utils-playwright' );

const PLUGIN_ROOT = path.resolve( __dirname, '../../../..' );
const WP_ENV_CONFIG = process.env.WP_ENV_CONFIG || '.wp-env.test.json';

function runWpCli( args ) {
	return execFileSync(
		'npm',
		[
			'run',
			'wp-env',
			'--',
			`--config=${ WP_ENV_CONFIG }`,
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

function resetSiteAccessState() {
	runWpCli( [
		'eval',
		`
update_option( 'pwsec_active_features', array(), false );
delete_option( 'pwsec_feature_maintenance_mode_settings' );
delete_option( 'pwsec_feature_secret_preview_link_settings' );
$fixture_ids = get_posts(
	array(
		'post_type'      => 'page',
		'post_status'    => 'any',
		'posts_per_page' => -1,
		'fields'         => 'ids',
		'meta_key'       => '_pwsec_e2e_site_access_fixture',
		'meta_value'     => '1',
	)
);
foreach ( $fixture_ids as $fixture_id ) {
	wp_delete_post( (int) $fixture_id, true );
}
`,
	] );
}

async function activateFeature( page, admin, slug, label ) {
	await admin.visitAdminPage( 'tools.php' );
	const row = page.locator( `#pwsec-feature-${ slug }` );
	await expect( row ).toContainText( label );
	await Promise.all( [
		page.waitForURL( new RegExp( `#pwsec-feature-${ slug }$`, 'u' ) ),
		row.getByRole( 'link', { name: 'Activate' } ).click(),
	] );
	await expect(
		row.getByRole( 'link', { name: 'Deactivate' } )
	).toBeVisible();
}

function createFixturePage( { title, status, content } ) {
	const created = runWpCli( [
		'post',
		'create',
		'--post_type=page',
		`--post_status=${ status }`,
		`--post_title=${ title }`,
		`--post_content=${ content }`,
		'--porcelain',
	] );
	const match = created.match( /(?:^|\n)([1-9][0-9]*)$/u );
	const postId = match ? Number( match[ 1 ] ) : 0;

	if ( ! Number.isInteger( postId ) || postId < 1 ) {
		throw new Error( 'Could not create the site-access fixture page.' );
	}

	runWpCli( [
		'post',
		'meta',
		'add',
		String( postId ),
		'_pwsec_e2e_site_access_fixture',
		'1',
	] );

	return {
		id: postId,
		link: `/?page_id=${ postId }`,
	};
}

async function refreshAdminSession( page, requestUtils ) {
	await requestUtils.login();
	const { cookies } = await requestUtils.request.storageState();
	await page.context().clearCookies();
	await page.context().addCookies( cookies );
}

async function openFeatureSettings( page, admin, slug, label ) {
	await admin.visitAdminPage( 'tools.php' );
	await expect(
		page
			.locator( '#menu-tools' )
			.getByRole( 'link', { name: 'Available Tools' } )
	).toBeVisible();

	const row = page.locator( `#pwsec-feature-${ slug }` );
	await expect( row ).toContainText( label );
	await expect(
		row.getByRole( 'link', { name: 'Deactivate' } )
	).toBeVisible();

	const settingsLink = row.getByRole( 'link', { name: 'Settings' } );
	await expect( settingsLink ).toHaveAttribute(
		'href',
		new RegExp( `pwsec_settings=${ slug }`, 'u' )
	);
	await settingsLink.click();
	await expect( page ).toHaveURL(
		new RegExp( `pwsec_settings=${ slug }.*#pwsec-feature-${ slug }`, 'u' )
	);

	const form = page.locator( '.pwsec-feature-settings-form' );
	await expect( form ).toBeVisible();
	await expect(
		form.getByRole( 'button', { name: 'Save Settings' } )
	).toBeVisible();

	return form;
}

async function saveFeatureSettings( page, form ) {
	await Promise.all( [
		page.waitForURL( /pwsec_saved=1/u ),
		form.getByRole( 'button', { name: 'Save Settings' } ).click(),
	] );
	await expect( page ).toHaveURL( /pwsec_settings=[^&]+.*pwsec_saved=1/u );
}

async function deactivateFeature( page, admin, slug ) {
	await admin.visitAdminPage( 'tools.php' );
	const row = page.locator( `#pwsec-feature-${ slug }` );
	await Promise.all( [
		page.waitForURL( new RegExp( `#pwsec-feature-${ slug }$`, 'u' ) ),
		row.getByRole( 'link', { name: 'Deactivate' } ).click(),
	] );
	await expect( row.getByRole( 'link', { name: 'Activate' } ) ).toBeVisible();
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
	runWpCli,
	saveFeatureSettings,
};
