const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const {
	activateFeature,
	createFixturePage,
	createPrivateBrowserPage,
	deactivateFeature,
	openFeatureSettings,
	refreshAdminSession,
	resetSiteAccessState,
	runWpCli,
	saveFeatureSettings,
} = require( './helpers' );

test.describe.configure( { mode: 'serial' } );

test.describe( 'Maintenance Mode and Secret Preview Link', () => {
	let draft;
	let published;

	test.beforeAll( () => {
		runWpCli( [ 'plugin', 'activate', 'presswow-security' ] );
		runWpCli( [ 'theme', 'activate', 'twentytwentyfive' ] );
	} );

	test.beforeEach( () => {
		resetSiteAccessState();
		published = createFixturePage( {
			title: 'PressWOW Published Site Access Fixture',
			status: 'publish',
			content: '<p>Published page marker.</p>',
		} );
		draft = createFixturePage( {
			title: 'PressWOW Draft Site Access Fixture',
			status: 'draft',
			content: '<p>Draft preview marker.</p>',
		} );
	} );

	test.afterEach( () => {
		resetSiteAccessState();
	} );

	test( 'configures maintenance and carries a preview bypass into ordinary navigation', async ( {
		page,
		admin,
		browser,
		baseURL,
		requestUtils,
	} ) => {
		await refreshAdminSession( page, requestUtils );
		await activateFeature(
			page,
			admin,
			'maintenance-mode',
			'Maintenance Mode'
		);
		await activateFeature(
			page,
			admin,
			'secret-preview-link',
			'Secret Preview Link'
		);

		const maintenanceForm = await openFeatureSettings(
			page,
			admin,
			'maintenance-mode',
			'Maintenance Mode'
		);
		await maintenanceForm.getByLabel( 'Enable Maintenance Mode' ).check();
		await maintenanceForm
			.getByLabel( 'Maintenance Message' )
			.fill( 'PressWOW maintenance browser message.' );
		await maintenanceForm.getByLabel( 'Retry-After Delay' ).fill( '120' );
		await maintenanceForm
			.getByLabel( 'Bypass Parameter' )
			.fill( 'open-door' );
		await saveFeatureSettings( page, maintenanceForm );

		const previewLinkResponse = await requestUtils.rest( {
			path: `/pwsec/v1/preview-link/${ draft.id }`,
		} );
		const previewUrl = new URL( previewLinkResponse.url );
		expect( previewUrl.searchParams.get( 'p' ) ).toBe( String( draft.id ) );
		expect( previewUrl.searchParams.get( 'access' ) ).toMatch(
			/^[a-f0-9]{12}$/u
		);
		expect( previewUrl.searchParams.has( 'open-door' ) ).toBe( true );

		const { context, page: anonymous } = await createPrivateBrowserPage(
			browser,
			baseURL
		);
		const blocked = await anonymous.goto( published.link );
		expect( blocked.status() ).toBe( 503 );
		expect( blocked.headers()[ 'retry-after' ] ).toBe( '120' );
		expect( blocked.headers()[ 'cache-control' ] ).toContain( 'no-cache' );
		await expect( anonymous.locator( 'body' ) ).toContainText(
			'PressWOW maintenance browser message.'
		);

		const tokenOnlyUrl = new URL( previewUrl );
		tokenOnlyUrl.searchParams.delete( 'open-door' );
		const tokenOnly = await anonymous.goto(
			`${ tokenOnlyUrl.pathname }${ tokenOnlyUrl.search }`
		);
		expect( tokenOnly.status() ).toBe( 503 );

		const previewed = await anonymous.goto(
			`${ previewUrl.pathname }${ previewUrl.search }`
		);
		expect( previewed.status() ).toBe( 200 );
		await expect( anonymous.locator( 'body' ) ).toContainText(
			'Draft preview marker.'
		);
		const bypassCookie = ( await context.cookies() ).find(
			( cookie ) => 'pwsec_maintenance_bypass' === cookie.name
		);
		expect( bypassCookie ).toEqual(
			expect.objectContaining( {
				httpOnly: true,
				sameSite: 'Lax',
				value: '1',
			} )
		);

		const carried = await anonymous.goto( published.link );
		expect( carried.status() ).toBe( 200 );
		await expect( anonymous.locator( 'body' ) ).toContainText(
			'Published page marker.'
		);
		await context.close();

		const { context: standaloneContext, page: standalone } =
			await createPrivateBrowserPage( browser, baseURL );
		const standaloneBypass = await standalone.goto(
			`${ published.link }&open-door`
		);
		expect( standaloneBypass.status() ).toBe( 200 );
		await expect( standalone.locator( 'body' ) ).toContainText(
			'Published page marker.'
		);
		await standaloneContext.close();

		const { context: legacyContext, page: legacy } =
			await createPrivateBrowserPage( browser, baseURL );
		const legacyBypass = await legacy.goto( `${ published.link }&bypass` );
		expect( legacyBypass.status() ).toBe( 503 );
		await legacyContext.close();

		await deactivateFeature( page, admin, 'maintenance-mode' );
		await deactivateFeature( page, admin, 'secret-preview-link' );

		const { context: inactiveContext, page: inactive } =
			await createPrivateBrowserPage( browser, baseURL );
		const available = await inactive.goto( published.link );
		expect( available.status() ).toBe( 200 );
		await expect( inactive.locator( 'body' ) ).toContainText(
			'Published page marker.'
		);

		const hiddenDraft = await inactive.goto(
			`${ previewUrl.pathname }${ previewUrl.search }`
		);
		expect( hiddenDraft.status() ).toBe( 404 );
		await expect( inactive.locator( 'body' ) ).not.toContainText(
			'Draft preview marker.'
		);
		await inactiveContext.close();
	} );
} );
