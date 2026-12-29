const { test, expect } = require( '@wordpress/e2e-test-utils-playwright' );
const { attachRuntimeGuards } = require( '../../helpers/runtime-guards' );
const {
	activateFeature,
	createFixturePage,
	createPrivateBrowserPage,
	deactivateFeature,
	openFeatureSettings,
	refreshAdminSession,
	resetSiteAccessState,
	saveFeatureSettings,
} = require( './helpers' );

test.describe( 'Maintenance Mode and Secret Preview Link', () => {
	let draft;
	let published;
	let guards;

	test.beforeEach( async ( { page, requestUtils } ) => {
		await resetSiteAccessState( requestUtils );
		guards = attachRuntimeGuards( page );
		published = await createFixturePage( requestUtils, {
			title: 'PressWOW Published Site Access Fixture',
			status: 'publish',
			content: '<p>Published page marker.</p>',
		} );
		draft = await createFixturePage( requestUtils, {
			title: 'PressWOW Draft Site Access Fixture',
			status: 'draft',
			content: '<p>Draft preview marker.</p>',
		} );
	} );

	test.afterEach( async ( { requestUtils } ) => {
		guards?.assertClean();
		guards?.detach();
		guards = null;
		await resetSiteAccessState( requestUtils );
	} );

	test( 'configures maintenance, enforces REST and Passkeys exemption, and carries preview bypass', async ( {
		page,
		admin,
		browser,
		baseURL,
		requestUtils,
	} ) => {
		await refreshAdminSession( page, requestUtils );
		await activateFeature( page, admin, 'passkeys' );
		await activateFeature( page, admin, 'maintenance-mode' );
		await activateFeature( page, admin, 'secret-preview-link' );

		const form = await openFeatureSettings(
			page,
			admin,
			'maintenance-mode'
		);
		await form
			.locator( 'input[name="settings[pwsec_maintenance_mode_enabled]"]' )
			.check();
		await form
			.locator(
				'textarea[name="settings[pwsec_maintenance_mode_message]"]'
			)
			.fill( 'PressWOW maintenance browser message.' );
		await form
			.locator(
				'input[name="settings[pwsec_maintenance_mode_retry_after]"]'
			)
			.fill( '120' );
		await form
			.locator(
				'input[name="settings[pwsec_maintenance_mode_bypass_parameter]"]'
			)
			.fill( 'open-door' );
		await saveFeatureSettings( page, form );

		// Logged-in admin bypasses maintenance on the frontend.
		const adminView = await page.goto( published.link );
		expect( adminView.status() ).toBe( 200 );
		await expect( page.locator( 'body' ) ).toContainText(
			'Published page marker.'
		);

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
		const anonGuards = attachRuntimeGuards( anonymous );
		try {
			const blocked = await anonymous.goto( published.link );
			expect( blocked.status() ).toBe( 503 );
			expect( blocked.headers()[ 'retry-after' ] ).toBe( '120' );
			expect( blocked.headers()[ 'cache-control' ] ).toContain(
				'no-cache'
			);
			await expect( anonymous.locator( 'body' ) ).toContainText(
				'PressWOW maintenance browser message.'
			);

			// Anonymous REST is blocked with 503 while Passkeys auth start stays exempt without bypass cookie.
			const restCheck = await anonymous.evaluate( async () => {
				const postsRes = await fetch( '/wp-json/wp/v2/posts' );
				const passkeyRes = await fetch(
					'/wp-json/pwsec/v1/passkeys/authentication/start',
					{
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: '{}',
					}
				);
				return {
					postsStatus: postsRes.status,
					postsRetryAfter: postsRes.headers.get( 'retry-after' ),
					passkeyStatus: passkeyRes.status,
				};
			} );
			expect( restCheck ).toEqual( {
				postsStatus: 503,
				postsRetryAfter: '120',
				passkeyStatus: 200,
			} );
			expect(
				( await context.cookies() ).some(
					( c ) => 'pwsec_maintenance_bypass' === c.name
				)
			).toBe( false );

			const tokenOnlyUrl = new URL( previewUrl );
			tokenOnlyUrl.searchParams.delete( 'open-door' );
			expect(
				(
					await anonymous.goto(
						`${ tokenOnlyUrl.pathname }${ tokenOnlyUrl.search }`
					)
				).status()
			).toBe( 503 );

			// Valid preview link sets bypass cookie, renders draft, and emits noindex + no-cache headers.
			const previewed = await anonymous.goto(
				`${ previewUrl.pathname }${ previewUrl.search }`
			);
			expect( previewed.status() ).toBe( 200 );
			expect( previewed.headers()[ 'x-robots-tag' ] ).toBe(
				'noindex, nofollow'
			);
			expect( previewed.headers()[ 'cache-control' ] ).toContain(
				'no-cache'
			);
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

			// Bypass cookie carries into ordinary navigation; tampered preview token returns 404 without leaking draft.
			expect( ( await anonymous.goto( published.link ) ).status() ).toBe(
				200
			);
			const tampered = await anonymous.goto(
				`/?p=${ draft.id }&access=000000000000`
			);
			expect( tampered.status() ).toBe( 404 );
			await expect( anonymous.locator( 'body' ) ).not.toContainText(
				'Draft preview marker.'
			);
			anonGuards.assertClean();
		} finally {
			anonGuards.detach();
			await context.close();
		}

		// Standalone custom bypass works; old default bypass parameter is blocked.
		for ( const [ query, expectedStatus ] of [
			[ 'open-door', 200 ],
			[ 'bypass', 503 ],
		] ) {
			const { context: ctx, page: p } = await createPrivateBrowserPage(
				browser,
				baseURL
			);
			const g = attachRuntimeGuards( p );
			try {
				expect(
					(
						await p.goto( `${ published.link }&${ query }` )
					).status()
				).toBe( expectedStatus );
				g.assertClean();
			} finally {
				g.detach();
				await ctx.close();
			}
		}

		// Deactivating restores normal public access and hides draft preview.
		await deactivateFeature( page, admin, 'maintenance-mode' );
		await deactivateFeature( page, admin, 'secret-preview-link' );

		const { context: inactiveCtx, page: inactive } =
			await createPrivateBrowserPage( browser, baseURL );
		const inactiveGuards = attachRuntimeGuards( inactive );
		try {
			expect( ( await inactive.goto( published.link ) ).status() ).toBe(
				200
			);
			const hiddenDraft = await inactive.goto(
				`${ previewUrl.pathname }${ previewUrl.search }`
			);
			expect( hiddenDraft.status() ).toBe( 404 );
			await expect( inactive.locator( 'body' ) ).not.toContainText(
				'Draft preview marker.'
			);
			inactiveGuards.assertClean();
		} finally {
			inactiveGuards.detach();
			await inactiveCtx.close();
		}
	} );
} );
