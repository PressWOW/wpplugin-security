const { expect } = require( '@wordpress/e2e-test-utils-playwright' );

/**
 * Attach uncaught pageerror and failed PressWOW asset guards to a Playwright page.
 *
 * @param {import('@playwright/test').Page} page
 * @param {{ ignoreUrls?: RegExp[] }}       [options]
 */
function attachRuntimeGuards( page, { ignoreUrls = [] } = {} ) {
	const pageErrors = [];
	const failedAssets = [];

	const isIgnored = ( url ) =>
		ignoreUrls.some( ( pattern ) => pattern.test( url ) );

	const onPageError = ( error ) => {
		pageErrors.push( error.message || String( error ) );
	};

	const onRequestFailed = ( request ) => {
		const url = request.url();
		const reason = request.failure()?.errorText || 'failed';
		if ( reason === 'net::ERR_ABORTED' || isIgnored( url ) ) {
			return;
		}
		if ( url.includes( '/wp-content/plugins/presswow-security/' ) ) {
			failedAssets.push( `${ url } (${ reason })` );
		}
	};

	const onResponse = ( response ) => {
		const url = response.url();
		if (
			response.status() >= 400 &&
			url.includes( '/wp-content/plugins/presswow-security/' ) &&
			! isIgnored( url )
		) {
			failedAssets.push( `${ response.status() } ${ url }` );
		}
	};

	page.on( 'pageerror', onPageError );
	page.on( 'requestfailed', onRequestFailed );
	page.on( 'response', onResponse );

	return {
		assertClean() {
			expect( pageErrors, 'Unexpected uncaught page errors' ).toEqual(
				[]
			);
			expect(
				failedAssets,
				'Unexpected failed PressWOW Security assets'
			).toEqual( [] );
		},
		detach() {
			page.off( 'pageerror', onPageError );
			page.off( 'requestfailed', onRequestFailed );
			page.off( 'response', onResponse );
		},
	};
}

module.exports = {
	attachRuntimeGuards,
};
