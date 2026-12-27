const baseConfig = require( '@wordpress/scripts/config/playwright.config' );

const useManagedWpEnv = process.env.PRESSWOW_E2E_MANAGED_WP_ENV !== '1';

module.exports = {
	...baseConfig,
	testDir: './tests/e2e',
	testIgnore: process.env.PWSEC_RELEASE_ROOT
		? []
		: [ '**/release-artifact.spec.js' ],
	fullyParallel: false,
	workers: 1,
	retries: process.env.CI ? 1 : 0,
	timeout: 90_000,
	expect: {
		timeout: 15_000,
	},
	reporter: process.env.CI
		? [ [ 'line' ], [ 'html', { open: 'never' } ] ]
		: [ [ 'list' ], [ 'html', { open: 'never' } ] ],
	webServer: useManagedWpEnv
		? {
				...baseConfig.webServer,
				command:
					'npm run wp-env -- --config=.wp-env.test.json start --update',
				port: 8989,
				timeout: 180_000,
			}
		: undefined,
	use: {
		...baseConfig.use,
		baseURL: process.env.WP_BASE_URL || 'http://localhost:8989',
		actionTimeout: 20_000,
		navigationTimeout: 30_000,
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure',
		video: 'retain-on-failure',
	},
};
