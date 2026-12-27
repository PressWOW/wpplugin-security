const defaultConfig = require( '@wordpress/scripts/config/webpack.config' );
const path = require( 'path' );

module.exports = {
	...defaultConfig,
	entry: {
		'features/secret-preview-link/build/editor/index':
			'./features/secret-preview-link/src/js/editor/index.js',
		'features/passkeys/build/login/index':
			'./features/passkeys/src/js/login/index.js',
		'features/passkeys/build/profile/index':
			'./features/passkeys/src/js/profile/index.js',
	},
	output: {
		...defaultConfig.output,
		path: path.resolve( __dirname ),
		clean: false,
	},
};
