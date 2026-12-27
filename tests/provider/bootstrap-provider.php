<?php
/**
 * Shared WordPress bootstrap for isolated real-provider behavior suites.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

require_once dirname( __DIR__, 2 ) . '/vendor/autoload.php';

define( 'WP_TESTS_PHPUNIT_POLYFILLS_PATH', dirname( __DIR__, 2 ) . '/vendor/yoast/phpunit-polyfills' );

$wp_phpunit_dir = getenv( 'WP_TESTS_DIR' ) ?: getenv( 'WP_PHPUNIT_DIR' ) ?: '';
if ( '' === $wp_phpunit_dir || ! file_exists( $wp_phpunit_dir . '/includes/functions.php' ) ) {
	if ( ! defined( 'WP_TESTS_CONFIG_FILE_PATH' ) ) {
		define( 'WP_TESTS_CONFIG_FILE_PATH', dirname( __DIR__ ) . '/wp-config.php' );
	}

	if ( ! getenv( 'WP_CORE_DIR' ) ) {
		putenv( 'WP_CORE_DIR=' . dirname( __DIR__, 5 ) );
	}

	if ( ! getenv( 'WP_TESTS_DB_HOST' ) ) {
		putenv( 'WP_TESTS_DB_HOST=mysql' );
	}

	if ( ! getenv( 'WP_TESTS_DB_NAME' ) ) {
		putenv( 'WP_TESTS_DB_NAME=wordpress' );
	}

	$wp_phpunit_dir = dirname( __DIR__, 2 ) . '/vendor/wp-phpunit/wp-phpunit';
}

require_once $wp_phpunit_dir . '/includes/functions.php';

tests_add_filter(
	'muplugins_loaded',
	static function (): void {
		if ( 'polylang' === PWSEC_TEST_MULTILINGUAL_PROVIDER && ! defined( 'PLL_ADMIN' ) ) {
			define( 'PLL_ADMIN', true );
		}

		if ( 'multilanguage' === PWSEC_TEST_MULTILINGUAL_PROVIDER ) {
			update_option(
				'pwmlang_settings',
				array(
					'languages'        => array(
						'en' => array(
							'code'        => 'en',
							'locale'      => 'en_US',
							'name'        => 'English',
							'native_name' => 'English',
							'direction'   => 'ltr',
							'position'    => 0,
							'active'      => true,
							'flag'        => 'us',
						),
						'de' => array(
							'code'        => 'de',
							'locale'      => 'de_DE',
							'name'        => 'German',
							'native_name' => 'Deutsch',
							'direction'   => 'ltr',
							'position'    => 1,
							'active'      => true,
							'flag'        => 'ch',
						),
					),
					'default_language'       => 'en',
					'language_mutations'     => array(),
					'retired_language_codes' => array(),
					'post_type_modes'         => array(),
					'taxonomy_modes'          => array(),
				),
				false
			);
		}

		$provider = '';
		foreach ( PWSEC_TEST_MULTILINGUAL_ENTRIES as $entry ) {
			$candidate = WP_PLUGIN_DIR . '/' . $entry;
			if ( is_file( $candidate ) ) {
				$provider = $candidate;
				break;
			}
		}
		if ( '' === $provider ) {
			throw new RuntimeException( 'The mapped multilingual provider entry file is missing.' );
		}

		require $provider;
		require dirname( __DIR__, 2 ) . '/presswow-security.php';
	}
);

require $wp_phpunit_dir . '/includes/bootstrap.php';
