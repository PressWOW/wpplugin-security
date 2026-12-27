<?php
/**
 * Scoped production dependency integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

final class ScopedDependenciesIntegrationTest extends WP_UnitTestCase {

	public function test_wordpress_test_harness_can_coexist_with_scoped_runtime_dependencies(): void {
		self::assertTrue( pwsec_load_release_autoloader() );
		self::assertTrue( class_exists( 'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential' ) );
		self::assertFalse( class_exists( 'Webauthn\\PublicKeyCredential', false ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\YahnisElsts\\PluginUpdateChecker\\v5\\PucFactory' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\Parsedown' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\PucReadmeParser' ) );
	}

	public function test_shipped_bootstrap_loads_only_scoped_classes_in_clean_process(): void {
		$command = array(
			PHP_BINARY,
		);
		$command[] = PWSEC_PATH . 'tests/fixtures/scoped-runtime-probe.php';
		$command[] = rtrim( PWSEC_PATH, '/' );
		$descriptors = array(
			1 => array( 'pipe', 'w' ),
			2 => array( 'pipe', 'w' ),
		);
		$process = proc_open( $command, $descriptors, $pipes );
		self::assertIsResource( $process );

		$stdout = stream_get_contents( $pipes[1] );
		$stderr = stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );
		$status = proc_close( $process );

		self::assertSame( 0, $status, $stderr );
		$result = json_decode( $stdout, true, 512, JSON_THROW_ON_ERROR );

		self::assertTrue( $result['loaded'] );
		self::assertFalse( $result['webauthn_loaded_by_bootstrap'] );
		self::assertTrue( $result['scoped_loader'] );
		self::assertTrue( $result['scoped_webauthn'] );
		self::assertTrue( $result['scoped_updater_absent'] );
		self::assertTrue( $result['scoped_parsers_absent'] );
		self::assertTrue( $result['scoped_installed'] );
		self::assertTrue( $result['scoped_static_init'] );
		self::assertTrue( $result['unique_composer_init'] );
		self::assertFalse( $result['unprefixed_loader'] );
		self::assertFalse( $result['unprefixed_webauthn'] );
		self::assertTrue( $result['unprefixed_updater_absent'] );
		self::assertFalse( $result['unprefixed_installed'] );
		self::assertSame( array(), $result['unprefixed_composer'] );
		self::assertFalse( $result['scoper_bootstrap_file'] );
	}

	public function test_console_update_checker_initializes_through_native_filters(): void {
		self::assertNotFalse( has_action( 'init', 'pwsec_init_update_checker' ) );

		if ( ! class_exists( 'WP_Screen' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-screen.php';
		}
		if ( ! function_exists( 'set_current_screen' ) ) {
			require_once ABSPATH . 'wp-admin/includes/screen.php';
		}

		if ( class_exists( \PressWOW\Security\Generated\Console_Update_Client::class, false ) ) {
			$state = new ReflectionClass( \PressWOW\Security\Generated\Console_Update_Client::class );
			foreach ( array( 'plugin_file', 'plugin_slug', 'update_uri', 'console_url' ) as $property ) {
				$state->getProperty( $property )->setValue( null, '' );
			}
			remove_filter( 'update_plugins_console.presswow.com', array( \PressWOW\Security\Generated\Console_Update_Client::class, 'filter_update' ), 10 );
			remove_filter( 'plugins_api', array( \PressWOW\Security\Generated\Console_Update_Client::class, 'filter_plugin_information' ), 20 );
			remove_filter( 'upgrader_pre_download', array( \PressWOW\Security\Generated\Console_Update_Client::class, 'filter_pre_download' ), 10 );
		}

		try {
			set_current_screen( 'front' );
			self::assertFalse( is_admin() );

			pwsec_init_update_checker();

			self::assertFalse( has_filter( 'update_plugins_console.presswow.com' ) );
			self::assertFalse( has_filter( 'plugins_api' ) );
			self::assertFalse( has_filter( 'upgrader_pre_download' ) );

			set_current_screen( 'dashboard' );
			self::assertTrue( is_admin() );

			pwsec_init_update_checker();

			self::assertNotFalse( has_filter( 'update_plugins_console.presswow.com' ) );
			self::assertNotFalse( has_filter( 'plugins_api' ) );
			self::assertNotFalse( has_filter( 'upgrader_pre_download' ) );
			self::assertFalse( has_filter( 'site_transient_update_plugins' ) );
		} finally {
			set_current_screen( 'front' );
		}
	}
}
