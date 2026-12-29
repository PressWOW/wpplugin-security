<?php
/**
 * Foundation integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_List_Page;
use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\Feature_Loader;
use PressWOW\Security\Features\Passkeys\Feature;
use PressWOW\Security\Plugin;

final class FoundationIntegrationTest extends WP_UnitTestCase {

	private const MAINTENANCE_OPTION = 'pwsec_feature_maintenance_mode_settings';

	public function set_up(): void {
		parent::set_up();
		delete_option( 'pwsec_active_features' );
		delete_option( 'pwsec_feature_sample_feature_settings' );
		delete_option( 'pwsec_feature_malformed_settings' );
		delete_option( self::MAINTENANCE_OPTION );
		$_GET     = array();
		$_POST    = array();
		$_REQUEST = array();
	}

	public function tear_down(): void {
		delete_option( 'pwsec_feature_sample_feature_settings' );
		delete_option( 'pwsec_feature_malformed_settings' );
		delete_option( self::MAINTENANCE_OPTION );
		$_GET     = array();
		$_POST    = array();
		$_REQUEST = array();
		parent::tear_down();
	}

	public function test_wordpress_coexists_with_scoped_dependencies_and_idempotent_plugin_init(): void {
		self::assertTrue( \PressWOW\Security\Generated\Plugin_Kernel::load_autoloader() );
		self::assertTrue( class_exists( 'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential' ) );
		self::assertFalse( class_exists( 'Webauthn\\PublicKeyCredential', false ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\YahnisElsts\\PluginUpdateChecker\\v5\\PucFactory' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\Parsedown' ) );

		$plugin = Plugin::instance();
		$plugin->init();
		$manager = $plugin->get_service( 'feature_manager' );
		$plugin->init();
		self::assertSame( $manager, $plugin->get_service( 'feature_manager' ) );
	}

	public function test_inactive_and_active_feature_loading_leaves_inactive_hooks_absent(): void {
		Feature::unschedule_cleanup();
		$GLOBALS['wp_rest_server'] = null;
		$inactive_loader           = new Feature_Loader( new Feature_Manager() );
		$inactive_loader->register_hooks();
		do_action( 'rest_api_init', rest_get_server() );

		self::assertNull( $inactive_loader->get_loaded_feature( 'passkeys' ) );
		self::assertArrayNotHasKey( '/pwsec/v1/passkeys/registration/start', rest_get_server()->get_routes() );
		self::assertArrayNotHasKey( '/pwsec/v1/passkeys/authentication/start', rest_get_server()->get_routes() );
		self::assertFalse( has_action( 'show_user_profile' ) );
		self::assertFalse( has_action( 'edit_user_profile' ) );
		self::assertFalse( has_action( 'login_enqueue_scripts' ) );
		self::assertFalse( has_action( 'login_form' ) );
		self::assertFalse( wp_next_scheduled( Feature::CLEANUP_HOOK ) );
		$GLOBALS['wp_rest_server'] = null;

		update_option( 'pwsec_active_features', array( 'passkeys' ) );
		$active_loader = new Feature_Loader( new Feature_Manager() );
		$active_loader->register_hooks();
		self::assertInstanceOf( Feature::class, $active_loader->get_loaded_feature( 'passkeys' ) );
	}

	public function test_passkeys_activation_validates_origin_and_rolls_back_on_failure(): void {
		$admin_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $admin_id );
		$_GET = array(
			'pwsec_action'  => 'activate',
			'pwsec_feature' => 'passkeys',
			'_wpnonce'      => wp_create_nonce( 'pwsec_activate_passkeys' ),
		);

		$invalid_home = static fn(): string => 'http://example.org';
		add_filter( 'home_url', $invalid_home );
		$failed_manager = new Feature_Manager();
		try {
			$redirect = $this->capture_redirect(
				static fn() => ( new Feature_List_Page( $failed_manager, new Feature_Settings() ) )->handle_actions()
			);
		} finally {
			remove_filter( 'home_url', $invalid_home );
		}

		self::assertFalse( $failed_manager->is_active( 'passkeys' ) );
		parse_str( (string) wp_parse_url( $redirect, PHP_URL_QUERY ), $redirect_args );
		self::assertSame( 'failed', $redirect_args['pwsec_passkeys_activation'] ?? null );

		$ok_manager = new Feature_Manager();
		$redirect   = $this->capture_redirect(
			static fn() => ( new Feature_List_Page( $ok_manager, new Feature_Settings() ) )->handle_actions()
		);
		self::assertTrue( $ok_manager->is_active( 'passkeys' ) );
		self::assertSame( admin_url( 'tools.php' ) . '#pwsec-feature-passkeys', $redirect );
	}

	public function test_passkeys_origin_notice_defers_gettext_until_admin_notices(): void {
		$invalid_home = static fn(): string => 'http://example.org';
		$translations = array();
		$gettext_spy  = static function ( string $translation, string $text, string $domain ) use ( &$translations ): string {
			if ( 'presswow-security' === $domain ) {
				$translations[] = $text;
			}
			return $translation;
		};
		add_filter( 'home_url', $invalid_home );
		add_filter( 'gettext', $gettext_spy, 10, 3 );

		try {
			$feature = new Feature();
			self::assertSame( array(), $translations );
			$feature->register_hooks();
			self::assertSame( array(), $translations );
			ob_start();
			do_action( 'admin_notices' );
			$notice = (string) ob_get_clean();

			self::assertNotEmpty( $translations );
			self::assertStringContainsString( 'notice-error', $notice );
		} finally {
			remove_filter( 'gettext', $gettext_spy, 10 );
			remove_filter( 'home_url', $invalid_home );
		}
	}

	public function test_feature_manager_prunes_duplicates_and_autoloads_active_features(): void {
		global $wpdb;
		update_option( 'pwsec_active_features', array( 'passkeys', 'passkeys', 'unknown' ), false );
		$manager = new Feature_Manager();

		self::assertSame( array( 'passkeys' ), $manager->get_active_slugs() );
		self::assertTrue( $manager->activate( 'maintenance-mode' ) );
		self::assertSame( array( 'passkeys', 'maintenance-mode' ), get_option( 'pwsec_active_features' ) );
		self::assertSame( 'on', $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", 'pwsec_active_features' ) ) );
	}

	public function test_plugin_applies_rest_no_store_headers_and_unschedules_crons_on_deactivate(): void {
		$plugin    = Plugin::instance();
		$server    = rest_get_server();
		$pwsec_res = new WP_REST_Response( array( 'url' => 'https://example.test' ), 200 );
		$filtered  = $plugin->add_rest_no_store_headers( $pwsec_res, $server, new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/1' ) );
		self::assertSame( 'no-store, private', $filtered->get_headers()['Cache-Control'] ?? null );
		self::assertSame( 'no-cache', $filtered->get_headers()['Pragma'] ?? null );

		$other_res = new WP_REST_Response( array(), 200 );
		$plugin->add_rest_no_store_headers( $other_res, $server, new WP_REST_Request( 'GET', '/wp/v2/posts' ) );
		self::assertSame( array(), $other_res->get_headers() );

		$hooks = array(
			'pwsec_passkey_daily_cleanup',
			'pwsec_passkey_daily_cleanup_follow_up',
		);
		foreach ( $hooks as $hook ) {
			wp_schedule_single_event( time() + 600, $hook, array( 42 ) );
			self::assertNotFalse( wp_next_scheduled( $hook, array( 42 ) ) );
		}

		pwsec_deactivate();

		foreach ( $hooks as $hook ) {
			self::assertFalse( wp_next_scheduled( $hook, array( 42 ) ), $hook );
		}
	}

	public function test_feature_settings_sanitization_escaping_non_autoload_and_omitted_fields(): void {
		$settings = new Feature_Settings();
		$feature  = array( 'path' => PWSEC_PATH . 'tests/fixtures/settings-schema/' );

		self::assertTrue( $settings->has_settings( $feature ) );
		self::assertFalse( $settings->has_settings( array( 'path' => PWSEC_PATH . 'features/passkeys/' ) ) );
		self::assertSame( 'pwsec_feature_samplefeature_settings', $settings->get_option_name( 'Sample Feature!' ) );

		$defaults = $settings->get_settings( 'sample-feature', $feature );
		self::assertTrue( $defaults['enabled'] );
		self::assertSame( array( 'email' ), $defaults['channels'] );

		// Disable autoload even when saving identical values.
		$option_name = $settings->get_option_name( 'sample-feature' );
		add_option( $option_name, $defaults, '', true );
		self::assertArrayHasKey( $option_name, wp_load_alloptions( true ) );
		$settings->save( 'sample-feature', $feature, $defaults );
		self::assertArrayNotHasKey( $option_name, wp_load_alloptions( true ) );

		update_option( $option_name, array( 'future_key' => 'keep' ), true );
		$settings->save(
			'sample-feature',
			$feature,
			array(
				'summary'    => "<b>First</b>\nSecond",
				'attempts'   => 99,
				'contact'    => 'admin@example.org',
				'endpoint'   => 'https://example.org/callback?ok=1',
				'start_time' => '<b>12:30</b>',
				'channels'   => array( '<b>email</b>', 'sms', 'unknown' ),
				'mode'       => 'not-a-choice',
				'delivery'   => 'digest',
				'label'      => '<script>alert(1)</script>Security',
				'unknown'    => 'discard me',
			)
		);

		$saved = $settings->get_settings( 'sample-feature', $feature );
		self::assertFalse( $saved['enabled'], 'Omitted boolean saves as false.' );
		self::assertSame( "First\nSecond", $saved['summary'] );
		self::assertSame( 10, $saved['attempts'] );
		self::assertSame( 'admin@example.org', $saved['contact'] );
		self::assertSame( 'https://example.org/callback?ok=1', $saved['endpoint'] );
		self::assertSame( '12:30', $saved['start_time'] );
		self::assertSame( array( 'email', 'sms' ), $saved['channels'] );
		self::assertSame( 'safe', $saved['mode'] );
		self::assertSame( 'digest', $saved['delivery'] );
		self::assertSame( 'Security', $saved['label'] );
		self::assertSame( 'keep', get_option( $option_name )['future_key'] );
		self::assertArrayNotHasKey( 'unknown', get_option( $option_name ) );
		self::assertArrayNotHasKey( $option_name, wp_load_alloptions() );
		self::assertSame( 10, Feature_Settings::get_int( $option_name, 'attempts' ) );
		self::assertSame( 'fallback', Feature_Settings::get_value( $option_name, 'missing', 'fallback' ) );

		// Omitted checkbox group saves as empty; min clamping applies.
		$settings->save( 'sample-feature', $feature, array( 'attempts' => 0 ) );
		$clamped = $settings->get_settings( 'sample-feature', $feature );
		self::assertSame( 2, $clamped['attempts'] );
		self::assertSame( array(), $clamped['channels'] );

		ob_start();
		$settings->render_form( 'sample-feature', $feature, 'https://example.org/wp-admin/tools.php?unsafe=<script>' );
		$html = (string) ob_get_clean();
		self::assertStringNotContainsString( '<script>', $html );
		self::assertStringContainsString( 'name="settings[enabled]"', $html );
		self::assertStringContainsString( 'name="settings[channels][]"', $html );
	}

	public function test_feature_settings_ignore_malformed_schema_and_array_inputs_without_warnings(): void {
		$settings = new Feature_Settings();
		$feature  = array( 'path' => PWSEC_PATH . 'tests/fixtures/malformed-settings-schema/' );
		$warnings = array();
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Captures schema warnings as assertions.
		set_error_handler(
			static function ( int $severity, string $message ) use ( &$warnings ): bool {
				$warnings[] = $severity . ': ' . $message;
				return true;
			}
		);

		try {
			$defaults = $settings->get_settings( 'malformed', $feature );
			$settings->save(
				'malformed',
				$feature,
				array(
					'safe_text'     => array( 'submitted array' ),
					'safe_number'   => array( 9 ),
					'safe_checkbox' => array( 'safe', array( 'bad' ) ),
					'safe_select'   => array( 'safe' ),
				)
			);
			ob_start();
			$settings->render_form( 'malformed', $feature, admin_url( 'tools.php' ) );
			$html = (string) ob_get_clean();
		} finally {
			restore_error_handler();
		}

		self::assertSame( array(), $warnings );
		self::assertSame( array( 'safe_text', 'safe_number', 'safe_checkbox', 'safe_select' ), array_keys( $defaults ) );
		$saved = get_option( 'pwsec_feature_malformed_settings' );
		self::assertSame( '', $saved['safe_text'] );
		self::assertSame( 0, $saved['safe_number'] );
		self::assertSame( array( 'safe' ), $saved['safe_checkbox'] );
		self::assertSame( '', $saved['safe_select'] );
		self::assertStringNotContainsString( 'Array', $html );
	}

	public function test_feature_list_page_gates_settings_accordion_and_enforces_caps_and_nonces(): void {
		$admin_id      = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$subscriber_id = self::factory()->user->create( array( 'role' => 'subscriber' ) );

		// Inactive feature hides accordion and rejects saves; activate/deactivate enforce caps & nonce.
		wp_set_current_user( $subscriber_id );
		$_GET = array(
			'pwsec_action'  => 'activate',
			'pwsec_feature' => 'maintenance-mode',
			'_wpnonce'      => wp_create_nonce( 'pwsec_activate_maintenance-mode' ),
		);
		( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions();
		self::assertFalse( ( new Feature_Manager() )->is_active( 'maintenance-mode' ) );

		wp_set_current_user( $admin_id );
		$_GET['_wpnonce'] = 'invalid';
		$activate_died    = false;
		try {
			( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions();
		} catch ( WPDieException ) {
			$activate_died = true;
		}
		self::assertTrue( $activate_died );
		$_GET = array();

		$_GET['pwsec_settings'] = 'maintenance-mode';
		ob_start();
		( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->render_tool_box();
		self::assertStringNotContainsString( 'pwsec-settings-accordion', (string) ob_get_clean() );

		$_POST = array(
			'pwsec_save_settings' => '1',
			'pwsec_feature'       => 'maintenance-mode',
			'_wpnonce'            => wp_create_nonce( 'pwsec_save_settings_maintenance-mode' ),
			'settings'            => array( 'pwsec_maintenance_mode_enabled' => '1' ),
		);
		( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions();
		self::assertFalse( get_option( self::MAINTENANCE_OPTION, false ) );

		// Activate maintenance-mode: subscriber, unknown feature, and array slug are all rejected.
		update_option( 'pwsec_active_features', array( 'maintenance-mode' ) );
		wp_set_current_user( $subscriber_id );
		( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions();
		self::assertFalse( get_option( self::MAINTENANCE_OPTION, false ) );

		wp_set_current_user( $admin_id );
		foreach ( array( 'unknown', array( 'maintenance-mode' ) ) as $bad_slug ) {
			$_POST['pwsec_feature'] = $bad_slug;
			( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions();
		}
		self::assertFalse( get_option( self::MAINTENANCE_OPTION, false ) );

		// Invalid nonce fails closed via wp_die.
		$_POST['pwsec_feature'] = 'maintenance-mode';
		$_POST['_wpnonce']      = 'invalid';
		$died                   = false;
		try {
			( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions();
		} catch ( WPDieException ) {
			$died = true;
		}
		self::assertTrue( $died );

		// Valid administrator save discards unknown keys, keeps non-autoload, and redirects to open accordion.
		$_POST    = array(
			'pwsec_save_settings' => '1',
			'pwsec_feature'       => 'maintenance-mode',
			'_wpnonce'            => wp_create_nonce( 'pwsec_save_settings_maintenance-mode' ),
			'settings'            => array(
				'pwsec_maintenance_mode_enabled' => '1',
				'unknown'                        => 'discard me',
			),
		);
		$_REQUEST = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Test request hydration.
		$redirect = $this->capture_redirect(
			static fn() => ( new Feature_List_Page( new Feature_Manager(), new Feature_Settings() ) )->handle_actions()
		);

		self::assertTrue( Feature_Settings::get_value( self::MAINTENANCE_OPTION, 'pwsec_maintenance_mode_enabled' ) );
		self::assertArrayNotHasKey( 'unknown', get_option( self::MAINTENANCE_OPTION ) );
		self::assertArrayNotHasKey( self::MAINTENANCE_OPTION, wp_load_alloptions() );
		self::assertStringContainsString( 'tools.php?pwsec_settings=maintenance-mode&pwsec_saved=1', $redirect );
		self::assertStringEndsWith( '#pwsec-feature-maintenance-mode', $redirect );
	}

	private function capture_redirect( callable $action ): string {
		$redirect = '';
		$trap     = static function ( string $location ) use ( &$redirect ): string {
			$redirect = $location;
			throw new RuntimeException( 'redirect trapped' );
		};
		add_filter( 'wp_redirect', $trap, 20 );
		try {
			$action();
			self::fail( 'Expected wp_redirect to fire.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'redirect trapped', $exception->getMessage() );
		} finally {
			remove_filter( 'wp_redirect', $trap, 20 );
		}
		return $redirect;
	}
}
