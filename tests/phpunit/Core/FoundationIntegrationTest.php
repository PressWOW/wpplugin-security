<?php
/**
 * Foundation integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Admin\Feature_List_Page;
use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\Feature_Loader;
use PressWOW\Security\Features\Passkeys\Feature;
use PressWOW\Security\Plugin;

final class FoundationIntegrationTest extends WP_UnitTestCase {

	public function set_up(): void {
		parent::set_up();
		delete_option( 'pwsec_active_features' );
		delete_option( 'pwsec_feature_sample_feature_settings' );
		delete_option( 'pwsec_feature_malformed_settings' );
		delete_option( 'pwsec_active_features_autoload_version' );
		$_GET     = array();
		$_POST    = array();
		$_REQUEST = array();
	}

	public function tear_down(): void {
		delete_option( 'pwsec_feature_sample_feature_settings' );
		delete_option( 'pwsec_feature_malformed_settings' );
		$_GET     = array();
		$_POST    = array();
		$_REQUEST = array();
		parent::tear_down();
	}

	public function test_inactive_and_active_feature_loading(): void {
		$inactive_loader = new Feature_Loader( new Feature_Manager() );
		$inactive_loader->register_hooks();
		self::assertNull( $inactive_loader->get_loaded_feature( 'passkeys' ) );

		update_option( 'pwsec_active_features', array( 'passkeys' ) );
		$active_loader = new Feature_Loader( new Feature_Manager() );
		$active_loader->register_hooks();

		self::assertInstanceOf(
			\PressWOW\Security\Features\Passkeys\Feature::class,
			$active_loader->get_loaded_feature( 'passkeys' )
		);
	}

	public function test_inactive_feature_registers_no_routes_or_profile_hooks(): void {
		Feature::unschedule_cleanup();
		$GLOBALS['wp_rest_server'] = null;
		$loader                    = new Feature_Loader( new Feature_Manager() );
		$loader->register_hooks();
		do_action( 'rest_api_init', rest_get_server() );

		self::assertArrayNotHasKey(
			'/pwsec/v1/passkeys/registration/start',
			rest_get_server()->get_routes()
		);
		self::assertArrayNotHasKey(
			'/pwsec/v1/passkeys/authentication/start',
			rest_get_server()->get_routes()
		);
		self::assertFalse( has_action( 'show_user_profile' ) );
		self::assertFalse( has_action( 'edit_user_profile' ) );
		self::assertFalse( has_action( 'login_enqueue_scripts' ) );
		self::assertFalse( has_action( 'login_form' ) );
		self::assertFalse( wp_next_scheduled( Feature::CLEANUP_HOOK ) );
		$GLOBALS['wp_rest_server'] = null;
	}

	public function test_plugin_init_is_idempotent(): void {
		$plugin = Plugin::instance();
		$plugin->init();
		$manager = $plugin->get_service( 'feature_manager' );
		$plugin->init();

		self::assertSame( $manager, $plugin->get_service( 'feature_manager' ) );
	}

	public function test_passkeys_activation_failure_returns_the_feature_to_inactive_and_marks_the_tools_redirect(): void {
		$invalid_home = static fn(): string => 'http://example.org';
		$redirect     = null;
		$redirect_trap = static function ( string $location ) use ( &$redirect ): string {
			$redirect = $location;
			throw new RuntimeException( 'redirect trapped' );
		};
		$manager      = new Feature_Manager();
		$page         = new Feature_List_Page( $manager, new Feature_Settings() );
		$location     = admin_url( 'tools.php' ) . '#pwsec-feature-passkeys';
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_GET = array(
			'pwsec_action'  => 'activate',
			'pwsec_feature' => 'passkeys',
			'_wpnonce'      => wp_create_nonce( 'pwsec_activate_passkeys' ),
		);
		add_filter( 'home_url', $invalid_home );
		add_filter( 'wp_redirect', $redirect_trap, 20 );

		try {
			$page->handle_actions();
			self::fail( 'Expected activation redirect.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'redirect trapped', $exception->getMessage() );
		} finally {
			remove_filter( 'home_url', $invalid_home );
			remove_filter( 'wp_redirect', $redirect_trap, 20 );
		}

		self::assertFalse( $manager->is_active( 'passkeys' ) );
		$redirect_query = wp_parse_url( (string) $redirect, PHP_URL_QUERY );
		self::assertIsString( $redirect_query );
		parse_str( $redirect_query, $redirect_args );
		self::assertSame( 'failed', $redirect_args['pwsec_passkeys_activation'] ?? null );
		self::assertSame( $location, apply_filters( 'wp_redirect', $location ) );
	}

	public function test_passkeys_activation_success_keeps_the_feature_active(): void {
		$redirect      = null;
		$redirect_trap = static function ( string $location ) use ( &$redirect ): string {
			$redirect = $location;
			throw new RuntimeException( 'redirect trapped' );
		};
		$manager       = new Feature_Manager();
		$page          = new Feature_List_Page( $manager, new Feature_Settings() );
		$location      = admin_url( 'tools.php' ) . '#pwsec-feature-passkeys';
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_GET = array(
			'pwsec_action'  => 'activate',
			'pwsec_feature' => 'passkeys',
			'_wpnonce'      => wp_create_nonce( 'pwsec_activate_passkeys' ),
		);
		add_filter( 'wp_redirect', $redirect_trap );

		try {
			$page->handle_actions();
			self::fail( 'Expected activation redirect.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'redirect trapped', $exception->getMessage() );
		} finally {
			remove_filter( 'wp_redirect', $redirect_trap );
		}

		self::assertTrue( $manager->is_active( 'passkeys' ) );
		self::assertSame( $location, $redirect );
	}

	public function test_tools_screen_renders_the_passkeys_activation_failure_error(): void {
		$_GET['pwsec_passkeys_activation'] = 'failed';
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$page = new Feature_List_Page( new Feature_Manager(), new Feature_Settings() );

		ob_start();
		$page->render_tool_box();
		$html = (string) ob_get_clean();

		self::assertStringContainsString( 'Passkeys could not be activated.', $html );
	}

	public function test_relying_party_policy_failure_uses_the_hostname_notice(): void {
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

			self::assertContains(
				'Passkeys are unavailable because this site does not have a valid secure WebAuthn hostname and origin.',
				$translations
			);
			self::assertStringContainsString( 'valid secure WebAuthn hostname and origin', $notice );
			self::assertStringNotContainsString( 'could not initialize', $notice );
		} finally {
			remove_filter( 'gettext', $gettext_spy, 10 );
			remove_filter( 'home_url', $invalid_home );
		}
	}

	public function test_tools_table_identifiers_render(): void {
		$user_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $user_id );

		$page = new \PressWOW\Security\Admin\Feature_List_Page( new Feature_Manager(), new Feature_Settings() );
		ob_start();
		$page->render_tool_box();
		$html = (string) ob_get_clean();

		self::assertStringContainsString( 'id="pwsec-features"', $html );
		self::assertStringContainsString( 'id="pwsec-feature-passkeys"', $html );
		self::assertStringContainsString( 'Security &amp; Privacy Features', $html );
	}

	public function test_feature_settings_defaults_sanitization_persistence_and_rendering(): void {
		$settings = new Feature_Settings();
		$feature  = $this->settings_feature();

		self::assertTrue( $settings->has_settings( $feature ) );
		self::assertFalse( $settings->has_settings( array( 'path' => PWSEC_PATH . 'features/passkeys/' ) ) );
		self::assertSame( 'pwsec_feature_samplefeature_settings', $settings->get_option_name( 'Sample Feature!' ) );
		self::assertSame(
			array(
				'enabled'    => true,
				'summary'    => 'Default summary',
				'attempts'   => 5,
				'contact'    => '',
				'endpoint'   => '',
				'start_time' => '09:00',
				'channels'   => array( 'email' ),
				'mode'       => 'safe',
				'delivery'   => 'instant',
				'label'      => 'Default label',
			),
			$settings->get_settings( 'sample-feature', $feature )
		);

		update_option( 'pwsec_feature_sample_feature_settings', 'malformed', false );
		self::assertTrue( $settings->get_settings( 'sample-feature', $feature )['enabled'] );
		update_option( 'pwsec_feature_sample_feature_settings', array( 'future_key' => 'keep' ), true );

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
		self::assertFalse( $saved['enabled'], 'An omitted boolean must save as false.' );
		self::assertSame( "First\nSecond", $saved['summary'] );
		self::assertSame( 10, $saved['attempts'] );
		self::assertSame( 'admin@example.org', $saved['contact'] );
		self::assertSame( 'https://example.org/callback?ok=1', $saved['endpoint'] );
		self::assertSame( '12:30', $saved['start_time'] );
		self::assertSame( array( 'email', 'sms' ), $saved['channels'] );
		self::assertSame( 'safe', $saved['mode'] );
		self::assertSame( 'digest', $saved['delivery'] );
		self::assertSame( 'Security', $saved['label'] );
		self::assertSame( 'keep', get_option( 'pwsec_feature_sample_feature_settings' )['future_key'] );
		self::assertArrayNotHasKey( 'unknown', get_option( 'pwsec_feature_sample_feature_settings' ) );
		self::assertArrayNotHasKey( 'pwsec_feature_sample_feature_settings', wp_load_alloptions() );
		self::assertSame( 10, Feature_Settings::get_int( 'pwsec_feature_sample_feature_settings', 'attempts' ) );
		self::assertSame( 'fallback', Feature_Settings::get_value( 'pwsec_feature_sample_feature_settings', 'missing', 'fallback' ) );
		update_option( 'pwsec_feature_sample_feature_settings', array_merge( get_option( 'pwsec_feature_sample_feature_settings' ), array( 'attempts' => 8 ) ), false );
		self::assertSame( 8, Feature_Settings::get_int( 'pwsec_feature_sample_feature_settings', 'attempts' ) );

		$settings->save( 'sample-feature', $feature, array( 'attempts' => 0 ) );
		self::assertSame( 2, $settings->get_settings( 'sample-feature', $feature )['attempts'] );

		ob_start();
		$settings->render_form( 'sample-feature', $feature, 'https://example.org/wp-admin/tools.php?unsafe=<script>' );
		$html = (string) ob_get_clean();

		foreach ( array( '<h3>General</h3>', 'Configure the feature.', 'name="settings[enabled]"', '<textarea', 'type="number"', 'min="2"', 'max="10"', 'type="email"', 'type="url"', 'type="time"', 'name="settings[channels][]"', '<select', 'type="radio"', 'Shown to administrators.' ) as $needle ) {
			self::assertStringContainsString( $needle, $html );
		}
		self::assertStringNotContainsString( '<script>', $html );
	}

	public function test_active_feature_autoload_migration_preserves_values(): void {
		global $wpdb;
		delete_option( 'pwsec_active_features' );
		delete_option( 'pwsec_active_features_autoload_version' );
		update_option( 'pwsec_active_features', array( 'passkeys', 'passkeys', 'unknown' ), false );
		wp_set_option_autoload( 'pwsec_active_features', false );
		$manager = new Feature_Manager();
		self::assertSame( array( 'passkeys' ), $manager->get_active_slugs() );
		self::assertSame( array( 'passkeys', 'passkeys', 'unknown' ), get_option( 'pwsec_active_features' ) );

		$manager->migrate_autoload_policy();

		self::assertSame( array( 'passkeys' ), get_option( 'pwsec_active_features' ) );
		self::assertSame( 'on', $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", 'pwsec_active_features' ) ) );
		self::assertSame( '2', (string) get_option( 'pwsec_active_features_autoload_version' ) );
		self::assertSame( 'on', $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", 'pwsec_active_features_autoload_version' ) ) );

		update_option( 'pwsec_active_features_autoload_version', 1, false );
		wp_set_option_autoload( 'pwsec_active_features_autoload_version', false );
		( new Feature_Manager() )->migrate_autoload_policy();
		self::assertSame( '2', (string) get_option( 'pwsec_active_features_autoload_version' ) );
		self::assertSame( 'on', $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", 'pwsec_active_features_autoload_version' ) ) );
	}

	public function test_plugin_applies_rest_no_store_headers_centrally_and_unschedules_all_crons_on_deactivate(): void {
		$plugin    = Plugin::instance();
		$server    = rest_get_server();
		$pwsec_req = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/1' );
		$pwsec_res = new WP_REST_Response( array( 'url' => 'https://example.test' ), 200 );
		$filtered  = $plugin->add_rest_no_store_headers( $pwsec_res, $server, $pwsec_req );
		self::assertInstanceOf( WP_REST_Response::class, $filtered );
		self::assertSame( 'no-store, private', $filtered->get_headers()['Cache-Control'] ?? null );
		self::assertSame( 'no-cache', $filtered->get_headers()['Pragma'] ?? null );

		$other_req = new WP_REST_Request( 'GET', '/wp/v2/posts' );
		$other_res = new WP_REST_Response( array(), 200 );
		$plugin->add_rest_no_store_headers( $other_res, $server, $other_req );
		self::assertSame( array(), $other_res->get_headers() );

		$hooks = array(
			'pwsec_daily_cleanup',
			'pwsec_daily_cleanup_follow_up',
			'pwsec_deleted_user_cleanup_retry',
			'pwsec_passkey_daily_cleanup',
			'pwsec_passkey_daily_cleanup_follow_up',
			'pwsec_passkey_deleted_user_cleanup_retry',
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

	public function test_feature_settings_ignore_malformed_schema_rows_and_values_without_warnings(): void {
		$settings = new Feature_Settings();
		$feature  = array( 'path' => PWSEC_PATH . 'tests/fixtures/malformed-settings-schema/' );
		$warnings = array();
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Test captures schema warnings as assertions.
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
		self::assertSame( '', $defaults['safe_text'] );
		self::assertSame( 0, $defaults['safe_number'] );
		self::assertSame( array( 'safe' ), $defaults['safe_checkbox'] );
		self::assertSame( '', $defaults['safe_select'] );
		$saved = get_option( 'pwsec_feature_malformed_settings' );
		self::assertIsArray( $saved );
		self::assertSame( '', $saved['safe_text'] );
		self::assertSame( 0, $saved['safe_number'] );
		self::assertSame( array( 'safe' ), $saved['safe_checkbox'] );
		self::assertSame( '', $saved['safe_select'] );
		self::assertStringNotContainsString( 'Array', $html );
		self::assertStringContainsString( 'Safe', $html );
		self::assertStringNotContainsString( 'Array choice label', $html );
	}

	public function test_feature_settings_disable_autoload_when_existing_value_is_identical(): void {
		$settings    = new Feature_Settings();
		$feature     = $this->settings_feature();
		$option_name = $settings->get_option_name( 'sample-feature' );
		$defaults    = $settings->get_settings( 'sample-feature', $feature );

		add_option( $option_name, $defaults, '', true );
		self::assertArrayHasKey( $option_name, wp_load_alloptions( true ) );

		$settings->save( 'sample-feature', $feature, $defaults );

		self::assertSame( $defaults, get_option( $option_name ) );
		self::assertArrayNotHasKey( $option_name, wp_load_alloptions( true ) );
	}

	public function test_feature_settings_save_omitted_checkbox_group_as_empty(): void {
		$settings = new Feature_Settings();
		$feature  = $this->settings_feature();

		self::assertSame( array( 'email' ), $settings->get_settings( 'sample-feature', $feature )['channels'] );

		$settings->save( 'sample-feature', $feature, array( 'label' => 'No channels' ) );

		self::assertSame( array(), $settings->get_settings( 'sample-feature', $feature )['channels'] );
		self::assertSame( array(), get_option( 'pwsec_feature_sample_feature_settings' )['channels'] );
	}

	public function test_feature_list_shows_inline_settings_only_for_active_schema_feature(): void {
		$manager = $this->settings_manager( true );
		$page    = new \PressWOW\Security\Admin\Feature_List_Page( $manager, new Feature_Settings() );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		$_GET['pwsec_settings'] = 'sample-feature';
		ob_start();
		$page->render_tool_box();
		$html = (string) ob_get_clean();

		self::assertStringContainsString( 'pwsec_settings=sample-feature', $html );
		self::assertStringContainsString( 'pwsec-settings-accordion', $html );
		self::assertStringContainsString( 'name="pwsec_save_settings"', $html );
		self::assertStringContainsString( 'name="settings[enabled]"', $html );

		$inactive_page = new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( false ), new Feature_Settings() );
		ob_start();
		$inactive_page->render_tool_box();
		$inactive_html = (string) ob_get_clean();
		self::assertStringNotContainsString( 'pwsec_settings=sample-feature', $inactive_html );
		self::assertStringNotContainsString( 'pwsec-settings-accordion', $inactive_html );
	}

	public function test_settings_save_rejects_inactive_unknown_and_unauthorized_features(): void {
		$subscriber = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		wp_set_current_user( $subscriber );
		$_POST = array(
			'pwsec_save_settings' => '1',
			'pwsec_feature'       => 'sample-feature',
			'_wpnonce'            => wp_create_nonce( 'pwsec_save_settings_sample-feature' ),
			'settings'            => array( 'enabled' => '1' ),
		);
		( new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( true ), new Feature_Settings() ) )->handle_actions();
		self::assertFalse( get_option( 'pwsec_feature_sample_feature_settings', false ) );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		( new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( false ), new Feature_Settings() ) )->handle_actions();
		self::assertFalse( get_option( 'pwsec_feature_sample_feature_settings', false ) );

		$_POST['pwsec_feature'] = 'unknown';
		( new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( true ), new Feature_Settings() ) )->handle_actions();
		self::assertFalse( get_option( 'pwsec_feature_unknown_settings', false ) );
	}

	public function test_settings_save_rejects_invalid_nonce(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_POST = array(
			'pwsec_save_settings' => '1',
			'pwsec_feature'       => 'sample-feature',
			'_wpnonce'            => 'invalid',
			'settings'            => array( 'enabled' => '1' ),
		);

		$this->expectException( WPDieException::class );
		( new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( true ), new Feature_Settings() ) )->handle_actions();
	}

	public function test_settings_save_rejects_array_valued_feature_slug(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_POST = array(
			'pwsec_save_settings' => '1',
			'pwsec_feature'       => array( 'sample-feature' ),
			'settings'            => array( 'enabled' => '1' ),
		);

		( new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( true ), new Feature_Settings() ) )->handle_actions();

		self::assertFalse( get_option( 'pwsec_feature_sample_feature_settings', false ) );
	}

	public function test_administrator_settings_save_redirects_to_open_accordion(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_POST    = array(
			'pwsec_save_settings' => '1',
			'pwsec_feature'       => 'sample-feature',
			'_wpnonce'            => wp_create_nonce( 'pwsec_save_settings_sample-feature' ),
			'settings'            => array(
				'enabled' => '1',
				'unknown' => 'discard me',
			),
		);
		$_REQUEST = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Mirrors PHP request hydration for the nonce-verification test.
		$redirect = null;
		$trap     = static function ( string $location ) use ( &$redirect ): string {
			$redirect = $location;
			throw new RuntimeException( 'redirect trapped' );
		};
		add_filter( 'wp_redirect', $trap );

		try {
			( new \PressWOW\Security\Admin\Feature_List_Page( $this->settings_manager( true ), new Feature_Settings() ) )->handle_actions();
			self::fail( 'Expected settings redirect.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'redirect trapped', $exception->getMessage() );
		} finally {
			remove_filter( 'wp_redirect', $trap );
		}

		self::assertTrue( Feature_Settings::get_value( 'pwsec_feature_sample_feature_settings', 'enabled' ) );
		self::assertArrayNotHasKey( 'unknown', get_option( 'pwsec_feature_sample_feature_settings' ) );
		self::assertArrayNotHasKey( 'pwsec_feature_sample_feature_settings', wp_load_alloptions() );
		self::assertStringContainsString( 'tools.php?pwsec_settings=sample-feature&pwsec_saved=1', (string) $redirect );
		self::assertStringEndsWith( '#pwsec-feature-sample-feature', (string) $redirect );
	}

	/** @return array<string, mixed> */
	private function settings_feature(): array {
		return array(
			'slug'        => 'sample-feature',
			'name'        => 'Sample Feature',
			'version'     => '1.0.0',
			'description' => 'Fixture settings feature.',
			'path'        => PWSEC_PATH . 'tests/fixtures/settings-schema/',
		);
	}

	private function settings_manager( bool $active ): Feature_Manager {
		$manager  = new Feature_Manager();
		$features = new ReflectionProperty( $manager, 'features' );
		$features->setValue( $manager, array( 'sample-feature' => $this->settings_feature() ) );
		$active_features = new ReflectionProperty( $manager, 'active_features' );
		$active_features->setValue( $manager, $active ? array( 'sample-feature' ) : array() );

		return $manager;
	}

}
