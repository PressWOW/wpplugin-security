<?php
/**
 * Maintenance Mode integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Admin\Feature_List_Page;
use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\Feature_Loader;
use PressWOW\Security\Features\MaintenanceMode\Feature;
use PressWOW\Security\Features\MaintenanceMode\Maintenance_Controller;
use PressWOW\Security\Features\MaintenanceMode\Settings;
use PressWOW\Security\Features\SecretPreviewLink\Preview_Link;

final class MaintenanceModeIntegrationTest extends WP_UnitTestCase {

	private const OPTION_NAME = 'pwsec_feature_maintenance_mode_settings';

	public function set_up(): void {
		parent::set_up();
		if ( ! class_exists( WP_Admin_Bar::class ) ) {
			require_once ABSPATH . WPINC . '/class-wp-admin-bar.php';
		}
		delete_option( 'pwsec_active_features' );
		delete_option( self::OPTION_NAME );
		wp_set_current_user( 0 );
		$_GET    = array();
		$_COOKIE = array();
		$GLOBALS['pwsec_maintenance_pll_registrations'] = array();
		$GLOBALS['pwsec_maintenance_pll_translation']   = null;
		$GLOBALS['pwsec_maintenance_pll_lookups']       = array();
	}

	public function tear_down(): void {
		$this->remove_feature_callbacks();
		delete_option( 'pwsec_active_features' );
		delete_option( self::OPTION_NAME );
		wp_set_current_user( 0 );
		$_GET    = array();
		$_COOKIE = array();
		unset(
			$GLOBALS['pwsec_maintenance_pll_registrations'],
			$GLOBALS['pwsec_maintenance_pll_translation'],
			$GLOBALS['pwsec_maintenance_pll_lookups']
		);
		parent::tear_down();
	}

	public function test_discovery_activation_deactivation_and_inactive_loading(): void {
		$manager = new Feature_Manager();
		self::assertArrayHasKey( 'maintenance-mode', $manager->get_all_features() );

		$loader = new Feature_Loader( $manager );
		$loader->register_hooks();
		self::assertNull( $loader->get_loaded_feature( 'maintenance-mode' ) );

		self::assertTrue( $manager->activate( 'maintenance-mode' ) );
		$active_loader = new Feature_Loader( new Feature_Manager() );
		$active_loader->register_hooks();
		self::assertInstanceOf( Feature::class, $active_loader->get_loaded_feature( 'maintenance-mode' ) );

		self::assertTrue( ( new Feature_Manager() )->deactivate( 'maintenance-mode' ) );
		$deactivated_loader = new Feature_Loader( new Feature_Manager() );
		$deactivated_loader->register_hooks();
		self::assertNull( $deactivated_loader->get_loaded_feature( 'maintenance-mode' ) );
	}

	public function test_settings_defaults_and_disabled_paths(): void {
		$settings = new Settings();
		self::assertSame( 'neutral', $settings->get_multilingual_provider() );
		self::assertFalse( $settings->is_enabled() );
		self::assertSame( 'We will be back shortly.', $settings->get_message() );
		self::assertSame( 1800, $settings->get_retry_after() );
		self::assertSame( 'bypass', $settings->get_bypass_parameter() );

		$controller = new Maintenance_Controller( $settings );
		$controller->register_polylang_string();
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertTrue( $controller->filter_xmlrpc_enabled( true ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( false ) );

		$bar = new WP_Admin_Bar();
		$bar->initialize();
		( new Feature( $settings ) )->add_admin_bar_notice( $bar );
		self::assertNull( $bar->get_node( 'pwsec-maintenance-mode' ) );
	}

	public function test_feature_registers_the_required_hooks_and_priorities(): void {
		( new Feature() )->register_hooks();

		self::assertSame( 0, $this->callback_priority( 'template_redirect', Maintenance_Controller::class, 'enforce_front_end' ) );
		self::assertSame( PHP_INT_MAX, $this->callback_priority( 'rest_authentication_errors', Maintenance_Controller::class, 'filter_rest_authentication' ) );
		self::assertSame( 10, $this->callback_priority( 'rest_post_dispatch', Maintenance_Controller::class, 'add_rest_headers' ) );
		self::assertSame( 10, $this->callback_priority( 'xmlrpc_enabled', Maintenance_Controller::class, 'filter_xmlrpc_enabled' ) );
		self::assertSame( 10, $this->callback_priority( 'init', Maintenance_Controller::class, 'register_polylang_string' ) );
		self::assertSame( 100, $this->callback_priority( 'admin_bar_menu', Feature::class, 'add_admin_bar_notice' ) );
		self::assertSame( 10, $this->callback_priority( 'pwsec_secret_preview_link_query_args', Maintenance_Controller::class, 'add_preview_link_bypass' ) );
	}

	public function test_registers_the_message_as_a_language_aware_option_before_feature_loading(): void {
		$registrations = apply_filters( 'pwmlang_option_paths', array() );

		self::assertContains(
			array(
				'option' => self::OPTION_NAME,
				'path'   => 'pwsec_maintenance_mode_message',
				'type'   => 'string',
			),
			$registrations
		);
	}

	public function test_generated_preview_link_includes_bypass_only_when_active_and_enabled(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post );
		$link = new Preview_Link();
		$base = home_url( '/?p=' . $post_id . '&access=' . $link->generate_token( $post ) );

		self::assertSame( $base, $link->for_post( $post ) );

		update_option(
			self::OPTION_NAME,
			array(
				'pwsec_maintenance_mode_enabled'          => false,
				'pwsec_maintenance_mode_bypass_parameter' => 'open-door',
			),
			false
		);
		( new Feature() )->register_hooks();
		self::assertSame( $base, $link->for_post( $post ) );

		$this->enable( bypass_parameter: 'open-door' );
		self::assertSame( $base . '&open-door', $link->for_post( $post ) );
	}

	public function test_maintenance_runs_before_preview_and_requires_bypass_or_cookie(): void {
		global $wp_query, $wp_the_query;

		$this->enable( bypass_parameter: 'open-door' );
		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post );
		$preview     = new Preview_Link();
		$writes      = array();
		$maintenance = new Maintenance_Controller(
			new Settings(),
			static function ( string $name, string $value, array $options ) use ( &$writes ): bool {
				$writes[] = array( $name, $value, $options );
				return true;
			},
			static function (): void {},
			static function (): void {}
		);
		$maintenance->register_hooks();
		$preview->register_hooks();

		self::assertSame( 0, $this->callback_priority( 'template_redirect', Maintenance_Controller::class, 'enforce_front_end' ) );
		self::assertSame( 10, $this->callback_priority( 'template_redirect', Preview_Link::class, 'override_main_query' ) );

		$_GET = array(
			'p'      => (string) $post_id,
			'access' => $preview->generate_token( $post ),
		);
		$trap = static function (): Closure {
			return static function (): void {
				throw new RuntimeException( 'maintenance blocked token-only preview' );
			};
		};
		add_filter( 'wp_die_handler', $trap );
		try {
			do_action( 'template_redirect' );
			self::fail( 'Expected token-only request to remain blocked by maintenance.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'maintenance blocked token-only preview', $exception->getMessage() );
		} finally {
			remove_filter( 'wp_die_handler', $trap );
		}
		self::assertSame( array(), $writes );

		$_GET['open-door'] = '';
		$wp_query          = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Canonical main-query fixture.
		$wp_the_query      = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Canonical main-query fixture.
		do_action( 'template_redirect' );
		self::assertSame( $post_id, $wp_query->post->ID );
		self::assertCount( 1, $writes );

		$_GET                                = array(
			'p'      => (string) $post_id,
			'access' => $preview->generate_token( $post ),
		);
		$_COOKIE['pwsec_maintenance_bypass'] = '1';
		$wp_query                            = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Canonical main-query fixture.
		$wp_the_query                        = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Canonical main-query fixture.
		do_action( 'template_redirect' );
		self::assertSame( $post_id, $wp_query->post->ID );
		self::assertCount( 1, $writes );
	}

	public function test_front_end_is_trapped_with_503_message_and_retry_after(): void {
		$this->enable();
		$headers    = array();
		$no_cache   = 0;
		$controller = new Maintenance_Controller(
			new Settings(),
			null,
			static function ( string $header ) use ( &$headers ): void {
				$headers[] = $header;
			},
			static function () use ( &$no_cache ): void {
				++$no_cache;
			}
		);
		$caught     = array();
		$trap       = static function () use ( &$caught ): Closure {
			return static function ( mixed $message, string $title, array $args ) use ( &$caught ): void {
				$caught = array( $message, $title, $args );
				throw new RuntimeException( 'maintenance wp_die trapped' );
			};
		};
		add_filter( 'wp_die_handler', $trap );

		try {
			$controller->enforce_front_end();
			self::fail( 'Expected maintenance wp_die.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'maintenance wp_die trapped', $exception->getMessage() );
		} finally {
			remove_filter( 'wp_die_handler', $trap );
		}

		self::assertSame( 'We will be back shortly.', $caught[0] );
		self::assertSame( 'Maintenance', $caught[1] );
		self::assertSame( 503, $caught[2]['response'] );
		self::assertFalse( $caught[2]['back_link'] );
		self::assertContains( 'Retry-After: 1800', $headers );
		self::assertSame( 1, $no_cache );
	}

	public function test_rest_blocking_precedence_and_response_headers(): void {
		$this->enable( 'Temporarily unavailable.', 2400 );
		$controller = new Maintenance_Controller( new Settings() );
		$existing   = new WP_Error( 'existing_error', 'Existing error.', array( 'status' => 401 ) );

		self::assertSame( $existing, $controller->filter_rest_authentication( $existing ) );
		self::assertFalse( $controller->filter_rest_authentication( false ) );
		$anonymous_true = $controller->filter_rest_authentication( true );
		self::assertWPError( $anonymous_true );
		self::assertSame( 'maintenance_mode', $anonymous_true->get_error_code() );

		wp_set_current_user( self::factory()->user->create() );
		self::assertTrue( $controller->filter_rest_authentication( true ) );
		wp_set_current_user( 0 );
		$blocked = $controller->filter_rest_authentication( null );
		self::assertWPError( $blocked );
		self::assertSame( 'maintenance_mode', $blocked->get_error_code() );
		self::assertSame( 'Temporarily unavailable.', $blocked->get_error_message() );
		self::assertSame( 503, $blocked->get_error_data()['status'] );
		self::assertTrue( $blocked->get_error_data()['pwsec_maintenance_mode'] );

		$server      = rest_get_server();
		$request     = new WP_REST_Request( 'GET', '/wp/v2/posts' );
		$maintenance = new WP_REST_Response(
			array(
				'code'    => 'maintenance_mode',
				'message' => 'Temporarily unavailable.',
				'data'    => array(
					'status'                 => 503,
					'pwsec_maintenance_mode' => true,
				),
			),
			503
		);
		self::assertSame( $maintenance, $controller->add_rest_headers( $maintenance, $server, $request ) );
		self::assertSame( '2400', $maintenance->get_headers()['Retry-After'] ?? null );
		self::assertSame( 'no-store, no-cache, must-revalidate, max-age=0', $maintenance->get_headers()['Cache-Control'] ?? null );
		self::assertSame( 'no-cache', $maintenance->get_headers()['Pragma'] ?? null );
		self::assertArrayNotHasKey( 'pwsec_maintenance_mode', $maintenance->get_data()['data'] );

		$unmarked = new WP_REST_Response(
			array(
				'code' => 'maintenance_mode',
				'data' => array( 'status' => 503 ),
			),
			503
		);
		self::assertSame( $unmarked, $controller->add_rest_headers( $unmarked, $server, $request ) );
		self::assertSame( array(), $unmarked->get_headers() );

		$success = new WP_REST_Response(
			array(
				'code' => 'maintenance_mode',
				'data' => array( 'status' => 200 ),
			),
			200
		);
		self::assertSame( $success, $controller->add_rest_headers( $success, $server, $request ) );
		self::assertSame( array(), $success->get_headers() );
	}

	public function test_late_rest_authentication_result_wins_before_maintenance(): void {
		$this->enable();
		( new Feature() )->register_hooks();
		$third_party_error = new WP_Error( 'later_authentication', 'Handled after ordinary authentication.', array( 'status' => 401 ) );
		$later_callback    = static fn(): WP_Error => $third_party_error;
		add_filter( 'rest_authentication_errors', $later_callback, 120 );

		try {
			$result = apply_filters( 'rest_authentication_errors', null );
		} finally {
			remove_filter( 'rest_authentication_errors', $later_callback, 120 );
		}

		self::assertSame( $third_party_error, $result );
	}

	public function test_core_anonymous_true_sentinel_is_replaced_by_maintenance_error(): void {
		$this->enable();
		( new Feature() )->register_hooks();
		wp_set_current_user( 0 );
		unset( $_REQUEST['_wpnonce'], $_SERVER['HTTP_X_WP_NONCE'] );
		$core_result = null;
		$core_user   = null;
		$observer    = static function ( mixed $result ) use ( &$core_result, &$core_user ): mixed {
			$core_result = $result;
			$core_user   = get_current_user_id();
			return $result;
		};
		add_filter( 'rest_authentication_errors', $observer, 101 );

		try {
			$result = apply_filters( 'rest_authentication_errors', null );
		} finally {
			remove_filter( 'rest_authentication_errors', $observer, 101 );
		}

		self::assertTrue( $core_result );
		self::assertSame( 0, $core_user );
		self::assertWPError( $result );
		self::assertSame( 'maintenance_mode', $result->get_error_code() );
	}

	public function test_exempts_passkeys_authentication_routes_without_setting_bypass_cookie(): void {
		global $wp;

		$this->enable();
		$writes     = array();
		$controller = new Maintenance_Controller(
			new Settings(),
			static function ( string $name, string $value, array $options ) use ( &$writes ): bool {
				$writes[] = array( $name, $value, $options );
				return true;
			}
		);
		$original_query_vars  = $wp instanceof WP ? $wp->query_vars : null;
		$original_request_uri = $_SERVER['REQUEST_URI'] ?? null;

		try {
			wp_set_current_user( 0 );

			foreach (
				array(
					'/pwsec/v1/passkeys/authentication/start',
					'/pwsec/v1/passkeys/authentication/finish',
					'/PWSEC/V1/PASSKEYS/AUTHENTICATION/START/',
				) as $allowed_route
			) {
				if ( $wp instanceof WP ) {
					$wp->query_vars['rest_route'] = $allowed_route;
				}
				self::assertNull( $controller->filter_rest_authentication( null ) );
				self::assertTrue( $controller->filter_rest_authentication( true ) );

				if ( $wp instanceof WP ) {
					unset( $wp->query_vars['rest_route'] );
				}
				$_SERVER['REQUEST_URI'] = '/wp-json/' . ltrim( $allowed_route, '/' );
				$_GET                   = array();
				self::assertNull( $controller->filter_rest_authentication( null ) );

				unset( $_SERVER['REQUEST_URI'] );
				$_GET = array( 'rest_route' => $allowed_route );
				self::assertNull( $controller->filter_rest_authentication( null ) );
			}

			$_GET                   = array( 'rest_route' => '/pwsec/v1/passkeys/authentication/start' );
			$_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts?rest_route=/pwsec/v1/passkeys/authentication/start';
			if ( $wp instanceof WP ) {
				$wp->query_vars['rest_route'] = '/wp/v2/posts';
			}
			$spoofed = $controller->filter_rest_authentication( null );
			self::assertWPError( $spoofed );
			self::assertSame( 'maintenance_mode', $spoofed->get_error_code() );

			if ( $wp instanceof WP ) {
				unset( $wp->query_vars['rest_route'] );
			}
			$spoofed_uri = $controller->filter_rest_authentication( null );
			self::assertWPError( $spoofed_uri );
			self::assertSame( 'maintenance_mode', $spoofed_uri->get_error_code() );

			foreach (
				array(
					'/pwsec/v1/passkeys/registration/start',
					'/pwsec/v1/preview-link/1',
					'/wp/v2/posts',
				) as $blocked_route
			) {
				$_GET                   = array();
				$_SERVER['REQUEST_URI'] = '/wp-json/' . ltrim( $blocked_route, '/' );
				$blocked                = $controller->filter_rest_authentication( null );
				self::assertWPError( $blocked, $blocked_route );
				self::assertSame( 'maintenance_mode', $blocked->get_error_code() );
			}

			self::assertSame( array(), $writes );
		} finally {
			if ( $wp instanceof WP && is_array( $original_query_vars ) ) {
				$wp->query_vars = $original_query_vars;
			}
			if ( null === $original_request_uri ) {
				unset( $_SERVER['REQUEST_URI'] );
			} else {
				$_SERVER['REQUEST_URI'] = $original_request_uri;
			}
		}
	}

	public function test_xmlrpc_preserves_input_or_blocks_without_headers(): void {
		$this->enable();
		$headers    = array();
		$controller = new Maintenance_Controller(
			new Settings(),
			null,
			static function ( string $header ) use ( &$headers ): void {
				$headers[] = $header;
			}
		);

		self::assertFalse( $controller->filter_xmlrpc_enabled( true ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( false ) );
		self::assertSame( array(), $headers );

		wp_set_current_user( self::factory()->user->create() );
		self::assertTrue( $controller->filter_xmlrpc_enabled( true ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( false ) );
	}

	public function test_logged_in_get_filter_and_cookie_bypasses(): void {
		$this->enable();
		$writes     = array();
		$controller = new Maintenance_Controller(
			new Settings(),
			static function ( string $name, string $value, array $options ) use ( &$writes ): bool {
				$writes[] = array( $name, $value, $options );
				return true;
			}
		);

		wp_set_current_user( self::factory()->user->create() );
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertSame( array(), $writes );

		wp_set_current_user( 0 );
		$_GET['bypass'] = '';
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertCount( 1, $writes );
		self::assertSame( 'pwsec_maintenance_bypass', $writes[0][0] );
		self::assertSame( '1', $writes[0][1] );
		self::assertSame( 0, $writes[0][2]['expires'] );
		self::assertSame( '/', $writes[0][2]['path'] );
		self::assertArrayNotHasKey( 'domain', $writes[0][2] );
		self::assertSame( is_ssl(), $writes[0][2]['secure'] );
		self::assertTrue( $writes[0][2]['httponly'] );
		self::assertSame( 'Lax', $writes[0][2]['samesite'] );

		$_GET  = array();
		$allow = '__return_true';
		add_filter( 'pwsec_maintenance_mode_should_bypass', $allow );
		try {
			self::assertNull( $controller->filter_rest_authentication( null ) );
		} finally {
			remove_filter( 'pwsec_maintenance_mode_should_bypass', $allow );
		}
		self::assertCount( 2, $writes );

		$_COOKIE['pwsec_maintenance_bypass'] = 'accepted-by-presence';
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertCount( 2, $writes );
	}

	public function test_custom_bypass_parameter_is_normalized_reserved_and_presence_only(): void {
		$this->enable( bypass_parameter: 'Open Door!' );
		$settings   = new Settings();
		$writes     = array();
		$controller = new Maintenance_Controller(
			$settings,
			static function ( string $name, string $value, array $options ) use ( &$writes ): bool {
				$writes[] = array( $name, $value, $options );
				return true;
			}
		);

		self::assertSame( 'opendoor', $settings->get_bypass_parameter() );

		foreach ( array( '', 'anything' ) as $value ) {
			$_GET = array( 'opendoor' => $value );
			self::assertNull( $controller->filter_rest_authentication( null ) );
			self::assertTrue( $controller->filter_xmlrpc_enabled( true ) );
			$controller->enforce_front_end();
		}
		self::assertCount( 6, $writes );

		$_GET = array( 'bypass' => '' );
		self::assertWPError( $controller->filter_rest_authentication( null ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( true ) );

		foreach ( array( '', 'P', 'ACCESS', '!!!' ) as $invalid ) {
			$this->enable( bypass_parameter: $invalid );
			self::assertSame( 'bypass', ( new Settings() )->get_bypass_parameter() );
		}
	}

	public function test_active_feature_settings_render_and_save_through_the_schema_service(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$manager = new Feature_Manager();
		self::assertTrue( $manager->activate( 'maintenance-mode' ) );
		$feature = $manager->get_feature( 'maintenance-mode' );
		self::assertIsArray( $feature );
		$service = new Feature_Settings();

		$_GET['pwsec_settings'] = 'maintenance-mode';
		ob_start();
		( new Feature_List_Page( $manager, $service ) )->render_tool_box();
		$html = (string) ob_get_clean();

		self::assertMatchesRegularExpression( '/<span class="settings">.*?<a[^>]+>\s*Settings\s*<\/a>/s', $html );
		self::assertStringContainsString( 'name="settings[pwsec_maintenance_mode_enabled]"', $html );
		self::assertStringContainsString( 'name="settings[pwsec_maintenance_mode_message]"', $html );
		self::assertStringContainsString( 'We will be back shortly.', $html );
		self::assertStringContainsString( 'name="settings[pwsec_maintenance_mode_retry_after]"', $html );
		self::assertStringContainsString( 'value="1800"', $html );
		self::assertStringContainsString( 'min="60"', $html );
		self::assertStringContainsString( 'max="86400"', $html );
		self::assertStringContainsString( 'name="settings[pwsec_maintenance_mode_bypass_parameter]"', $html );
		self::assertStringContainsString( 'value="bypass"', $html );
		self::assertStringContainsString( 'name="_wpnonce"', $html );
		self::assertStringContainsString( wp_create_nonce( 'pwsec_save_settings_maintenance-mode' ), $html );
		self::assertStringContainsString( 'Save Settings', $html );

		$service->save(
			'maintenance-mode',
			$feature,
			array(
				'pwsec_maintenance_mode_enabled'          => '1',
				'pwsec_maintenance_mode_message'          => "<b>Back</b>\nsoon",
				'pwsec_maintenance_mode_retry_after'      => '999999',
				'pwsec_maintenance_mode_bypass_parameter' => 'Open Door!',
			)
		);
		$saved = $service->get_settings( 'maintenance-mode', $feature );

		self::assertTrue( $saved['pwsec_maintenance_mode_enabled'] );
		self::assertSame( "Back\nsoon", $saved['pwsec_maintenance_mode_message'] );
		self::assertSame( 86400, $saved['pwsec_maintenance_mode_retry_after'] );
		self::assertSame( 'Open Door!', $saved['pwsec_maintenance_mode_bypass_parameter'] );
		self::assertSame( $saved, get_option( self::OPTION_NAME ) );
		self::assertArrayNotHasKey( self::OPTION_NAME, wp_load_alloptions( true ) );

		$runtime = new Settings( $service );
		self::assertTrue( $runtime->is_enabled() );
		self::assertSame( "Back\nsoon", $runtime->get_source_message() );
		self::assertSame( 86400, $runtime->get_retry_after() );
		self::assertSame( 'opendoor', $runtime->get_bypass_parameter() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_polylang_registration_guards_and_translation(): void {
		require_once dirname( __DIR__, 3 ) . '/fixtures/maintenance-mode-polylang.php';
		$this->enable( 'Original message.' );
		$controller = new Maintenance_Controller( new Settings() );
		$controller->register_polylang_string();

		self::assertSame(
			array( array( 'pwsec_maintenance_mode_message', 'Original message.', 'PressWOW Security & Privacy' ) ),
			$GLOBALS['pwsec_maintenance_pll_registrations']
		);

		$GLOBALS['pwsec_maintenance_pll_translation'] = 'Translated message.';
		$settings                                     = new Settings();
		self::assertSame( 'polylang', $settings->get_multilingual_provider() );
		self::assertSame( 'Translated message.', $settings->get_message() );
		self::assertSame( array( 'Original message.' ), $GLOBALS['pwsec_maintenance_pll_lookups'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_multilanguage_contextual_read_write_fallback_and_provider_precedence(): void {
		require_once dirname( __DIR__, 3 ) . '/fixtures/maintenance-mode-multilanguage.php';
		$this->enable( 'Default message.' );

		foreach ( array( 'linked', 'integrated' ) as $mode ) {
			$GLOBALS['pwsec_maintenance_pwmlang_mode']         = $mode;
			$GLOBALS['pwsec_maintenance_pwmlang_translations'] = array();
			$repository                                        = new Feature_Settings();
			$settings   = new Settings( $repository );
			$controller = new Maintenance_Controller( $settings );

			self::assertSame( 'presswow-multilanguage', $settings->get_multilingual_provider() );
			$controller->register_polylang_string();
			self::assertSame( array(), $GLOBALS['pwsec_maintenance_pll_registrations'] );
			self::assertSame( 'Default message.', $settings->get_message() );
			self::assertTrue( $settings->is_enabled() );
			self::assertSame( 1800, $settings->get_retry_after() );
			self::assertSame( 'bypass', $settings->get_bypass_parameter() );

			pwmlang_with_language(
				'de',
				static function () use ( $mode, $repository, $settings ): void {
					self::assertSame( 'Default message.', $settings->get_message(), $mode . ' mode must fall back to the default option row.' );

					$repository->save(
						'maintenance-mode',
						array( 'path' => dirname( __DIR__, 4 ) . '/features/maintenance-mode/' ),
						array(
							'pwsec_maintenance_mode_enabled'          => false,
							'pwsec_maintenance_mode_message'          => 'Deutsche Wartungsmeldung.',
							'pwsec_maintenance_mode_retry_after'      => 60,
							'pwsec_maintenance_mode_bypass_parameter' => 'andere-tuer',
						)
					);

					self::assertSame( 'Deutsche Wartungsmeldung.', $settings->get_message(), $mode . ' mode must read the contextual option value.' );
					self::assertTrue( $settings->is_enabled(), 'A translated write must not change the site-wide toggle.' );
					self::assertSame( 1800, $settings->get_retry_after(), 'A translated write must not change the site-wide retry delay.' );
					self::assertSame( 'bypass', $settings->get_bypass_parameter(), 'A translated write must not change the site-wide bypass parameter.' );

					pwmlang_with_language(
						'en',
						static function () use ( $settings ): void {
							self::assertSame( 'Default message.', $settings->get_message() );
							self::assertTrue( $settings->is_enabled() );
							self::assertSame( 1800, $settings->get_retry_after() );
							self::assertSame( 'bypass', $settings->get_bypass_parameter() );
						}
					);

					self::assertSame( 'Deutsche Wartungsmeldung.', $settings->get_message(), 'The German context must be restored after the nested English read.' );
				}
			);

			self::assertSame( 'Default message.', $settings->get_message(), 'The default context must be restored after the German scope.' );
			self::assertTrue( $settings->is_enabled() );
			self::assertSame( 1800, $settings->get_retry_after() );
			self::assertSame( 'bypass', $settings->get_bypass_parameter() );
			self::assertSame( 'Default message.', get_option( self::OPTION_NAME )['pwsec_maintenance_mode_message'] );
			self::assertTrue( get_option( self::OPTION_NAME )['pwsec_maintenance_mode_enabled'] );
			self::assertSame( 1800, get_option( self::OPTION_NAME )['pwsec_maintenance_mode_retry_after'] );
			self::assertSame( 'bypass', get_option( self::OPTION_NAME )['pwsec_maintenance_mode_bypass_parameter'] );
		}

		self::assertSame( array(), $GLOBALS['pwsec_maintenance_pll_lookups'] );
	}

	public function test_admin_bar_nodes_and_links(): void {
		$this->enable( bypass_parameter: 'open-door' );
		wp_set_current_user( self::factory()->user->create() );
		$bar = new WP_Admin_Bar();
		$bar->initialize();
		$feature = new Feature( new Settings() );
		$feature->add_admin_bar_notice( $bar );

		$notice = $bar->get_node( 'pwsec-maintenance-mode' );
		self::assertNotNull( $notice );
		self::assertStringContainsString( 'class="pwsec-maintenance-badge"', $notice->title );
		self::assertStringNotContainsString( 'color:#d63638', $notice->title );
		self::assertStringContainsString( 'Maintenance Mode', $notice->title );
		self::assertSame( admin_url( 'tools.php?pwsec_settings=maintenance-mode#pwsec-feature-maintenance-mode' ), $notice->href );

		$bypass = $bar->get_node( 'pwsec-maintenance-bypass-url' );
		self::assertNotNull( $bypass );
		self::assertSame( 'pwsec-maintenance-mode', $bypass->parent );
		self::assertSame( home_url( '/?open-door' ), $bypass->href );

		show_admin_bar( true );
		wp_enqueue_style( 'admin-bar' );
		$feature->enqueue_admin_bar_styles();
		$after = wp_styles()->get_data( 'admin-bar', 'after' );
		$css   = is_array( $after ) ? implode( "\n", $after ) : '';
		self::assertStringContainsString( '.pwsec-maintenance-badge', $css );
		self::assertStringContainsString( 'background:#b32d2e', $css );
	}

	private function enable(
		string $message = 'We will be back shortly.',
		int $retry_after = 1800,
		string $bypass_parameter = 'bypass',
	): void {
		update_option(
			self::OPTION_NAME,
			array(
				'pwsec_maintenance_mode_enabled'          => true,
				'pwsec_maintenance_mode_message'          => $message,
				'pwsec_maintenance_mode_retry_after'      => $retry_after,
				'pwsec_maintenance_mode_bypass_parameter' => $bypass_parameter,
			),
			false
		);
	}

	private function callback_priority( string $hook_name, string $class_name, string $method_name ): ?int {
		$hook = $GLOBALS['wp_filter'][ $hook_name ] ?? null;
		if ( ! $hook instanceof WP_Hook ) {
			return null;
		}

		foreach ( $hook->callbacks as $priority => $callbacks ) {
			foreach ( $callbacks as $callback ) {
				$function = $callback['function'] ?? null;
				// phpcs:ignore WordPress.PHP.YodaConditions.NotYoda -- Dynamic instanceof belongs next to its subject.
				if ( is_array( $function ) && ( $function[0] ?? null ) instanceof $class_name && $method_name === ( $function[1] ?? null ) ) {
					return (int) $priority;
				}
			}
		}

		return null;
	}

	private function remove_feature_callbacks(): void {
		foreach ( array( 'template_redirect', 'rest_authentication_errors', 'rest_post_dispatch', 'xmlrpc_enabled', 'init', 'admin_bar_menu', 'admin_enqueue_scripts', 'wp_enqueue_scripts', 'wp_abilities_api_init', 'pwsec_secret_preview_link_query_args' ) as $hook_name ) {
			$hook = $GLOBALS['wp_filter'][ $hook_name ] ?? null;
			if ( ! $hook instanceof WP_Hook ) {
				continue;
			}

			foreach ( $hook->callbacks as $priority => $callbacks ) {
				foreach ( $callbacks as $callback ) {
					$function = $callback['function'] ?? null;
					if (
						is_array( $function )
						&& (
							( $function[0] ?? null ) instanceof Maintenance_Controller
							|| ( $function[0] ?? null ) instanceof Feature
						)
					) {
						remove_filter( $hook_name, $function, (int) $priority );
					}
				}
			}
		}
	}
}
