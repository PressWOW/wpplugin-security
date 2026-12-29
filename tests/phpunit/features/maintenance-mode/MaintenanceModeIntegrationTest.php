<?php
/**
 * Maintenance Mode integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_Manager;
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
	}

	public function tear_down(): void {
		$this->remove_feature_callbacks();
		delete_option( 'pwsec_active_features' );
		delete_option( self::OPTION_NAME );
		wp_set_current_user( 0 );
		$_GET    = array();
		$_COOKIE = array();
		parent::tear_down();
	}

	public function test_activation_lifecycle_disabled_paths_and_pwmlang_option_registration(): void {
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

		// Disabled defaults leave REST, XML-RPC, and admin bar untouched.
		$settings = new Settings();
		self::assertFalse( $settings->is_enabled() );
		self::assertSame( 1800, $settings->get_retry_after() );
		self::assertSame( 'bypass', $settings->get_bypass_parameter() );

		$controller = new Maintenance_Controller( $settings );
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertTrue( $controller->filter_xmlrpc_enabled( true ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( false ) );

		$bar = new WP_Admin_Bar();
		$bar->initialize();
		( new Feature( $settings ) )->add_admin_bar_notice( $bar );
		self::assertNull( $bar->get_node( 'pwsec-maintenance-mode' ) );

		// Language-aware option path registered at file load.
		self::assertContains(
			array(
				'option' => self::OPTION_NAME,
				'path'   => 'pwsec_maintenance_mode_message',
				'type'   => 'string',
			),
			apply_filters( 'pwmlang_option_paths', array() )
		);
	}

	public function test_preview_link_bypass_and_template_redirect_ordering(): void {
		global $wp_query, $wp_the_query;

		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post );
		$preview = new Preview_Link();
		$base    = home_url( '/?p=' . $post_id . '&access=' . $preview->generate_token( $post ) );

		self::assertSame( $base, $preview->for_post( $post ) );

		update_option(
			self::OPTION_NAME,
			array(
				'pwsec_maintenance_mode_enabled'          => false,
				'pwsec_maintenance_mode_bypass_parameter' => 'open-door',
			),
			false
		);
		( new Feature() )->register_hooks();
		self::assertSame( $base, $preview->for_post( $post ) );

		$this->enable( bypass_parameter: 'open-door' );
		self::assertSame( $base . '&open-door', $preview->for_post( $post ) );

		// Maintenance runs before preview: token-only preview is blocked; bypass sets cookie and allows preview.
		$this->remove_feature_callbacks();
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

		$_GET = array(
			'p'      => (string) $post_id,
			'access' => $preview->generate_token( $post ),
		);
		$trap = static fn(): Closure => static function (): void {
			throw new RuntimeException( 'maintenance blocked' );
		};
		add_filter( 'wp_die_handler', $trap );
		try {
			do_action( 'template_redirect' );
			self::fail( 'Expected token-only request to be blocked.' );
		} catch ( RuntimeException $exception ) {
			self::assertSame( 'maintenance blocked', $exception->getMessage() );
		} finally {
			remove_filter( 'wp_die_handler', $trap );
		}
		self::assertSame( array(), $writes );

		$_GET['open-door'] = '';
		$wp_query          = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query      = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		do_action( 'template_redirect' );
		self::assertSame( $post_id, $wp_query->post->ID );
		self::assertCount( 1, $writes );

		// Bypass cookie alone allows preview without rewriting the cookie.
		$_GET                                = array(
			'p'      => (string) $post_id,
			'access' => $preview->generate_token( $post ),
		);
		$_COOKIE['pwsec_maintenance_bypass'] = '1';
		$wp_query                            = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query                        = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		do_action( 'template_redirect' );
		self::assertSame( $post_id, $wp_query->post->ID );
		self::assertCount( 1, $writes );
	}

	public function test_front_end_503_escapes_message_and_sends_retry_after_and_nocache_headers(): void {
		$this->enable( '<script>alert(1)</script>5 < 10 & "ok"' );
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

		self::assertSame( '5 &lt; 10 &amp; &quot;ok&quot;', $caught[0] );
		self::assertStringNotContainsString( '<script>', (string) $caught[0] );
		self::assertSame( 503, $caught[2]['response'] );
		self::assertFalse( $caught[2]['back_link'] );
		self::assertContains( 'Retry-After: 1800', $headers );
		self::assertSame( 1, $no_cache );
	}

	public function test_rest_blocking_precedence_core_sentinel_and_response_headers(): void {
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

		// Response headers attach only to marked 503 maintenance errors and strip internal marker.
		$server      = rest_get_server();
		$request     = new WP_REST_Request( 'GET', '/wp/v2/posts' );
		$maintenance = new WP_REST_Response(
			array(
				'code'    => 'maintenance_mode',
				'message' => 'Temporarily unavailable.',
				'data'    => array( 'status' => 503, 'pwsec_maintenance_mode' => true ),
			),
			503
		);
		$controller->add_rest_headers( $maintenance, $server, $request );
		self::assertSame( '2400', $maintenance->get_headers()['Retry-After'] ?? null );
		self::assertSame( 'no-store, no-cache, must-revalidate, max-age=0', $maintenance->get_headers()['Cache-Control'] ?? null );
		self::assertSame( 'no-cache', $maintenance->get_headers()['Pragma'] ?? null );
		self::assertArrayNotHasKey( 'pwsec_maintenance_mode', $maintenance->get_data()['data'] );

		foreach ( array( 503, 200 ) as $status ) {
			$other = new WP_REST_Response( array( 'code' => 'maintenance_mode', 'data' => array( 'status' => $status ) ), $status );
			$controller->add_rest_headers( $other, $server, $request );
			self::assertSame( array(), $other->get_headers() );
		}

		// Late auth filter at priority 120 wins over maintenance; core anonymous true sentinel is replaced.
		( new Feature() )->register_hooks();
		$late_error    = new WP_Error( 'later_auth', 'Auth error.', array( 'status' => 401 ) );
		$late_callback = static fn(): WP_Error => $late_error;
		add_filter( 'rest_authentication_errors', $late_callback, 120 );
		try {
			self::assertSame( $late_error, apply_filters( 'rest_authentication_errors', null ) );
		} finally {
			remove_filter( 'rest_authentication_errors', $late_callback, 120 );
		}

		unset( $_REQUEST['_wpnonce'], $_SERVER['HTTP_X_WP_NONCE'] );
		$core_result = apply_filters( 'rest_authentication_errors', null );
		self::assertWPError( $core_result );
		self::assertSame( 'maintenance_mode', $core_result->get_error_code() );
	}

	public function test_exempts_passkeys_auth_routes_without_cookie_and_blocks_spoofed_or_other_routes(): void {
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

			// Spoofed query rest_route on non-auth endpoint stays blocked.
			$_GET                   = array( 'rest_route' => '/pwsec/v1/passkeys/authentication/start' );
			$_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts?rest_route=/pwsec/v1/passkeys/authentication/start';
			if ( $wp instanceof WP ) {
				$wp->query_vars['rest_route'] = '/wp/v2/posts';
			}
			self::assertSame( 'maintenance_mode', $controller->filter_rest_authentication( null )->get_error_code() );
			if ( $wp instanceof WP ) {
				unset( $wp->query_vars['rest_route'] );
			}
			self::assertSame( 'maintenance_mode', $controller->filter_rest_authentication( null )->get_error_code() );

			foreach ( array( '/pwsec/v1/passkeys/registration/start', '/pwsec/v1/preview-link/1', '/wp/v2/posts' ) as $blocked ) {
				$_GET                   = array();
				$_SERVER['REQUEST_URI'] = '/wp-json/' . ltrim( $blocked, '/' );
				self::assertSame( 'maintenance_mode', $controller->filter_rest_authentication( null )->get_error_code(), $blocked );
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

	public function test_xmlrpc_bypasses_cookie_attributes_and_custom_reserved_parameters(): void {
		$this->enable();
		$writes     = array();
		$headers    = array();
		$controller = new Maintenance_Controller(
			new Settings(),
			static function ( string $name, string $value, array $options ) use ( &$writes ): bool {
				$writes[] = array( $name, $value, $options );
				return true;
			},
			static function ( string $header ) use ( &$headers ): void {
				$headers[] = $header;
			}
		);

		// XML-RPC blocked for anonymous without headers; preserves input for logged-in.
		self::assertFalse( $controller->filter_xmlrpc_enabled( true ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( false ) );
		self::assertSame( array(), $headers );

		wp_set_current_user( self::factory()->user->create() );
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertTrue( $controller->filter_xmlrpc_enabled( true ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( false ) );
		self::assertSame( array(), $writes );

		// GET bypass writes HttpOnly Lax session cookie without domain.
		wp_set_current_user( 0 );
		$_GET['bypass'] = '';
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertCount( 1, $writes );
		self::assertSame( 'pwsec_maintenance_bypass', $writes[0][0] );
		self::assertSame( '1', $writes[0][1] );
		self::assertSame(
			array(
				'expires'  => 0,
				'path'     => '/',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			),
			$writes[0][2]
		);

		// Filter bypass writes cookie; cookie bypass does not rewrite it.
		$_GET = array();
		add_filter( 'pwsec_maintenance_mode_should_bypass', '__return_true' );
		try {
			self::assertNull( $controller->filter_rest_authentication( null ) );
		} finally {
			remove_filter( 'pwsec_maintenance_mode_should_bypass', '__return_true' );
		}
		self::assertCount( 2, $writes );

		$_COOKIE['pwsec_maintenance_bypass'] = 'accepted-by-presence';
		self::assertNull( $controller->filter_rest_authentication( null ) );
		self::assertCount( 2, $writes );

		// Custom bypass parameter normalized, presence-only, default bypass rejected, reserved keys fall back.
		$_COOKIE = array();
		$this->enable( bypass_parameter: 'Open Door!' );
		$settings   = new Settings();
		$controller = new Maintenance_Controller( $settings, static fn(): bool => true );
		self::assertSame( 'opendoor', $settings->get_bypass_parameter() );

		foreach ( array( '', 'anything' ) as $value ) {
			$_GET = array( 'opendoor' => $value );
			self::assertNull( $controller->filter_rest_authentication( null ) );
			self::assertTrue( $controller->filter_xmlrpc_enabled( true ) );
		}
		$_GET = array( 'bypass' => '' );
		self::assertWPError( $controller->filter_rest_authentication( null ) );
		self::assertFalse( $controller->filter_xmlrpc_enabled( true ) );

		foreach ( array( '', 'P', 'ACCESS', '!!!' ) as $invalid ) {
			$this->enable( bypass_parameter: $invalid );
			self::assertSame( 'bypass', ( new Settings() )->get_bypass_parameter() );
		}
	}

	public function test_schema_save_and_admin_bar_nodes(): void {
		$manager = new Feature_Manager();
		self::assertTrue( $manager->activate( 'maintenance-mode' ) );
		$feature = $manager->get_feature_metadata( 'maintenance-mode' );
		self::assertIsArray( $feature );

		$service = new Feature_Settings();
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
		self::assertArrayNotHasKey( self::OPTION_NAME, wp_load_alloptions( true ) );

		$runtime = new Settings( $service );
		self::assertTrue( $runtime->is_enabled() );
		self::assertSame( "Back\nsoon", $runtime->get_message() );
		self::assertSame( 86400, $runtime->get_retry_after() );
		self::assertSame( 'opendoor', $runtime->get_bypass_parameter() );

		$service->save( 'maintenance-mode', $feature, array( 'pwsec_maintenance_mode_enabled' => '1', 'pwsec_maintenance_mode_retry_after' => '10' ) );
		self::assertSame( 60, ( new Settings( $service ) )->get_retry_after() );

		wp_set_current_user( self::factory()->user->create() );
		$bar = new WP_Admin_Bar();
		$bar->initialize();
		$mm = new Feature( $runtime );
		$mm->add_admin_bar_notice( $bar );

		$notice = $bar->get_node( 'pwsec-maintenance-mode' );
		self::assertNotNull( $notice );
		self::assertSame( admin_url( 'tools.php?pwsec_settings=maintenance-mode#pwsec-feature-maintenance-mode' ), $notice->href );

		$bypass = $bar->get_node( 'pwsec-maintenance-bypass-url' );
		self::assertNotNull( $bypass );
		self::assertSame( 'pwsec-maintenance-mode', $bypass->parent );
		self::assertSame( home_url( '/?bypass' ), $bypass->href );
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

	private function remove_feature_callbacks(): void {
		foreach ( array( 'template_redirect', 'rest_authentication_errors', 'rest_post_dispatch', 'xmlrpc_enabled', 'admin_bar_menu', 'admin_enqueue_scripts', 'wp_enqueue_scripts', 'wp_abilities_api_init', 'pwsec_secret_preview_link_query_args' ) as $hook_name ) {
			$hook = $GLOBALS['wp_filter'][ $hook_name ] ?? null;
			if ( ! $hook instanceof WP_Hook ) {
				continue;
			}
			foreach ( $hook->callbacks as $priority => $callbacks ) {
				foreach ( $callbacks as $callback ) {
					$fn = $callback['function'] ?? null;
					if ( is_array( $fn ) && ( ( $fn[0] ?? null ) instanceof Maintenance_Controller || ( $fn[0] ?? null ) instanceof Feature ) ) {
						remove_filter( $hook_name, $fn, (int) $priority );
					}
				}
			}
		}
	}
}
