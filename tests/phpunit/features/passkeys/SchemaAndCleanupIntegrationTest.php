<?php
/**
 * Passkeys schema and cleanup integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Exact plugin-owned test table identifiers.

use PressWOW\Security\Features\Passkeys\Ceremony_Store;
use PressWOW\Security\Features\Passkeys\Credential;
use PressWOW\Security\Features\Passkeys\Credential_Store;
use PressWOW\Security\Features\Passkeys\Feature;
use PressWOW\Security\Features\Passkeys\Login_Page;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\Recent_Auth;
use PressWOW\Security\Features\Passkeys\REST\Account_Controller;
use PressWOW\Security\Features\Passkeys\REST\Auth_Controller;
use PressWOW\Security\Features\Passkeys\Schema;

final class SchemaAndCleanupIntegrationTest extends WP_UnitTestCase {

	private Schema $schema;

	public function set_up(): void {
		parent::set_up();
		global $wpdb;

		$this->schema = new Schema( $wpdb );
		$this->schema->install();
		foreach ( $this->schema->table_names() as $table ) {
			$wpdb->query( "DELETE FROM {$table}" );
		}
	}

	public function test_installs_exactly_four_innodb_tables_and_validates_structure(): void {
		global $wpdb;

		$tables = $this->schema->table_names();
		self::assertCount( 4, $tables );
		self::assertSame(
			array( 'users', 'credentials', 'ceremonies', 'rate_limits' ),
			array_keys( $tables )
		);

		foreach ( $tables as $table ) {
			$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like( $table ) ), ARRAY_A );
			self::assertIsArray( $status );
			self::assertSame( $table, $status['Name'] ?? null );
			self::assertSame( 'InnoDB', $status['Engine'] ?? null );
		}

		$rate_columns = $wpdb->get_results( "SHOW COLUMNS FROM {$tables['rate_limits']}", OBJECT_K );
		self::assertArrayHasKey( 'bucket_key', $rate_columns );
		self::assertArrayHasKey( 'attempts', $rate_columns );
		self::assertArrayHasKey( 'expires_at', $rate_columns );
		self::assertSame( Schema::VERSION, Schema::installed_version() );
		self::assertSame( 'on', $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", Schema::VERSION_OPTION ) ) );
		self::assertFalse( get_option( Schema::LEGACY_VERSION_OPTION, false ) );

		$captured_queries = array();
		$query_spy        = static function ( string $sql ) use ( &$captured_queries ): string {
			$captured_queries[] = $sql;
			return $sql;
		};
		add_filter( 'query', $query_spy );
		try {
			self::assertTrue( $this->schema->is_valid() );
		} finally {
			remove_filter( 'query', $query_spy );
		}
		self::assertNotEmpty( $captured_queries );
		self::assertStringContainsString( 'pwsec\\\\_passkey\\\\_', $captured_queries[0] );

		wp_set_option_autoload( Schema::VERSION_OPTION, false );
		wp_load_alloptions( true );
		$this->schema->ensure_installed();
		self::assertSame( 'on', $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", Schema::VERSION_OPTION ) ) );
	}

	public function test_upgrade_from_version_below_five_resets_legacy_tables_and_metadata(): void {
		global $wpdb;

		$tables        = $this->schema->table_names();
		$legacy_tables = array(
			$wpdb->prefix . 'pwsec_passkey_security_events',
			$wpdb->prefix . 'pwsec_security_events',
			$wpdb->prefix . 'pwsec_rate_limits',
		);

		remove_filter( 'query', array( $this, '_create_temporary_tables' ) );
		remove_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		foreach ( $tables as $table ) {
			$wpdb->query( "DROP TEMPORARY TABLE IF EXISTS `{$table}`" );
		}
		$this->schema->install();
		foreach ( $tables as $table ) {
			$wpdb->query( "DELETE FROM {$table}" );
		}

		foreach ( $legacy_tables as $legacy_table ) {
			$wpdb->query( "CREATE TABLE IF NOT EXISTS {$legacy_table} (id bigint unsigned NOT NULL PRIMARY KEY) ENGINE=InnoDB" );
		}

		$user_id = self::factory()->user->create();
		( new Credential_Store( $wpdb ) )->get_or_create_user_handle( $user_id );
		update_user_meta( $user_id, Recent_Auth::META_KEY, array( 'stale' => time() ) );
		update_option( 'pwsec_deleted_user_cleanup_retries', array( $user_id => 1 ), false );
		update_option( 'pwsec_passkey_deleted_user_cleanup_retries', array( $user_id => 1 ), false );
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'pwsec_daily_cleanup' );
		wp_schedule_single_event( time() + 60, 'pwsec_passkey_deleted_user_cleanup_retry', array( $user_id ) );
		delete_option( Schema::VERSION_OPTION );
		update_option( Schema::LEGACY_VERSION_OPTION, 4, false );

		try {
			$this->schema->ensure_installed();

			self::assertSame( Schema::VERSION, Schema::installed_version() );
			self::assertFalse( get_option( Schema::LEGACY_VERSION_OPTION, false ) );
			self::assertTrue( $this->schema->is_valid() );
			foreach ( $legacy_tables as $legacy_table ) {
				self::assertNull( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $legacy_table ) ) );
			}
			self::assertSame( '0', $wpdb->get_var( "SELECT COUNT(*) FROM {$tables['users']}" ) );
			self::assertSame( '', get_user_meta( $user_id, Recent_Auth::META_KEY, true ) );
			self::assertFalse( get_option( 'pwsec_deleted_user_cleanup_retries', false ) );
			self::assertFalse( get_option( 'pwsec_passkey_deleted_user_cleanup_retries', false ) );
			self::assertFalse( wp_next_scheduled( 'pwsec_daily_cleanup' ) );
			self::assertFalse( wp_next_scheduled( 'pwsec_passkey_deleted_user_cleanup_retry', array( $user_id ) ) );
		} finally {
			foreach ( $legacy_tables as $legacy_table ) {
				$wpdb->query( "DROP TEMPORARY TABLE IF EXISTS {$legacy_table}" );
				$wpdb->query( "DROP TABLE IF EXISTS {$legacy_table}" );
			}
			require_once ABSPATH . 'wp-admin/includes/user.php';
			wp_delete_user( $user_id );
			delete_option( Schema::LEGACY_VERSION_OPTION );
			delete_option( 'pwsec_deleted_user_cleanup_retries' );
			delete_option( 'pwsec_passkey_deleted_user_cleanup_retries' );
			wp_unschedule_hook( 'pwsec_daily_cleanup' );
			wp_unschedule_hook( 'pwsec_passkey_deleted_user_cleanup_retry' );
			$this->schema->install();
			add_filter( 'query', array( $this, '_create_temporary_tables' ) );
			add_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		}
	}

	public function test_plugin_activation_does_not_install_inactive_passkeys_storage(): void {
		global $wpdb;
		$tables = $this->schema->table_names();
		remove_filter( 'query', array( $this, '_create_temporary_tables' ) );
		remove_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		foreach ( $tables as $table ) {
			$wpdb->query( "DROP TEMPORARY TABLE IF EXISTS {$table}" );
			$wpdb->query( "DROP TABLE IF EXISTS {$table}" );
		}
		delete_option( Schema::VERSION_OPTION );
		delete_option( Schema::LEGACY_VERSION_OPTION );

		try {
			pwsec_activate();
			self::assertSame( 0, Schema::installed_version() );
			foreach ( $tables as $table ) {
				self::assertNull( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) );
			}
		} finally {
			$this->schema->install();
			add_filter( 'query', array( $this, '_create_temporary_tables' ) );
			add_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		}
	}

	public function test_cleanup_handles_expiry_deactivation_and_deleted_users(): void {
		global $wpdb;

		$now          = 1_785_000_000;
		$clock        = static function () use ( &$now ): int {
			return $now;
		};
		$credentials  = new Credential_Store( $wpdb, $clock );
		$ceremonies   = new Ceremony_Store( $wpdb, $clock );
		$rate_limiter = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.7' ) );
		$home_filter  = static fn(): string => 'https://example.org';
		add_filter( 'home_url', $home_filter );

		try {
			$feature = new Feature( $clock );

			$user_id = self::factory()->user->create();
			$credentials->get_or_create_user_handle( $user_id );
			$credentials->add(
				new Credential(
					null,
					$user_id,
					'cred-id-cleanup',
					'{"publicKeyCredentialId":"Y3JlZA"}',
					0,
					array( 'internal' ),
					'platform',
					true,
					false,
					random_bytes( 16 ),
					'Primary',
					new DateTimeImmutable( '@' . $now, new DateTimeZone( 'UTC' ) )
				)
			);
			update_user_meta( $user_id, Recent_Auth::META_KEY, array( 'hash' => $now ) );

			$expired_ceremony = $ceremonies->create(
				'authentication',
				null,
				null,
				'example.org',
				'https://example.org',
				'{"challenge":"AQ"}'
			);
			$rate_limiter->consume( Rate_Limiter::AUTHENTICATION_START );

			$now += Ceremony_Store::LIFETIME_SECONDS + 10;
			$fresh_ceremony = $ceremonies->create(
				'authentication',
				$user_id,
				'session-1',
				'example.org',
				'https://example.org',
				'{"challenge":"Ag"}'
			);
			$fresh_limiter = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.8' ) );
			$fresh_limiter->consume( Rate_Limiter::AUTHENTICATION_START );

			$feature->run_cleanup();
			$tables = $this->schema->table_names();
			self::assertSame( '1', $wpdb->get_var( "SELECT COUNT(*) FROM {$tables['ceremonies']}" ) );
			self::assertNull( $ceremonies->consume( $expired_ceremony, 'authentication', null, null ) );
			self::assertSame(
				'0',
				$wpdb->get_var(
					$wpdb->prepare(
						"SELECT COUNT(*) FROM {$tables['rate_limits']} WHERE expires_at < %s",
						gmdate( 'Y-m-d H:i:s', $now )
					)
				)
			);

			Feature::schedule_cleanup();
			self::assertNotFalse( wp_next_scheduled( Feature::CLEANUP_HOOK ) );
			$feature->handle_deactivation();
			self::assertFalse( wp_next_scheduled( Feature::CLEANUP_HOOK ) );
			self::assertNull( $ceremonies->consume( $fresh_ceremony, 'authentication', $user_id, 'session-1' ) );
			self::assertCount( 1, $credentials->find_by_user( $user_id ) );

			$feature->register_hooks();
			require_once ABSPATH . 'wp-admin/includes/user.php';
			wp_delete_user( $user_id );

			self::assertSame( array(), $credentials->find_by_user( $user_id ) );
			self::assertNull( $credentials->find_handle_by_user_id( $user_id ) );
			self::assertSame( '0', $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$tables['ceremonies']} WHERE user_id = %d", $user_id ) ) );
			self::assertSame( '', get_user_meta( $user_id, Recent_Auth::META_KEY, true ) );
		} finally {
			remove_filter( 'home_url', $home_filter );
			Feature::unschedule_cleanup();
			$this->remove_passkey_feature_callbacks();
		}
	}

	public function test_frontend_boot_performs_zero_passkeys_db_queries_and_defers_rest_composition(): void {
		if ( ! class_exists( 'WP_Screen' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-screen.php';
		}
		if ( ! function_exists( 'set_current_screen' ) ) {
			require_once ABSPATH . 'wp-admin/includes/screen.php';
		}

		update_option( 'pwsec_active_features', array( 'passkeys' ), true );
		wp_load_alloptions( true );
		set_current_screen( 'front' );
		self::assertFalse( is_admin() );

		$home_filter      = static fn(): string => 'https://example.org';
		$frontend_queries = array();
		$query_spy        = static function ( string $sql ) use ( &$frontend_queries ): string {
			$frontend_queries[] = $sql;
			return $sql;
		};

		add_filter( 'home_url', $home_filter );
		$GLOBALS['wp_rest_server'] = null;

		try {
			add_filter( 'query', $query_spy );
			$manager = new \PressWOW\Security\Admin\Feature_Manager();
			$loader  = new \PressWOW\Security\Features\Feature_Loader( $manager );
			$loader->register_hooks();
			remove_filter( 'query', $query_spy );

			self::assertSame( array(), $frontend_queries );
			$feature = $loader->get_loaded_feature( 'passkeys' );
			self::assertInstanceOf( Feature::class, $feature );
			self::assertSame( 5, has_action( 'rest_api_init', array( $feature, 'register_rest_controllers' ) ) );
			self::assertFalse( has_action( 'show_user_profile' ) );
			self::assertFalse( has_action( 'edit_user_profile' ) );
			self::assertFalse( self::hook_has_class( 'rest_api_init', Auth_Controller::class ) );
			self::assertFalse( self::hook_has_class( 'rest_api_init', Account_Controller::class ) );

			do_action( 'rest_api_init', rest_get_server() );
			$routes = rest_get_server()->get_routes();
			self::assertArrayHasKey( '/pwsec/v1/passkeys/authentication/start', $routes );
			self::assertArrayHasKey( '/pwsec/v1/passkeys/authentication/finish', $routes );
			self::assertArrayHasKey( '/pwsec/v1/passkeys/registration/start', $routes );
		} finally {
			remove_filter( 'query', $query_spy );
			remove_filter( 'home_url', $home_filter );
			delete_option( 'pwsec_active_features' );
			$GLOBALS['wp_rest_server'] = null;
			Feature::unschedule_cleanup();
			$this->remove_passkey_feature_callbacks();
		}
	}

	public function test_drain_expired_respects_batch_limit_and_schedules_follow_up(): void {
		global $wpdb;

		$now          = 1_785_500_000;
		$clock        = static function () use ( &$now ): int {
			return $now;
		};
		$ceremonies   = new Ceremony_Store( $wpdb, $clock );
		$rate_limiter = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.40' ) );
		$home_filter  = static fn(): string => 'https://example.org';
		add_filter( 'home_url', $home_filter );

		try {
			$feature = new Feature( $clock );
			for ( $i = 0; $i < 5; ++$i ) {
				$ceremonies->create( 'authentication', null, null, 'example.org', 'https://example.org', '{"c":' . $i . '}' );
				$limiter = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.' . ( 40 + $i ) ) );
				$limiter->consume( Rate_Limiter::AUTHENTICATION_START );
			}

			$now   += Ceremony_Store::LIFETIME_SECONDS + 10;
			$tables = $this->schema->table_names();
			Feature::unschedule_cleanup();

			self::assertTrue( $feature->drain_expired( 2, 2 ) );
			self::assertSame( '1', $wpdb->get_var( "SELECT COUNT(*) FROM {$tables['ceremonies']}" ) );
			self::assertSame( '2', $wpdb->get_var( "SELECT COUNT(*) FROM {$tables['rate_limits']}" ) );
			self::assertNotFalse( wp_next_scheduled( Feature::CLEANUP_FOLLOW_UP_HOOK ) );

			Feature::unschedule_cleanup();
			self::assertFalse( $feature->drain_expired( 2, 2 ) );
			self::assertSame( '0', $wpdb->get_var( "SELECT COUNT(*) FROM {$tables['ceremonies']}" ) );
			self::assertSame( '0', $wpdb->get_var( "SELECT COUNT(*) FROM {$tables['rate_limits']}" ) );
			self::assertFalse( wp_next_scheduled( Feature::CLEANUP_FOLLOW_UP_HOOK ) );
		} finally {
			remove_filter( 'home_url', $home_filter );
			Feature::unschedule_cleanup();
			$this->remove_passkey_feature_callbacks();
		}
	}

	private static function hook_has_class( string $hook_name, string $class_name ): bool {
		$hook = $GLOBALS['wp_filter'][ $hook_name ] ?? null;
		if ( ! $hook instanceof WP_Hook ) {
			return false;
		}

		foreach ( $hook->callbacks as $callbacks ) {
			foreach ( $callbacks as $callback ) {
				$function = $callback['function'] ?? null;
				// phpcs:ignore WordPress.PHP.YodaConditions.NotYoda -- Dynamic instanceof belongs next to its subject.
				if ( is_array( $function ) && ( $function[0] ?? null ) instanceof $class_name ) {
					return true;
				}
			}
		}

		return false;
	}

	private function remove_passkey_feature_callbacks(): void {
		$hooks = array(
			Feature::CLEANUP_HOOK,
			Feature::CLEANUP_FOLLOW_UP_HOOK,
			'admin_init',
			'pwsec_feature_activated_passkeys',
			'pwsec_feature_deactivated_passkeys',
			'pwsec_plugin_deactivating',
			'deleted_user',
			'rest_api_init',
			'rest_post_dispatch',
			'login_enqueue_scripts',
			'login_init',
			'login_form',
			'show_user_profile',
			'edit_user_profile',
			'admin_enqueue_scripts',
		);

		foreach ( $hooks as $hook_name ) {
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
							( $function[0] ?? null ) instanceof Feature
							|| ( $function[0] ?? null ) instanceof Auth_Controller
							|| ( $function[0] ?? null ) instanceof Account_Controller
							|| ( $function[0] ?? null ) instanceof Login_Page
						)
					) {
						remove_filter( $hook_name, $function, (int) $priority );
					}
				}
			}
		}
	}
}
