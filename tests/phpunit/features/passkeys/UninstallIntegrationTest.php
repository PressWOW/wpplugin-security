<?php
/**
 * Standalone uninstall integration test.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Exact plugin-owned test table identifiers.

use PressWOW\Security\Features\Passkeys\Schema;

final class UninstallIntegrationTest extends WP_UnitTestCase {

	public function test_uninstall_removes_exact_plugin_data_and_preserves_unrelated_data(): void {
		global $wpdb;
		remove_filter( 'query', array( $this, '_create_temporary_tables' ) );
		remove_filter( 'query', array( $this, '_drop_temporary_tables' ) );

		$schema = new Schema( $wpdb );
		foreach ( $schema->table_names() as $table ) {
			$wpdb->query( "DROP TEMPORARY TABLE IF EXISTS `{$table}`" );
			$wpdb->query( "DROP TABLE IF EXISTS `{$table}`" );
		}
		$schema->install();
		$tables  = $schema->table_names();
		$unowned = $wpdb->prefix . 'pwsec_unrelated_guard';
		$wpdb->query( "CREATE TABLE {$unowned} (id bigint unsigned NOT NULL PRIMARY KEY) ENGINE=InnoDB" );
		update_option( 'pwsec_owned_test', 'delete-me', false );
		update_option( 'unrelated_guard', 'keep-me', false );
		$user_id = self::factory()->user->create();
		update_user_meta( $user_id, '_pwsec_recent_authentication', array( 'session-hash' => 123 ) );
		update_user_meta( $user_id, 'unrelated_guard', 'keep-me' );
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'pwsec_passkey_daily_cleanup' );
		wp_schedule_single_event( time() + 300, 'pwsec_passkey_daily_cleanup_follow_up' );

		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', true );
		}

		$table_errors = array();
		$unowned_err  = '';
		try {
			require dirname( __DIR__, 4 ) . '/uninstall.php';
			wp_cache_flush();
			$prev = $wpdb->suppress_errors( true );
			foreach ( $tables as $table ) {
				$wpdb->get_var( "SELECT COUNT(*) FROM `{$table}`" );
				$table_errors[ $table ] = (string) $wpdb->last_error;
			}
			$wpdb->get_var( "SELECT COUNT(*) FROM `{$unowned}`" );
			$unowned_err = (string) $wpdb->last_error;
			$wpdb->suppress_errors( $prev );

			$owned_option  = get_option( 'pwsec_owned_test', false );
			$guard_option  = get_option( 'unrelated_guard' );
			$owned_meta    = get_user_meta( $user_id, '_pwsec_recent_authentication', true );
			$guard_meta    = get_user_meta( $user_id, 'unrelated_guard', true );
			$daily_next    = wp_next_scheduled( 'pwsec_passkey_daily_cleanup' );
			$followup_next = wp_next_scheduled( 'pwsec_passkey_daily_cleanup_follow_up' );
		} finally {
			$schema->install();
			$wpdb->query( "DROP TABLE IF EXISTS {$unowned}" );
			delete_option( 'unrelated_guard' );
			add_filter( 'query', array( $this, '_create_temporary_tables' ) );
			add_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		}

		self::assertSame( '', $unowned_err );
		foreach ( $table_errors as $table => $error ) {
			self::assertNotSame( '', $error, $table );
		}
		self::assertFalse( $owned_option );
		self::assertSame( 'keep-me', $guard_option );
		self::assertSame( '', $owned_meta );
		self::assertSame( 'keep-me', $guard_meta );
		self::assertFalse( $daily_next );
		self::assertFalse( $followup_next );
	}
}
