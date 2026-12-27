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
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'pwsec_daily_cleanup' );
		wp_schedule_single_event( time() + 60, 'pwsec_deleted_user_cleanup_retry', array( $user_id ) );
		update_option( 'pwsec_deleted_user_cleanup_retries', array( $user_id => 1 ), false );
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'pwsec_passkey_daily_cleanup' );
		wp_schedule_single_event( time() + 300, 'pwsec_passkey_daily_cleanup_follow_up' );
		wp_schedule_single_event( time() + 60, 'pwsec_passkey_deleted_user_cleanup_retry', array( $user_id ) );
		update_option( 'pwsec_passkey_deleted_user_cleanup_retries', array( $user_id => 1 ), false );

		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', true );
		}
		$table_states  = array();
		$drop_error    = '';
		$unowned_state = null;
		$owned_option  = null;
		$guard_option  = null;
		$owned_meta    = null;
		$guard_meta    = null;
		$scheduled     = null;
		$retry_scheduled = null;
		$retry_state     = null;
		$passkey_scheduled           = null;
		$passkey_follow_up_scheduled = null;
		$passkey_retry_scheduled     = null;
		try {
			require dirname( __DIR__, 4 ) . '/uninstall.php';
			wp_cache_flush();
			$previous_suppression = $wpdb->suppress_errors( true );
			foreach ( $tables as $table ) {
				$wpdb->get_var( "SELECT COUNT(*) FROM `{$table}`" );
				$table_states[ $table ] = (string) $wpdb->last_error;
			}
			$wpdb->get_var( "SELECT COUNT(*) FROM `{$unowned}`" );
			$drop_error    = (string) $wpdb->last_error;
			$unowned_state = '' === $drop_error ? $unowned : null;
			$wpdb->suppress_errors( $previous_suppression );
			$owned_option = get_option( 'pwsec_owned_test', false );
			$guard_option = get_option( 'unrelated_guard' );
			$owned_meta   = get_user_meta( $user_id, '_pwsec_recent_authentication', true );
			$guard_meta   = get_user_meta( $user_id, 'unrelated_guard', true );
			$scheduled    = wp_next_scheduled( 'pwsec_daily_cleanup' );
			$retry_scheduled = wp_next_scheduled( 'pwsec_deleted_user_cleanup_retry', array( $user_id ) );
			$retry_state     = get_option( 'pwsec_deleted_user_cleanup_retries', false );
			$passkey_scheduled           = wp_next_scheduled( 'pwsec_passkey_daily_cleanup' );
			$passkey_follow_up_scheduled = wp_next_scheduled( 'pwsec_passkey_daily_cleanup_follow_up' );
			$passkey_retry_scheduled     = wp_next_scheduled( 'pwsec_passkey_deleted_user_cleanup_retry', array( $user_id ) );
		} finally {
			$schema->install();
			$wpdb->query( "DROP TABLE IF EXISTS {$unowned}" );
			add_filter( 'query', array( $this, '_create_temporary_tables' ) );
			add_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		}

		self::assertSame( '', $drop_error );
		foreach ( $table_states as $state ) {
			self::assertNotSame( '', $state );
		}
		self::assertSame( $unowned, $unowned_state );
		self::assertFalse( $owned_option );
		self::assertSame( 'keep-me', $guard_option );
		self::assertSame( '', $owned_meta );
		self::assertSame( 'keep-me', $guard_meta );
		self::assertFalse( $scheduled );
		self::assertFalse( $retry_scheduled );
		self::assertFalse( $retry_state );
		self::assertFalse( $passkey_scheduled );
		self::assertFalse( $passkey_follow_up_scheduled );
		self::assertFalse( $passkey_retry_scheduled );
		delete_option( 'unrelated_guard' );
	}
}
