<?php
/**
 * Remove all PressWOW Security owned data.
 *
 * @package PressWOW\Security
 */

declare( strict_types=1 );

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( ! function_exists( 'pwsec_uninstall_site' ) ) {
	/**
	 * Remove per-site tables, options, and scheduled cron hooks.
	 *
	 * @param wpdb $database WordPress database connection.
	 */
	function pwsec_uninstall_site( wpdb $database ): void {
		foreach (
			array(
				'pwsec_daily_cleanup',
				'pwsec_daily_cleanup_follow_up',
				'pwsec_deleted_user_cleanup_retry',
				'pwsec_passkey_daily_cleanup',
				'pwsec_passkey_daily_cleanup_follow_up',
				'pwsec_passkey_deleted_user_cleanup_retry',
			) as $cron_hook
		) {
			wp_unschedule_hook( $cron_hook );
		}

		$tables = array(
			$database->prefix . 'pwsec_passkey_users',
			$database->prefix . 'pwsec_passkey_credentials',
			$database->prefix . 'pwsec_passkey_ceremonies',
			$database->prefix . 'pwsec_security_events',
			$database->prefix . 'pwsec_rate_limits',
			$database->prefix . 'pwsec_passkey_security_events',
			$database->prefix . 'pwsec_passkey_rate_limits',
		);

		foreach ( $tables as $table ) {
			$database->query( "DROP TABLE IF EXISTS `{$table}`" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Exact plugin-owned names during uninstall.
		}

		$option_pattern = $database->esc_like( 'pwsec_' ) . '%';
		$database->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup of plugin-owned options.
			$database->prepare(
				"DELETE FROM {$database->options} WHERE option_name LIKE %s",
				$option_pattern
			)
		);
	}
}

if ( ! function_exists( 'pwsec_uninstall' ) ) {
	/**
	 * Perform standalone plugin data removal across single-site and Multisite installs.
	 *
	 * @param wpdb $database WordPress database connection.
	 */
	function pwsec_uninstall( wpdb $database ): void {
		if ( is_multisite() ) {
			$offset     = 0;
			$batch_size = 100;

			do {
				$site_ids = get_sites(
					array(
						'fields'        => 'ids',
						'number'        => $batch_size,
						'offset'        => $offset,
						'no_found_rows' => true,
					)
				);
				if ( ! is_array( $site_ids ) ) {
					break;
				}

				$site_count = count( $site_ids );
				foreach ( $site_ids as $site_id ) {
					switch_to_blog( (int) $site_id );
					try {
						pwsec_uninstall_site( $database );
					} finally {
						restore_current_blog();
					}
				}

				$offset += $batch_size;
			} while ( $site_count === $batch_size );

			if ( is_string( $database->sitemeta ) && '' !== $database->sitemeta ) {
				$sitemeta_pattern = $database->esc_like( 'pwsec_' ) . '%';
				$database->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup of plugin-owned network options.
					$database->prepare(
						"DELETE FROM {$database->sitemeta} WHERE meta_key LIKE %s",
						$sitemeta_pattern
					)
				);
			}
		} else {
			pwsec_uninstall_site( $database );
		}

		$database->delete( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Uninstall cleanup of plugin-owned user meta.
			$database->usermeta,
			array( 'meta_key' => '_pwsec_recent_authentication' ),
			array( '%s' )
		);
	}
}

if ( isset( $GLOBALS['wpdb'] ) && $GLOBALS['wpdb'] instanceof wpdb ) {
	pwsec_uninstall( $GLOBALS['wpdb'] );
}
