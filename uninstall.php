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
	function pwsec_uninstall_site( wpdb $database ): void {
		wp_unschedule_hook( 'pwsec_passkey_daily_cleanup' );
		wp_unschedule_hook( 'pwsec_passkey_daily_cleanup_follow_up' );

		foreach ( array( 'users', 'credentials', 'ceremonies', 'rate_limits' ) as $suffix ) {
			$table = $database->prefix . 'pwsec_passkey_' . $suffix;
			$database->query( "DROP TABLE IF EXISTS `{$table}`" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Exact plugin-owned names during uninstall.
		}

		$database->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup of plugin-owned options.
			$database->prepare( "DELETE FROM {$database->options} WHERE option_name LIKE %s", $database->esc_like( 'pwsec_' ) . '%' )
		);
	}
}

if ( ! function_exists( 'pwsec_uninstall' ) ) {
	function pwsec_uninstall( wpdb $database ): void {
		if ( is_multisite() ) {
			$offset = 0;
			do {
				$site_ids = get_sites(
					array(
						'fields'        => 'ids',
						'number'        => 100,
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
				$offset += 100;
			} while ( 100 === $site_count );

			if ( is_string( $database->sitemeta ) && '' !== $database->sitemeta ) {
				$database->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup of plugin-owned network options.
					$database->prepare( "DELETE FROM {$database->sitemeta} WHERE meta_key LIKE %s", $database->esc_like( 'pwsec_' ) . '%' )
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
