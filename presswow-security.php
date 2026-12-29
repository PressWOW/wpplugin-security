<?php
/**
 * Plugin Name: PressWOW Security & Privacy
 * Plugin URI: https://presswow.com/security
 * Description: Security and privacy features for WordPress.
 * Version: 1.1.0
 * Requires at least: 7.2
 * Requires PHP: 8.5
 * Update URI: https://console.presswow.com/plugins/presswow-security
 * Author: PressWOW
 * Author URI: https://presswow.com
 * License: MIT
 * Copyright: Copyright (c) 2026 Stefanie Hetjens
 * Text Domain: presswow-security
 * Domain Path: /languages
 *
 * @package PressWOW\Security
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'PWSEC_VERSION', '1.1.0' );
define( 'PWSEC_FILE', __FILE__ );
define( 'PWSEC_PATH', plugin_dir_path( __FILE__ ) );
define( 'PWSEC_URL', plugin_dir_url( __FILE__ ) );
define( 'PWSEC_BASENAME', plugin_basename( __FILE__ ) );

if ( function_exists( 'add_filter' ) ) {
	add_filter(
		'pwmlang_option_paths',
		static function ( mixed $registrations ): array {
			$registrations   = is_array( $registrations ) ? $registrations : array();
			$registrations[] = array(
				'option' => 'pwsec_feature_maintenance_mode_settings',
				'path'   => 'pwsec_maintenance_mode_message',
				'type'   => 'string',
			);
			return $registrations;
		}
	);
}

require_once PWSEC_PATH . 'src/Generated/Plugin_Kernel.php';

function pwsec_check_product_requirements(): bool {
	if ( ! is_multisite() ) {
		return true;
	}

	add_action(
		'admin_notices',
		static fn() => wp_admin_notice(
			esc_html__( 'PressWOW Security & Privacy does not support WordPress Multisite.', 'presswow-security' ),
			array( 'type' => 'error' )
		)
	);
	return false;
}

add_action(
	'plugins_loaded',
	static fn() => \PressWOW\Security\Generated\Plugin_Kernel::boot( null, 'pwsec_check_product_requirements' )
);
add_action( 'init', array( \PressWOW\Security\Generated\Plugin_Kernel::class, 'init_update_checker' ), 10, 0 );

function pwsec_activate( mixed $network_wide = false ): void {
	if ( (bool) $network_wide || is_multisite() ) {
		deactivate_plugins( PWSEC_BASENAME );
		wp_die(
			esc_html__( 'PressWOW Security & Privacy does not support WordPress Multisite.', 'presswow-security' ),
			esc_html__( 'Plugin activation failed', 'presswow-security' ),
			array( 'back_link' => true )
		);
	}

	flush_rewrite_rules();
}

function pwsec_deactivate(): void {
	do_action( 'pwsec_plugin_deactivating' );
	wp_unschedule_hook( 'pwsec_passkey_daily_cleanup' );
	wp_unschedule_hook( 'pwsec_passkey_daily_cleanup_follow_up' );
	flush_rewrite_rules();
}

\PressWOW\Security\Generated\Plugin_Kernel::register_lifecycle_hooks( 'pwsec_activate', 'pwsec_deactivate', true );
