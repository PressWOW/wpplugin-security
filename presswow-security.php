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

/**
 * Register Security's language-aware option paths with PressWOW Multi-Language.
 *
 * Registration happens while plugin files are loaded so the provider can
 * freeze its option registry safely on `plugins_loaded` regardless of plugin
 * activation order.
 *
 * @param mixed $registrations Existing option-path registrations.
 * @return array<int|string, mixed>
 */
function pwsec_register_multilanguage_option_paths( mixed $registrations ): array {
	$registrations   = is_array( $registrations ) ? $registrations : array();
	$registrations[] = array(
		'option' => 'pwsec_feature_maintenance_mode_settings',
		'path'   => 'pwsec_maintenance_mode_message',
		'type'   => 'string',
	);

	return $registrations;
}
if ( function_exists( 'add_filter' ) ) {
	add_filter( 'pwmlang_option_paths', 'pwsec_register_multilanguage_option_paths' );
}

require_once PWSEC_PATH . 'src/Generated/Plugin_Kernel.php';

/**
 * Check Security's single-site requirement.
 *
 * @return bool True when product-specific requirements are met.
 */
function pwsec_check_product_requirements(): bool {
	if ( ! is_multisite() ) {
		return true;
	}

	add_action(
		'admin_notices',
		static function (): void {
			printf(
				'<div class="notice notice-error"><p>%s</p></div>',
				esc_html__( 'PressWOW Security & Privacy does not support WordPress Multisite.', 'presswow-security' )
			);
		}
	);

	return false;
}

/**
 * Load the generated release autoloader.
 *
 * This deterministic Composer loader maps first-party plugin classes and the
 * isolated production dependency tree. WordPress never loads the development
 * `vendor/autoload.php` file.
 *
 * @return bool True when the release loader and shell dependencies are available.
 */
function pwsec_load_release_autoloader(): bool {
	static $loaded = false;
	if ( $loaded ) {
		return true;
	}

	if ( ! \PressWOW\Security\Generated\Plugin_Kernel::load_autoloader() ) {
		return false;
	}

	$loaded = class_exists( 'PressWOW\\Security\\Plugin' );

	return $loaded;
}

/**
 * Check runtime requirements.
 *
 * @return bool True when the plugin can initialize.
 */
function pwsec_check_requirements(): bool {
	return \PressWOW\Security\Generated\Plugin_Kernel::check_requirements( 'pwsec_check_product_requirements' );
}

/**
 * Initialize the plugin.
 *
 * @return void
 */
function pwsec_init(): void {
	if ( ! pwsec_check_requirements() ) {
		return;
	}

	if ( ! pwsec_load_release_autoloader() ) {
		if ( is_readable( PWSEC_PATH . 'vendor-prefixed/autoload.php' ) ) {
			add_action(
				'admin_notices',
				static function (): void {
					printf(
						'<div class="notice notice-error"><p>%s</p></div>',
						esc_html__(
							'PressWOW Security & Privacy could not load its isolated production dependencies. Reinstall the plugin from an official release package.',
							'presswow-security'
						)
					);
				}
			);
		}
		return;
	}

	\PressWOW\Security\Plugin::instance()->init();
}
add_action( 'plugins_loaded', 'pwsec_init' );

/**
 * Initialize native Console updates independently from product dependencies.
 *
 * @return void
 */
function pwsec_init_update_checker(): void {
	\PressWOW\Security\Generated\Plugin_Kernel::init_update_checker();
}
add_action( 'init', 'pwsec_init_update_checker' );

/**
 * Activate the plugin.
 *
 * @param mixed $network_wide Whether the plugin is being network activated.
 * @return void
 */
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

/**
 * Deactivate the plugin.
 *
 * @return void
 */
function pwsec_deactivate(): void {
	do_action( 'pwsec_plugin_deactivating' );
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
	flush_rewrite_rules();
}

\PressWOW\Security\Generated\Plugin_Kernel::register_lifecycle_hooks(
	'pwsec_activate',
	'pwsec_deactivate',
	true
);
