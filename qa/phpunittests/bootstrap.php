<?php
/**
 * Bootstrap pure PHP unit tests.
 */

declare( strict_types=1 );

$plugin_dir = dirname( __DIR__, 2 );
require_once $plugin_dir . '/vendor/autoload.php';
require_once $plugin_dir . '/vendor-prefixed/autoload.php';

if ( ! defined( 'PWSEC_PATH' ) ) {
	define( 'PWSEC_PATH', $plugin_dir . '/' );
	define( 'PWSEC_URL', 'https://example.test/wp-content/plugins/presswow-security/' );
	define( 'PWSEC_VERSION', '0.0.0' );
	define( 'PWSEC_BASENAME', 'presswow-security/presswow-security.php' );
}

$GLOBALS['pwsec_test_options']         = array();
$GLOBALS['pwsec_test_option_autoload'] = array();
$GLOBALS['pwsec_test_option_writes']   = array();
$GLOBALS['pwsec_test_hooks']           = array();
$GLOBALS['pwsec_test_callbacks']       = array();

if ( ! function_exists( 'get_option' ) ) {
	function get_option( string $key, mixed $fallback = false ): mixed {
		return $GLOBALS['pwsec_test_options'][ $key ] ?? $fallback;
	}
}

if ( ! function_exists( '__' ) ) {
	function __( string $text, string $domain = 'default' ): string {
		unset( $domain );
		return $text;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	function update_option( string $key, mixed $value, bool $autoload = true ): bool {
		$GLOBALS['pwsec_test_options'][ $key ]         = $value;
		$GLOBALS['pwsec_test_option_autoload'][ $key ] = $autoload;
		$GLOBALS['pwsec_test_option_writes'][]         = $key;
		return true;
	}
}

if ( ! function_exists( 'wp_set_option_autoload' ) ) {
	function wp_set_option_autoload( string $option, bool $autoload ): bool {
		$GLOBALS['pwsec_test_option_autoload'][ $option ] = $autoload;
		return true;
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	function sanitize_key( string $key ): string {
		return strtolower( (string) preg_replace( '/[^a-z0-9_\\-]/', '', $key ) );
	}
}

if ( ! function_exists( 'is_admin' ) ) {
	function is_admin(): bool {
		return true;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	function add_action( string $hook, mixed $callback, int $priority = 10, int $accepted_args = 1 ): bool {
		unset( $accepted_args );
		$GLOBALS['pwsec_test_hooks'][]              = $hook;
		$GLOBALS['pwsec_test_callbacks'][ $hook ][] = array(
			'callback' => $callback,
			'priority' => $priority,
		);
		return true;
	}
}

if ( ! function_exists( 'has_action' ) ) {
	function has_action( string $hook, mixed $callback = false ): int|bool {
		$callbacks = $GLOBALS['pwsec_test_callbacks'][ $hook ] ?? array();
		if ( false === $callback ) {
			return array() !== $callbacks;
		}

		foreach ( $callbacks as $registered ) {
			if ( $callback === $registered['callback'] ) {
				return $registered['priority'];
			}
		}

		return false;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	function add_filter( string $hook, mixed $callback, int $priority = 10, int $accepted_args = 1 ): bool {
		unset( $accepted_args );
		$GLOBALS['pwsec_test_hooks'][]              = $hook;
		$GLOBALS['pwsec_test_callbacks'][ $hook ][] = array(
			'callback' => $callback,
			'priority' => $priority,
		);
		return true;
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	function apply_filters( string $hook, mixed $value, mixed ...$args ): mixed {
		unset( $hook, $args );
		return $value;
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	function wp_salt( string $scheme = 'auth' ): string {
		return 'unit-test-' . $scheme . '-salt';
	}
}

if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( mixed $value, int $flags = 0, int $depth = 512 ): string|false {
		return json_encode( $value, $flags, $depth );
	}
}

if ( ! function_exists( 'load_plugin_textdomain' ) ) {
	function load_plugin_textdomain( string $domain, bool $deprecated = false, string $path = '' ): bool {
		unset( $domain, $deprecated, $path );
		return true;
	}
}
