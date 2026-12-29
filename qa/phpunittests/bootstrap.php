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

$GLOBALS['pwsec_test_callbacks'] = array();

if ( ! function_exists( '__' ) ) {
	function __( string $text, string $domain = 'default' ): string {
		unset( $domain );
		return $text;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	function add_filter( string $hook, mixed $callback, int $priority = 10, int $accepted_args = 1 ): bool {
		unset( $accepted_args );
		$GLOBALS['pwsec_test_callbacks'][ $hook ][] = array(
			'callback' => $callback,
			'priority' => $priority,
		);
		return true;
	}
}

if ( ! function_exists( 'remove_filter' ) ) {
	function remove_filter( string $hook, mixed $callback, int $priority = 10 ): bool {
		$entries = $GLOBALS['pwsec_test_callbacks'][ $hook ] ?? array();
		$kept    = array();
		$removed = false;
		foreach ( $entries as $entry ) {
			if ( $entry['callback'] === $callback && $entry['priority'] === $priority ) {
				$removed = true;
				continue;
			}
			$kept[] = $entry;
		}
		$GLOBALS['pwsec_test_callbacks'][ $hook ] = $kept;
		return $removed;
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	function apply_filters( string $hook, mixed $value, mixed ...$args ): mixed {
		foreach ( $GLOBALS['pwsec_test_callbacks'][ $hook ] ?? array() as $entry ) {
			if ( is_callable( $entry['callback'] ) ) {
				$value = ( $entry['callback'] )( $value, ...$args );
			}
		}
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
