<?php
/**
 * Polylang function stubs for Maintenance Mode integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

if ( ! function_exists( 'pll_register_string' ) ) {
	function pll_register_string( string $name, string $source, string $group = '' ): void {
		$GLOBALS['pwsec_maintenance_pll_registrations'][] = array( $name, $source, $group );
	}
}

if ( ! function_exists( 'pll__' ) ) {
	function pll__( string $source ): string {
		$GLOBALS['pwsec_maintenance_pll_lookups'][] = $source;
		return (string) ( $GLOBALS['pwsec_maintenance_pll_translation'] ?? $source );
	}
}
