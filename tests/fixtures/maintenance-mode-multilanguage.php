<?php
/**
 * PressWOW Multi-Language public-contract fixture for Maintenance Mode tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

$GLOBALS['pwsec_maintenance_pwmlang_context']      = 'en';
$GLOBALS['pwsec_maintenance_pwmlang_default']      = 'en';
$GLOBALS['pwsec_maintenance_pwmlang_translations'] = array();
$GLOBALS['pwsec_maintenance_pwmlang_mode']         = 'linked';
$GLOBALS['pwsec_maintenance_pll_lookups']          = array();

if ( ! function_exists( 'pwmlang_with_language' ) ) {
	function pwmlang_with_language( string $language, callable $callback ): mixed {
		$previous                                     = $GLOBALS['pwsec_maintenance_pwmlang_context'];
		$GLOBALS['pwsec_maintenance_pwmlang_context'] = $language;

		try {
			return $callback();
		} finally {
			$GLOBALS['pwsec_maintenance_pwmlang_context'] = $previous;
		}
	}
}

if ( ! function_exists( 'pwmlang_get_current_language' ) ) {
	function pwmlang_get_current_language(): string {
		return (string) $GLOBALS['pwsec_maintenance_pwmlang_context'];
	}
}

if ( ! function_exists( 'pll_register_string' ) ) {
	function pll_register_string( string $name, string $source, string $group = '' ): void {
		$GLOBALS['pwsec_maintenance_pll_registrations'][] = array( $name, $source, $group );
	}
}

if ( ! function_exists( 'pll__' ) ) {
	function pll__( string $source ): string {
		$GLOBALS['pwsec_maintenance_pll_lookups'][] = $source;
		return 'Unexpected Polylang translation';
	}
}

$pwsec_option_is_registered = static function (): bool {
	foreach ( apply_filters( 'pwmlang_option_paths', array() ) as $registration ) {
		if (
			is_array( $registration )
			&& 'pwsec_feature_maintenance_mode_settings' === ( $registration['option'] ?? null )
			&& 'pwsec_maintenance_mode_message' === ( $registration['path'] ?? null )
			&& 'string' === ( $registration['type'] ?? null )
		) {
			return true;
		}
	}

	return false;
};

add_filter(
	'option_pwsec_feature_maintenance_mode_settings',
	static function ( mixed $raw ) use ( $pwsec_option_is_registered ): mixed {
		if ( ! $pwsec_option_is_registered() || ! is_array( $raw ) ) {
			return $raw;
		}

		$language = (string) $GLOBALS['pwsec_maintenance_pwmlang_context'];
		$default  = (string) $GLOBALS['pwsec_maintenance_pwmlang_default'];
		if ( $language === $default ) {
			return $raw;
		}

		$message = $GLOBALS['pwsec_maintenance_pwmlang_translations'][ $language ]
			?? $GLOBALS['pwsec_maintenance_pwmlang_translations'][ $default ]
			?? null;
		if ( is_string( $message ) ) {
			$raw['pwsec_maintenance_mode_message'] = $message;
		}

		return $raw;
	},
	10,
	2
);

add_filter(
	'pre_update_option_pwsec_feature_maintenance_mode_settings',
	static function ( mixed $value, mixed $old_value ) use ( $pwsec_option_is_registered ): mixed {
		if ( ! $pwsec_option_is_registered() || ! is_array( $value ) ) {
			return $value;
		}

		$language = (string) $GLOBALS['pwsec_maintenance_pwmlang_context'];
		$default  = (string) $GLOBALS['pwsec_maintenance_pwmlang_default'];
		if ( $language === $default ) {
			return $value;
		}

		$message = $value['pwsec_maintenance_mode_message'] ?? null;
		if ( is_string( $message ) ) {
			$GLOBALS['pwsec_maintenance_pwmlang_translations'][ $language ] = $message;
		}

		return $old_value;
	},
	10,
	3
);
