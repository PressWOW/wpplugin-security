<?php
/**
 * Maintenance Mode runtime settings.
 *
 * @package PressWOW\Security\Features\MaintenanceMode
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\MaintenanceMode;

use PressWOW\Security\Admin\Feature_Settings;

final class Settings {

	private const PROVIDER_MULTILANGUAGE = 'presswow-multilanguage';

	private const PROVIDER_POLYLANG = 'polylang';

	private const PROVIDER_NEUTRAL = 'neutral';

	private Feature_Settings $feature_settings;

	/** @var array<string, mixed> */
	private array $feature;

	public function __construct( ?Feature_Settings $feature_settings = null ) {
		$this->feature_settings = $feature_settings ?? new Feature_Settings();
		$this->feature          = array( 'path' => dirname( __DIR__ ) . '/' );
	}

	public function is_enabled(): bool {
		return true === ( $this->get_settings()['pwsec_maintenance_mode_enabled'] ?? null );
	}

	public function get_source_message(): string {
		$message = $this->get_settings()['pwsec_maintenance_mode_message'] ?? null;

		return is_string( $message ) ? $message : '';
	}

	public function get_message(): string {
		$message = $this->get_source_message();

		return self::PROVIDER_POLYLANG === $this->get_multilingual_provider() && function_exists( 'pll__' )
		? pll__( $message )
		: $message;
	}

	public function get_multilingual_provider(): string {
		if ( function_exists( 'pwmlang_with_language' ) ) {
			return self::PROVIDER_MULTILANGUAGE;
		}

		if ( function_exists( 'pll__' ) || function_exists( 'pll_register_string' ) ) {
			return self::PROVIDER_POLYLANG;
		}

		return self::PROVIDER_NEUTRAL;
	}

	public function get_retry_after(): int {
		return (int) ( $this->get_settings()['pwsec_maintenance_mode_retry_after'] ?? 0 );
	}

	public function get_bypass_parameter(): string {
		$parameter = sanitize_key(
			(string) ( $this->get_settings()['pwsec_maintenance_mode_bypass_parameter'] ?? '' )
		);

		return '' !== $parameter && ! in_array( $parameter, array( 'p', 'access' ), true )
		? $parameter
		: 'bypass';
	}

	/** @return array<string, mixed> */
	private function get_settings(): array {
		return $this->feature_settings->get_settings( 'maintenance-mode', $this->feature );
	}
}
