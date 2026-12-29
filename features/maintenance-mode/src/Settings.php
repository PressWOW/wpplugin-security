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

	private readonly Feature_Settings $feature_settings;

	/** @var array<string, mixed> */
	private readonly array $feature;

	public function __construct( ?Feature_Settings $feature_settings = null ) {
		$this->feature_settings = $feature_settings ?? new Feature_Settings();
		$this->feature          = array( 'path' => dirname( __DIR__ ) . '/' );
	}

	public function is_enabled(): bool {
		return true === ( $this->all()['pwsec_maintenance_mode_enabled'] ?? null );
	}

	public function get_message(): string {
		$message = $this->all()['pwsec_maintenance_mode_message'] ?? null;
		return is_string( $message ) ? $message : '';
	}

	public function get_retry_after(): int {
		return (int) ( $this->all()['pwsec_maintenance_mode_retry_after'] ?? 0 );
	}

	public function get_bypass_parameter(): string {
		$parameter = sanitize_key( (string) ( $this->all()['pwsec_maintenance_mode_bypass_parameter'] ?? '' ) );
		return '' !== $parameter && ! in_array( $parameter, array( 'p', 'access' ), true ) ? $parameter : 'bypass';
	}

	/** @return array<string, mixed> */
	private function all(): array {
		return $this->feature_settings->get_settings( 'maintenance-mode', $this->feature );
	}
}
