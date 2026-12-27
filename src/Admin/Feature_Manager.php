<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: scripts/templates/plugin-kernel/Feature_Manager.security.php.tpl
 * Regenerate with: scripts/sync-plugin-kernel
 */
/**
 * Feature discovery and activation state.
 *
 * @package PressWOW\Security\Admin
 */

declare( strict_types=1 );

namespace PressWOW\Security\Admin;

/**
 * Discover valid feature manifests and manage enabled features.
 */
class Feature_Manager {

	private const OPTION_KEY = 'pwsec_active_features';

	private const AUTOLOAD_VERSION = 2;

	/**
	 * Discovered manifests keyed by slug.
	 *
	 * @var array<string, array<string, mixed>>
	 */
	private array $features = array();

	/**
	 * Active, discovered feature slugs.
	 *
	 * @var array<string>
	 */
	private array $active_features = array();

	public function __construct() {
		$this->discover_features();

		$stored = get_option( self::OPTION_KEY, array() );
		$stored = is_array( $stored ) ? $stored : array();
		if ( array() === $this->features ) {
			$this->active_features = array_values( array_filter( $stored, 'is_string' ) );
			return;
		}

		$normalized = array_values(
			array_unique(
				array_filter(
					$stored,
					fn( mixed $slug ): bool => is_string( $slug ) && isset( $this->features[ $slug ] )
				)
			)
		);

		$this->active_features = $normalized;
	}

	/**
	 * Get every discovered feature in deterministic order.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public function get_all_features(): array {
		return $this->features;
	}

	/**
	 * Get enabled, discovered feature slugs.
	 *
	 * @return array<string>
	 */
	public function get_active_slugs(): array {
		return $this->active_features;
	}

	public function is_active( string $slug ): bool {
		return in_array( $slug, $this->active_features, true );
	}

	public function activate( string $slug ): bool {
		if ( ! isset( $this->features[ $slug ] ) ) {
			return false;
		}

		if ( ! $this->is_active( $slug ) ) {
			$this->active_features[] = $slug;
			$this->save_active_features();
			do_action( 'pwsec_feature_activated_' . $slug );
		}

		return true;
	}

	public function deactivate( string $slug ): bool {
		if ( ! isset( $this->features[ $slug ] ) ) {
			return false;
		}

		if ( $this->is_active( $slug ) ) {
			$this->active_features = array_values( array_diff( $this->active_features, array( $slug ) ) );
			$this->save_active_features();
			do_action( 'pwsec_feature_deactivated_' . $slug );
		}

		return true;
	}

	/**
	 * Persist deduplicated active slugs while pruning retired features when the registry is loaded.
	 */
	private function save_active_features(): void {
		$filtered = array_filter( $this->active_features, 'is_string' );
		if ( array() !== $this->features ) {
			$filtered = array_filter(
				$filtered,
				fn( string $active_slug ): bool => isset( $this->features[ $active_slug ] )
			);
		}
		$this->active_features = array_values( array_unique( $filtered ) );
		update_option( self::OPTION_KEY, $this->active_features, true );
	}

	public function migrate_autoload_policy(): void {
		if ( array() !== $this->features && get_option( self::OPTION_KEY, array() ) !== $this->active_features ) {
			$this->save_active_features();
		}

		$version_option = self::OPTION_KEY . '_autoload_version';
		if ( self::AUTOLOAD_VERSION <= (int) get_option( $version_option, 0 ) ) {
			return;
		}
		wp_set_option_autoload( self::OPTION_KEY, true );
		$updated = update_option( $version_option, self::AUTOLOAD_VERSION, true );
		if ( ! $updated ) {
			wp_set_option_autoload( $version_option, true );
		}
	}

	/**
	 * Get one manifest.
	 *
	 * @param string $slug Feature slug.
	 * @return array<string, mixed>|null
	 */
	public function get_feature_metadata( string $slug ): ?array {
		return $this->features[ $slug ] ?? null;
	}

	/**
	 * Compatibility alias for existing callers.
	 *
	 * @param string $slug Feature slug.
	 * @return array<string, mixed>|null
	 */
	public function get_feature( string $slug ): ?array {
		return $this->get_feature_metadata( $slug );
	}

	/**
	 * Load the committed feature registry.
	 *
	 * @return void
	 */
	private function discover_features(): void {
		$registry_file = PWSEC_PATH . 'generated/feature-registry.php';
		if ( ! is_file( $registry_file ) ) {
			_doing_it_wrong( __METHOD__, 'The generated feature registry is missing. Run scripts/generate-metadata-registries from the engineering workspace.', esc_html( PWSEC_VERSION ) );
			return;
		}

		$features = require $registry_file;
		if ( ! is_array( $features ) ) {
			_doing_it_wrong( __METHOD__, 'The generated feature registry is invalid. Run scripts/generate-metadata-registries from the engineering workspace.', esc_html( PWSEC_VERSION ) );
			return;
		}

		foreach ( $features as $slug => $data ) {
			if (
				! is_string( $slug )
				|| ! is_array( $data )
				|| ( $data['slug'] ?? null ) !== $slug
				|| ! is_string( $data['feature_class'] ?? null )
				|| '' === trim( $data['feature_class'] )
				|| ! is_string( $data['path'] ?? null )
				|| str_starts_with( $data['path'], '/' )
				|| in_array( '..', explode( '/', $data['path'] ), true )
			) {
				_doing_it_wrong( __METHOD__, 'The generated feature registry contains invalid metadata.', esc_html( PWSEC_VERSION ) );
				$this->features = array();
				return;
			}

			$data['path']            = PWSEC_PATH . $data['path'];
			$this->features[ $slug ] = $data;
		}
	}
}
