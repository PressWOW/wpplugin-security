<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: scripts/templates/plugin-kernel/Feature_Manager.clean.php.tpl
 * Regenerate with: scripts/sync-plugin-kernel
 */
/**
 * Feature manager.
 *
 * Loads generated feature metadata and manages activation state.
 *
 * @package PressWOW\Security\Admin
 */

declare( strict_types=1 );

namespace PressWOW\Security\Admin;

/**
 * Manages feature discovery, activation, and deactivation.
 */
class Feature_Manager {

	/**
	 * WordPress option key for active features.
	 */
	private const OPTION_KEY = 'pwsec_active_features';

	/**
	 * Discovered features keyed by slug.
	 *
	 * @var array<string, array<string, mixed>>
	 */
	private array $features = array();

	public function __construct() {
		$this->discover_features();
		add_action( 'update_option_' . self::OPTION_KEY, array( self::class, 'notify_deactivations' ), 10, 2 );
	}

	/** Handle manager and direct option writes through the same WordPress hook. */
	public static function notify_deactivations( mixed $old, mixed $updated ): void {
		foreach ( array_diff( self::slugs( $old ), self::slugs( $updated ) ) as $slug ) {
			/** Fires once for each slug removed from the active feature list. */
			do_action( 'pwsec_feature_deactivated', $slug );
		}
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

	/**
	 * Get all discovered features.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public function get_all_features(): array {
		return $this->features;
	}

	/** @return list<string> */
	private static function slugs( mixed $value ): array {
		return is_array( $value ) ? array_values( array_unique( array_filter( $value, 'is_string' ) ) ) : array();
	}

	/** @return list<string> */
	public function get_active_slugs(): array {
		$active = self::slugs( get_option( self::OPTION_KEY, array() ) );
		return array_values( array_filter( $active, fn( string $slug ): bool => isset( $this->features[ $slug ] ) ) );
	}

	public function is_active( string $slug ): bool {
		return in_array( $slug, $this->get_active_slugs(), true );
	}

	public function activate( string $slug ): bool {
		return $this->set_active( $slug, true );
	}

	public function deactivate( string $slug ): bool {
		return $this->set_active( $slug, false );
	}

	private function set_active( string $slug, bool $enabled ): bool {
		if ( ! isset( $this->features[ $slug ] ) ) {
			return false;
		}

		$active = $this->get_active_slugs();
		if ( in_array( $slug, $active, true ) === $enabled ) {
			return true;
		}

		$next = $enabled ? array( ...$active, $slug ) : array_values( array_diff( $active, array( $slug ) ) );
		$done = update_option( self::OPTION_KEY, $next, true );
		if ( $done ) {
			do_action( ( $enabled ? 'pwsec_feature_activated_' : 'pwsec_feature_deactivated_' ) . $slug );
		}
		return $done;
	}

	/**
	 * Get a single feature's data.
	 *
	 * @param string $slug Feature slug.
	 * @return array<string, mixed>|null
	 */
	public function get_feature_metadata( string $slug ): ?array {
		return $this->features[ $slug ] ?? null;
	}
}
