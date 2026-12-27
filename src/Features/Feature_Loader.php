<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: scripts/templates/plugin-kernel/Feature_Loader.security.php.tpl
 * Regenerate with: scripts/sync-plugin-kernel
 */
/**
 * Feature loader.
 *
 * Loads and initializes active features.
 *
 * @package PressWOW\Security\Features
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features;

use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Contracts\Admin_Feature_Interface;
use PressWOW\Security\Contracts\Feature_Interface;
use Throwable;

/**
 * Loads active features and calls their hook registration methods.
 */
class Feature_Loader {

	/**
	 * Loaded feature instances.
	 *
	 * @var array<string, Feature_Interface>
	 */
	private array $loaded_features = array();

	/**
	 * Constructor.
	 *
	 * @param Feature_Manager $feature_manager Feature manager instance.
	 */
	public function __construct(
		private Feature_Manager $feature_manager,
	) {}

	/**
	 * Load and register hooks for all active features.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		$is_admin = is_admin();

		foreach ( $this->feature_manager->get_active_slugs() as $slug ) {
			$feature = $this->feature_manager->get_feature_metadata( $slug );
			$class   = $feature['feature_class'] ?? '';

			if ( empty( $class ) || ! class_exists( $class ) ) {
				continue;
			}

			try {
				$instance = new $class();
			} catch ( Throwable $error ) {
				$this->register_initialization_failure( (string) ( $feature['name'] ?? $slug ) );
				error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
					sprintf( 'PressWOW Security feature %s failed to initialize: %s', $slug, $error->getMessage() )
				);
				continue;
			}
			if ( ! $instance instanceof Feature_Interface ) {
				continue;
			}

			$instance->register_hooks();

			if ( $is_admin && $instance instanceof Admin_Feature_Interface ) {
				$instance->register_admin_hooks();
			}

			$this->loaded_features[ $slug ] = $instance;
		}
	}

	/**
	 * Get a loaded feature instance.
	 *
	 * @param string $slug Feature slug.
	 * @return Feature_Interface|null
	 */
	public function get_loaded_feature( string $slug ): ?Feature_Interface {
		return $this->loaded_features[ $slug ] ?? null;
	}

	private function register_initialization_failure( string $feature_name ): void {
		add_action(
			'admin_notices',
			static function () use ( $feature_name ): void {
				printf(
					'<div class="notice notice-error"><p>%s</p></div>',
					esc_html(
						sprintf(
							/* translators: %s: feature name. */
							__( '%s could not initialize. Review the site error log.', 'presswow-security' ),
							$feature_name
						)
					)
				);
			}
		);
	}
}
