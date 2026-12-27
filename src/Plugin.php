<?php
/**
 * Main plugin orchestrator.
 *
 * @package PressWOW\Security
 */

declare( strict_types=1 );

namespace PressWOW\Security;

use PressWOW\Security\Admin\Feature_List_Page;
use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\Feature_Loader;
use WP_HTTP_Response;
use WP_REST_Request;

/**
 * Plugin singleton and service container.
 */
final class Plugin {

	public const ABILITY_CATEGORY = 'presswow-security';

	private static ?Plugin $instance = null;

	/**
	 * Registered services.
	 *
	 * @var array<string, object>
	 */
	private array $services = array();

	private bool $initialized = false;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	private function __construct() {}

	private function __clone() {}

	/**
	 * Initialize services once.
	 *
	 * @return void
	 */
	public function init(): void {
		if ( $this->initialized ) {
			return;
		}

		$this->initialized                 = true;
		$this->services['feature_manager'] = new Feature_Manager();
		$this->services['feature_loader']  = new Feature_Loader( $this->services['feature_manager'] );
		add_filter( 'rest_post_dispatch', array( $this, 'add_rest_no_store_headers' ), 10, 3 );
		$this->services['feature_loader']->register_hooks();
		add_action( 'wp_abilities_api_categories_init', array( $this, 'register_ability_category' ) );

		if ( is_admin() ) {
			$this->services['feature_settings']  = new Feature_Settings();
			$this->services['feature_list_page'] = new Feature_List_Page( $this->services['feature_manager'], $this->services['feature_settings'] );
			$this->services['feature_list_page']->register_hooks();
		}
	}

	/**
	 * Ensure PressWOW Security REST responses carry `no-store` cache headers.
	 *
	 * @param mixed $response Outgoing REST response.
	 * @param mixed $server   REST server instance.
	 * @param mixed $request  Incoming REST request.
	 * @return mixed
	 */
	public function add_rest_no_store_headers( mixed $response, mixed $server = null, mixed $request = null ): mixed {
		unset( $server );
		if ( ! $response instanceof WP_HTTP_Response || ! $request instanceof WP_REST_Request ) {
			return $response;
		}

		$route = strtolower( '/' . ltrim( $request->get_route(), '/' ) );
		if ( '/pwsec/v1' !== $route && ! str_starts_with( $route, '/pwsec/v1/' ) ) {
			return $response;
		}

		$response->header( 'Cache-Control', 'no-store, private' );
		$response->header( 'Pragma', 'no-cache' );

		return $response;
	}

	/**
	 * Register the shared PressWOW Security ability category.
	 *
	 * @return void
	 */
	public function register_ability_category(): void {
		wp_register_ability_category(
			self::ABILITY_CATEGORY,
			array(
				'label'       => __( 'PressWOW Security & Privacy', 'presswow-security' ),
				'description' => __( 'Abilities exposed by active PressWOW Security & Privacy features.', 'presswow-security' ),
			)
		);
	}

	/**
	 * Get a registered service.
	 *
	 * @param string $name Service key.
	 * @return object|null
	 */
	public function get_service( string $name ): ?object {
		return $this->services[ $name ] ?? null;
	}
}
