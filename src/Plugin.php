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

final class Plugin {

	public const ABILITY_CATEGORY = 'presswow-security';

	private static ?Plugin $instance = null;

	/** @var array<string, object> */
	private array $services = array();

	private bool $initialized = false;

	public static function instance(): self {
		return self::$instance ??= new self();
	}

	private function __construct() {}

	private function __clone() {}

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

	public function register_ability_category(): void {
		wp_register_ability_category(
			self::ABILITY_CATEGORY,
			array(
				'label'       => __( 'PressWOW Security & Privacy', 'presswow-security' ),
				'description' => __( 'Abilities exposed by active PressWOW Security & Privacy features.', 'presswow-security' ),
			)
		);
	}

	public function get_service( string $name ): ?object {
		return $this->services[ $name ] ?? null;
	}

	/**
	 * Enqueue a `@wordpress/scripts`-compiled entry and optional companion stylesheet.
	 *
	 * @param string               $relative_base Path without extension relative to `PWSEC_PATH`.
	 * @param string               $handle        WordPress asset handle.
	 * @param string               $global_name   Window global name for JSON configuration.
	 * @param array<string, mixed> $data          Configuration payload.
	 * @param bool                 $with_style    Whether to also enqueue matching `.css` if present.
	 */
	public static function enqueue_built_script(
		string $relative_base,
		string $handle,
		string $global_name,
		array $data,
		bool $with_style = false,
	): bool {
		$script_path = PWSEC_PATH . $relative_base . '.js';
		$asset_path  = PWSEC_PATH . $relative_base . '.asset.php';
		if ( ! is_readable( $script_path ) || ! is_readable( $asset_path ) ) {
			return false;
		}

		$asset = require $asset_path;
		if ( ! is_array( $asset ) || ! is_array( $asset['dependencies'] ?? null ) || ! is_string( $asset['version'] ?? null ) ) {
			return false;
		}

		wp_enqueue_script(
			$handle,
			PWSEC_URL . $relative_base . '.js',
			$asset['dependencies'],
			$asset['version'],
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);
		wp_add_inline_script(
			$handle,
			'window.' . $global_name . '=' . wp_json_encode( $data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ) . ';',
			'before'
		);

		if ( $with_style && is_readable( PWSEC_PATH . $relative_base . '.css' ) ) {
			wp_enqueue_style(
				$handle,
				PWSEC_URL . $relative_base . '.css',
				is_admin() ? array( 'wp-theme' ) : array(),
				$asset['version']
			);
		}

		return true;
	}
}
