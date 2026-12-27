<?php
/**
 * Secret Preview Link feature composition, editor assets, and entity actions.
 *
 * @package PressWOW\Security\Features\SecretPreviewLink
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\SecretPreviewLink;

use PressWOW\Security\Contracts\Admin_Feature_Interface;
use PressWOW\Security\Contracts\Feature_Interface;
use WP_Post;
use WP_Post_Type;

final class Feature implements Feature_Interface, Admin_Feature_Interface {

	public const ENTITY_ACTION_ID = 'pwsec-secret-preview-link';

	public const ENTITY_ACTION_SCRIPT_MODULE = 'presswow-security-secret-preview-link-entity-actions';

	private const EDITOR_HANDLE = 'pwsec-secret-preview-link-editor';

	private Preview_Link $preview_link;

	private Endpoints $endpoints;

	public function __construct() {
		$this->preview_link = new Preview_Link();
		$this->endpoints    = new Endpoints( $this->preview_link );
	}

	public function register_hooks(): void {
		$this->preview_link->register_hooks();
		$this->endpoints->register_hooks();
		add_action( 'init', array( $this, 'register_script_modules' ) );
		add_action( 'wp_entity_actions_api_init', array( $this, 'register_entity_actions' ) );
	}

	public function register_admin_hooks(): void {
		add_action( 'enqueue_block_editor_assets', array( $this, 'enqueue_editor_assets' ) );
	}

	public function register_script_modules(): void {
		$path = PWSEC_PATH . 'features/secret-preview-link/assets/js/entity-actions.js';
		if ( ! is_file( $path ) ) {
			return;
		}

		wp_register_script_module(
			self::ENTITY_ACTION_SCRIPT_MODULE,
			PWSEC_URL . 'features/secret-preview-link/assets/js/entity-actions.js',
			array(),
			PWSEC_VERSION
		);
	}

	public function register_entity_actions(): void {
		$post_types = get_post_types( array( 'show_in_rest' => true ), 'objects' );
		foreach ( $post_types as $post_type ) {
			if (
				! $post_type instanceof WP_Post_Type
				|| ! is_post_type_viewable( $post_type )
				|| ! current_user_can( $post_type->cap->edit_posts )
			) {
				continue;
			}

			wp_register_entity_actions(
				'presswow-security',
				'postType',
				$post_type->name,
				array(
					array(
						'id'           => self::ENTITY_ACTION_ID,
						'label'        => __( 'Copy Secret Preview Link', 'presswow-security' ),
						'supportsBulk' => false,
					),
				),
				self::ENTITY_ACTION_SCRIPT_MODULE
			);
		}
	}

	public function enqueue_editor_assets(): void {
		$asset_path  = PWSEC_PATH . 'features/secret-preview-link/build/editor/index.asset.php';
		$script_path = PWSEC_PATH . 'features/secret-preview-link/build/editor/index.js';
		if ( ! is_file( $asset_path ) || ! is_file( $script_path ) ) {
			return;
		}

		$asset = require $asset_path;
		if (
			! is_array( $asset )
			|| ! isset( $asset['dependencies'], $asset['version'] )
			|| ! is_array( $asset['dependencies'] )
			|| ! is_string( $asset['version'] )
		) {
			return;
		}

		wp_enqueue_script(
			self::EDITOR_HANDLE,
			PWSEC_URL . 'features/secret-preview-link/build/editor/index.js',
			$asset['dependencies'],
			$asset['version'],
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);

		$post = $this->get_editor_post();
		wp_localize_script(
			self::EDITOR_HANDLE,
			'pwsecSecretPreview',
			array(
				'fallbackUrl' => $post instanceof WP_Post ? $this->preview_link->for_post( $post ) : '',
				'postId'      => $post instanceof WP_Post ? $post->ID : 0,
				'restPath'    => '/pwsec/v1/preview-link',
				'restNonce'   => wp_create_nonce( 'wp_rest' ),
			)
		);
	}

	private function get_editor_post(): ?WP_Post {
		$post = get_post();
		if ( $post instanceof WP_Post ) {
			return $post;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only editor screen context.
		$post_id = isset( $_GET['post'] ) && is_scalar( $_GET['post'] ) ? absint( $_GET['post'] ) : 0;

		return 0 < $post_id ? get_post( $post_id ) : null;
	}
}
