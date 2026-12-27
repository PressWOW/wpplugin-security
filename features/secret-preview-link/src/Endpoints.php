<?php
/**
 * Secret Preview Link REST route and WordPress 7.2 Ability registration.
 *
 * @package PressWOW\Security\Features\SecretPreviewLink
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\SecretPreviewLink;

use PressWOW\Security\Plugin;
use WP_Error;
use WP_Post;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

final class Endpoints {

	public const ABILITY = 'presswow-security/get-preview-link';

	public function __construct( private readonly Preview_Link $preview_link ) {}

	public function register_hooks(): void {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		add_action( 'wp_abilities_api_init', array( $this, 'register_ability' ) );
	}

	public function register_routes(): void {
		register_rest_route(
			'pwsec/v1',
			'/preview-link/(?P<id>\d+)',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_item' ),
				'permission_callback' => array( $this, 'permissions_check' ),
				'args'                => array(
					'id' => array(
						'type'              => 'integer',
						'minimum'           => 1,
						'required'          => true,
						'sanitize_callback' => 'absint',
						'validate_callback' => static fn( mixed $value ): bool => is_scalar( $value ) && 0 < absint( $value ),
					),
				),
			)
		);
	}

	public function permissions_check( WP_REST_Request $request ): true|WP_Error {
		$post = $this->resolve_post( $request['id'] );
		if (
			! current_user_can( 'edit_posts' )
			|| ( null !== $post && ! current_user_can( 'edit_post', $post->ID ) )
		) {
			return new WP_Error(
				'pwsec_preview_link_forbidden',
				__( 'You are not allowed to create a preview link for this content.', 'presswow-security' ),
				array( 'status' => 403 )
			);
		}

		return true;
	}

	public function get_item( WP_REST_Request $request ): WP_Error|WP_REST_Response {
		$post = $this->resolve_post( $request['id'] );
		if ( null === $post ) {
			return new WP_Error(
				'pwsec_preview_link_not_found',
				__( 'The requested content was not found.', 'presswow-security' ),
				array( 'status' => 404 )
			);
		}

		return new WP_REST_Response( array( 'url' => $this->preview_link->for_post( $post ) ) );
	}

	public function register_ability(): void {
		wp_register_ability(
			self::ABILITY,
			array(
				'label'                 => __( 'Get Preview Link', 'presswow-security' ),
				'description'           => __( 'Generates a signed tokenized secret preview URL for an editable post or page.', 'presswow-security' ),
				'category'              => Plugin::ABILITY_CATEGORY,
				'input_schema'          => array(
					'type'                 => 'object',
					'required'             => array( 'post_id' ),
					'additionalProperties' => false,
					'properties'           => array(
						'post_id' => array(
							'type'        => 'integer',
							'minimum'     => 1,
							'description' => __( 'Target post ID.', 'presswow-security' ),
						),
					),
				),
				'output_schema'         => array(
					'type'                 => 'object',
					'additionalProperties' => false,
					'properties'           => array(
						'post_id' => array( 'type' => 'integer' ),
						'url'     => array( 'type' => 'string' ),
					),
				),
				'execute_callback'      => array( $this, 'execute_ability' ),
				'permission_callback'   => array( $this, 'can_read_post' ),
				'required_capabilities' => array( 'edit_posts' ),
				'meta'                  => array(
					'annotations'  => array(
						'readonly'    => true,
						'destructive' => false,
						'idempotent'  => true,
					),
					'public'       => true,
					'show_in_rest' => true,
				),
			)
		);
	}

	public function can_read_post( mixed $input = null ): bool {
		if ( ! is_array( $input ) || ! isset( $input['post_id'] ) ) {
			return true;
		}

		$post = $this->resolve_post( $input['post_id'] );
		if ( null === $post ) {
			return true;
		}

		return current_user_can( 'edit_post', $post->ID );
	}

	/**
	 * @param array<string, mixed> $input Ability input.
	 * @return array<string, mixed>|WP_Error
	 */
	public function execute_ability( array $input ): array|WP_Error {
		$post = $this->resolve_post( $input['post_id'] ?? null );
		if ( null === $post ) {
			return new WP_Error(
				'pwsec_preview_link_not_found',
				__( 'The requested content was not found.', 'presswow-security' ),
				array( 'status' => 404 )
			);
		}

		return array(
			'post_id' => $post->ID,
			'url'     => $this->preview_link->for_post( $post ),
		);
	}

	private function resolve_post( mixed $raw_id ): ?WP_Post {
		$post_id = is_scalar( $raw_id ) ? absint( $raw_id ) : 0;
		if ( $post_id < 1 ) {
			return null;
		}

		$post = get_post( $post_id );

		return $post instanceof WP_Post ? $post : null;
	}
}
