<?php
/**
 * Secret Preview Link token generation, URL building, and query handling.
 *
 * @package PressWOW\Security\Features\SecretPreviewLink
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\SecretPreviewLink;

use Closure;
use WP_Post;
use WP_Query;

final class Preview_Link {

	private Closure $header_writer;

	private Closure $nocache_writer;

	/**
	 * @param (Closure(string): void)|null $header_writer  Header writer override for tests.
	 * @param (Closure(): void)|null       $nocache_writer No-cache writer override for tests.
	 */
	public function __construct(
		?Closure $header_writer = null,
		?Closure $nocache_writer = null,
	) {
		$this->header_writer  = $header_writer
		?? static function ( string $header ): void {
			if ( ! headers_sent() ) {
				header( $header, true );
			}
		};
		$this->nocache_writer = $nocache_writer
		?? static function (): void {
			nocache_headers();
		};
	}

	public function register_hooks(): void {
		add_action( 'template_redirect', array( $this, 'override_main_query' ) );
		add_filter( 'redirect_canonical', array( $this, 'filter_canonical_redirect' ) );
	}

	public function generate_token( WP_Post $post ): string {
		return substr( wp_hash( $post->ID . '|' . $post->guid ), 0, 12 );
	}

	public function is_valid_token( WP_Post $post, string $candidate ): bool {
		return hash_equals( $this->generate_token( $post ), $candidate );
	}

	public function for_post( WP_Post $post ): string {
		$canonical = array(
			'p'      => $post->ID,
			'access' => $this->generate_token( $post ),
		);

		/**
		 * Filters query arguments added to a generated secret preview URL.
		 *
		 * Non-array return values are ignored, and canonical `p` and `access`
		 * parameters are always reasserted afterward.
		 *
		 * @param array<string, mixed> $canonical Canonical query arguments (`p`, `access`).
		 * @param WP_Post              $post      Target post object.
		 */
		$filtered       = apply_filters( 'pwsec_secret_preview_link_query_args', $canonical, $post );
		$args           = is_array( $filtered ) ? $filtered : $canonical;
		$args['p']      = $canonical['p'];
		$args['access'] = $canonical['access'];

		return add_query_arg( $args, home_url( '/' ) );
	}

	public function matches_current_request(): bool {
		return null !== $this->resolve_preview_post();
	}

	public function override_main_query(): void {
		$source = $this->resolve_preview_post();
		if ( null === $source ) {
			return;
		}

		global $post, $wp_query, $wp_the_query;
		if (
			! $wp_query instanceof WP_Query
			|| ! $wp_the_query instanceof WP_Query
			|| $wp_query !== $wp_the_query
		) {
			return;
		}

		$preview              = clone $source;
		$preview->post_status = 'publish';

		$wp_query->posts             = array( $preview );
		$wp_query->post              = $preview;
		$wp_query->post_count        = 1;
		$wp_query->found_posts       = 1;
		$wp_query->max_num_pages     = 1;
		$wp_query->queried_object    = $preview;
		$wp_query->queried_object_id = $preview->ID;
		$wp_query->is_404            = false;
		$wp_query->is_singular       = true;
		$wp_query->is_page           = 'page' === $preview->post_type;
		$wp_query->is_single         = 'page' !== $preview->post_type;
		$wp_query->is_attachment     = false;
		$wp_query->is_archive        = false;
		$wp_query->is_home           = false;
		$wp_query->is_posts_page     = false;
		$wp_query->query_vars['p']   = $preview->ID;

		status_header( 200 );
		( $this->nocache_writer )();
		( $this->header_writer )( 'X-Robots-Tag: noindex, nofollow' );
		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Template loading consumes the selected preview post.
		$post = $preview;
		setup_postdata( $preview );
	}

	public function filter_canonical_redirect( mixed $redirect_url ): mixed {
		return $this->matches_current_request() ? false : $redirect_url;
	}

	private function resolve_preview_post(): ?WP_Post {
		$raw_post_id = $_GET['p'] ?? null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$raw_access  = $_GET['access'] ?? null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! is_scalar( $raw_post_id ) || ! is_scalar( $raw_access ) ) {
			return null;
		}

		$post_id = absint( $raw_post_id );
		if ( $post_id < 1 ) {
			return null;
		}

		$post = get_post( $post_id );
		if ( ! $post instanceof WP_Post ) {
			return null;
		}

		return $this->is_valid_token( $post, (string) wp_unslash( $raw_access ) ) ? $post : null;
	}
}
