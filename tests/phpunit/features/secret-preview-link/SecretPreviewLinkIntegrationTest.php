<?php
/**
 * Secret Preview Link integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

namespace PressWOW\Security\Tests\Features\SecretPreviewLink;

use PressWOW\Security\Features\SecretPreviewLink\Endpoints;
use PressWOW\Security\Features\SecretPreviewLink\Feature;
use PressWOW\Security\Features\SecretPreviewLink\Preview_Link;
use WP_Error;
use WP_Post;
use WP_Query;
use WP_REST_Request;
use WP_UnitTestCase;

final class SecretPreviewLinkIntegrationTest extends WP_UnitTestCase {

	/** @var array<string, mixed> */
	private array $original_get = array();

	public function set_up(): void {
		parent::set_up();
		$this->original_get        = $_GET; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Preserve test fixture.
		$_GET                      = array();
		$GLOBALS['wp_rest_server'] = null;
		wp_set_current_user( 0 );
	}

	public function tear_down(): void {
		$_GET = $this->original_get;
		unregister_post_type( 'pwsec_hidden' );
		unregister_post_type( 'pwsec_visible' );
		unset( $GLOBALS['wp_post_statuses']['pwsec_review'] );
		$GLOBALS['wp_rest_server'] = null;
		parent::tear_down();
	}

	public function test_token_generation_and_strict_scalar_request_validation(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post );

		$link     = new Preview_Link();
		$expected = substr( wp_hash( $post_id . '|' . $post->guid ), 0, 12 );
		self::assertSame( $expected, $link->generate_token( $post ) );
		self::assertTrue( $link->is_valid_token( $post, $expected ) );
		self::assertFalse( $link->is_valid_token( $post, 'incorrect' ) );

		$_GET = array( 'p' => (string) $post_id, 'access' => $expected );
		self::assertTrue( $link->matches_current_request() );

		foreach (
			array(
				array( 'p' => (string) $post_id ),
				array( 'p' => (string) $post_id, 'access' => 'incorrect' ),
				array( 'p' => array( $post_id ), 'access' => $expected ),
				array( 'p' => (string) $post_id, 'access' => array( $expected ) ),
				array( 'p' => '99999999', 'access' => 'nonexistent' ),
			) as $invalid_query
		) {
			$_GET = $invalid_query;
			self::assertFalse( $link->matches_current_request() );
		}
	}

	public function test_every_existing_post_type_and_status_is_eligible(): void {
		register_post_type( 'pwsec_hidden', array( 'public' => false, 'show_ui' => false ) );
		register_post_type( 'pwsec_visible', array( 'public' => false, 'show_ui' => true ) );
		register_post_status( 'pwsec_review', array( 'public' => false, 'internal' => true ) );

		$link = new Preview_Link();
		$ids  = array(
			self::factory()->post->create( array( 'post_type' => 'pwsec_hidden', 'post_status' => 'draft' ) ),
			self::factory()->post->create( array( 'post_type' => 'pwsec_visible', 'post_status' => 'pwsec_review' ) ),
			self::factory()->post->create( array( 'post_type' => 'attachment', 'post_status' => 'inherit' ) ),
			(int) wp_save_post_revision( self::factory()->post->create() ),
		);
		foreach ( array( 'publish', 'private', 'draft', 'pending', 'future', 'trash', 'auto-draft' ) as $status ) {
			$ids[] = self::factory()->post->create( array( 'post_status' => $status ) );
		}

		foreach ( $ids as $eligible_id ) {
			$eligible = get_post( $eligible_id );
			self::assertInstanceOf( WP_Post::class, $eligible );
			$_GET = array( 'p' => (string) $eligible_id, 'access' => $link->generate_token( $eligible ) );
			self::assertTrue( $link->matches_current_request(), (string) $eligible_id );
		}
	}

	public function test_rest_permissions_route_and_cookie_nonce_chain(): void {
		global $wp_rest_auth_cookie;

		$controller = new Endpoints( new Preview_Link() );
		$missing    = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/99999999' );
		$missing->set_param( 'id', 99999999 );
		$res = $controller->get_item( $missing );
		self::assertInstanceOf( WP_Error::class, $res );
		self::assertSame( 404, $res->get_error_data()['status'] );

		$post_id = self::factory()->post->create( array( 'post_status' => 'draft', 'post_author' => 1 ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post );
		$request = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $post_id );
		$request->set_param( 'id', $post_id );
		self::assertSame( 403, $controller->permissions_check( $request )->get_error_data()['status'] );

		$author_id = self::factory()->user->create( array( 'role' => 'author' ) );
		wp_set_current_user( $author_id );
		self::assertSame( 403, $controller->permissions_check( $request )->get_error_data()['status'] );

		$own_id  = self::factory()->post->create( array( 'post_status' => 'draft', 'post_author' => $author_id ) );
		$own_req = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $own_id );
		$own_req->set_param( 'id', $own_id );
		self::assertTrue( $controller->permissions_check( $own_req ) );

		$admin_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $admin_id );
		self::assertTrue( $controller->permissions_check( $request ) );

		// Dispatch through REST server enforcing X-WP-Nonce on cookie auth.
		$controller->register_hooks();
		do_action( 'rest_api_init' );
		$server                 = rest_get_server();
		$original_server_nonce  = $_SERVER['HTTP_X_WP_NONCE'] ?? null;
		$original_request_nonce = $_REQUEST['_wpnonce'] ?? null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Preserve fixture.
		$original_auth_cookie   = $GLOBALS['wp_rest_auth_cookie'] ?? null;

		try {
			wp_set_current_user( $admin_id );
			$wp_rest_auth_cookie        = true;
			$_SERVER['HTTP_X_WP_NONCE'] = wp_create_nonce( 'wp_rest' );
			self::assertTrue( $server->check_authentication() );
			$ok = $server->dispatch( new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $post_id ) );
			self::assertSame( 200, $ok->get_status() );
			self::assertSame(
				home_url( '/?p=' . $post_id . '&access=' . ( new Preview_Link() )->generate_token( $post ) ),
				$ok->get_data()['url']
			);

			wp_set_current_user( $admin_id );
			$wp_rest_auth_cookie        = true;
			$_SERVER['HTTP_X_WP_NONCE'] = 'invalid';
			$invalid                    = $server->check_authentication();
			self::assertInstanceOf( WP_Error::class, $invalid );
			self::assertSame( 'rest_cookie_invalid_nonce', $invalid->get_error_code() );

			wp_set_current_user( $admin_id );
			$wp_rest_auth_cookie = true;
			unset( $_SERVER['HTTP_X_WP_NONCE'], $_REQUEST['_wpnonce'] );
			self::assertTrue( $server->check_authentication() );
			self::assertSame( 0, get_current_user_id() );
			$no_nonce = $server->dispatch( new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $post_id ) );
			self::assertSame( 403, $no_nonce->get_status() );
			self::assertSame( 'pwsec_preview_link_forbidden', $no_nonce->get_data()['code'] );
		} finally {
			if ( null === $original_server_nonce ) {
				unset( $_SERVER['HTTP_X_WP_NONCE'] );
			} else {
				$_SERVER['HTTP_X_WP_NONCE'] = $original_server_nonce;
			}
			if ( null === $original_request_nonce ) {
				unset( $_REQUEST['_wpnonce'] );
			} else {
				$_REQUEST['_wpnonce'] = $original_request_nonce;
			}
			if ( null === $original_auth_cookie ) {
				unset( $GLOBALS['wp_rest_auth_cookie'] );
			} else {
				$wp_rest_auth_cookie = $original_auth_cookie;
			}
			$server->remove_header( 'X-WP-Nonce' );
			remove_filter( 'rest_send_nocache_headers', '__return_true', 20 );
			wp_set_current_user( 0 );
		}
	}

	public function test_editor_assets_localize_fallback_and_rest_nonce(): void {
		global $post;

		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Editor fixture.
		self::assertInstanceOf( WP_Post::class, $post );

		( new Feature() )->enqueue_editor_assets();
		self::assertTrue( wp_script_is( 'pwsec-secret-preview-link-editor', 'enqueued' ) );
		$before = wp_scripts()->get_data( 'pwsec-secret-preview-link-editor', 'before' );
		$inline = is_array( $before ) ? implode( "\n", array_filter( $before, 'is_string' ) ) : '';
		self::assertMatchesRegularExpression( '/window\.pwsecSecretPreview\s*=\s*(\{.*\});/s', $inline );
		preg_match( '/window\.pwsecSecretPreview\s*=\s*(\{.*\});/s', $inline, $matches );
		$config = json_decode( $matches[1], true, 16, JSON_THROW_ON_ERROR );
		self::assertSame( $post_id, $config['postId'] ?? null );
		self::assertSame( home_url( '/?p=' . $post_id . '&access=' . ( new Preview_Link() )->generate_token( $post ) ), $config['fallbackUrl'] ?? null );
		self::assertSame( '/pwsec/v1/preview-link', $config['restPath'] ?? null );
		self::assertNotEmpty( $config['restNonce'] ?? null );
	}

	public function test_main_query_override_headers_password_preservation_and_secondary_query_isolation(): void {
		global $post, $wp_query, $wp_the_query;

		$post_id     = self::factory()->post->create( array( 'post_status' => 'draft', 'post_password' => 'secret' ) );
		$post_object = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post_object );

		$headers = array();
		$nocache = 0;
		$link    = new Preview_Link(
			static function ( string $header ) use ( &$headers ): void {
				$headers[] = $header;
			},
			static function () use ( &$nocache ): void {
				++$nocache;
			}
		);
		$token   = $link->generate_token( $post_object );

		// Wrong token emits no headers and leaves query untouched.
		$_GET         = array( 'p' => (string) $post_id, 'access' => 'wrong-token' );
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$link->override_main_query();
		self::assertSame( 0, $nocache );
		self::assertSame( array(), $headers );

		// Swapped secondary query is never mutated and emits no headers.
		$_GET         = array( 'p' => (string) $post_id, 'access' => $token );
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Swapped secondary query.
		$wp_the_query = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main query.
		$link->override_main_query();
		self::assertEmpty( $wp_query->posts );
		self::assertEmpty( $wp_the_query->posts );
		self::assertSame( 0, $nocache );
		self::assertSame( array(), $headers );

		// Canonical main query overrides in-memory status, preserves password check, and emits headers.
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$link->override_main_query();

		self::assertCount( 1, $wp_query->posts );
		self::assertSame( $post_id, $wp_query->post->ID );
		self::assertSame( 'secret', $wp_query->post->post_password );
		self::assertTrue( post_password_required( $wp_query->post ) );
		self::assertSame( 'publish', $wp_query->post->post_status );
		self::assertSame( $wp_query->post, $post );
		self::assertTrue( $wp_query->is_singular );
		self::assertFalse( $wp_query->is_404 );
		self::assertSame( 'draft', get_post( $post_id )->post_status );
		self::assertSame( 1, $nocache );
		self::assertSame( array( 'X-Robots-Tag: noindex, nofollow' ), $headers );
	}

	public function test_canonical_redirect_filter_and_query_arg_credential_protection(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'pending' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post );
		$link = new Preview_Link();
		( new Feature() )->register_hooks();

		$_GET = array( 'p' => (string) $post_id );
		self::assertSame( 'https://example.test/canonical', apply_filters( 'redirect_canonical', 'https://example.test/canonical' ) );
		self::assertFalse( apply_filters( 'pwsec_maintenance_mode_should_bypass', false ) );

		$_GET['access'] = $link->generate_token( $post );
		self::assertFalse( apply_filters( 'redirect_canonical', 'https://example.test/canonical' ) );
		self::assertFalse( apply_filters( 'pwsec_maintenance_mode_should_bypass', false ) );

		$filter = static fn(): array => array( 'p' => 999, 'access' => 'replaced', 'extra' => '' );
		add_filter( 'pwsec_secret_preview_link_query_args', $filter );
		try {
			self::assertSame(
				home_url( '/?p=' . $post_id . '&access=' . $link->generate_token( $post ) . '&extra' ),
				$link->for_post( $post )
			);
		} finally {
			remove_filter( 'pwsec_secret_preview_link_query_args', $filter );
		}

		// Non-array filter return is ignored safely.
		$non_array = static fn(): string => 'invalid';
		add_filter( 'pwsec_secret_preview_link_query_args', $non_array );
		try {
			self::assertSame(
				home_url( '/?p=' . $post_id . '&access=' . $link->generate_token( $post ) ),
				$link->for_post( $post )
			);
		} finally {
			remove_filter( 'pwsec_secret_preview_link_query_args', $non_array );
		}
	}

	public function test_zero_post_id_is_rejected_without_reading_global_post_and_redirect_accepts_mixed(): void {
		global $post, $wp_query, $wp_the_query;

		$post_id     = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post_object = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post_object );
		$post = $post_object; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Regression fixture for get_post(0).

		$link         = new Preview_Link();
		$_GET         = array( 'p' => '0', 'access' => $link->generate_token( $post_object ) );
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.

		self::assertFalse( $link->matches_current_request() );
		$link->override_main_query();
		self::assertEmpty( $wp_query->posts );
		self::assertNull( $link->filter_canonical_redirect( null ) );
		self::assertFalse( $link->filter_canonical_redirect( false ) );
		self::assertSame( 'https://example.test/canonical', $link->filter_canonical_redirect( 'https://example.test/canonical' ) );

		$controller = new Endpoints( $link );
		$request    = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/0' );
		$request->set_param( 'id', 0 );
		self::assertFalse( $controller->can_read_post( array( 'post_id' => 0 ) ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		self::assertTrue( $controller->can_read_post( array( 'post_id' => 0 ) ) );
		self::assertSame( 404, $controller->get_item( $request )->get_error_data()['status'] );
		self::assertSame( 404, $controller->execute_ability( array( 'post_id' => 0 ) )->get_error_data()['status'] );
	}
}
