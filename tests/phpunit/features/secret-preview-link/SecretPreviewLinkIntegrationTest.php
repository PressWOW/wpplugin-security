<?php
/**
 * Secret Preview Link integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

namespace PressWOW\Security\Tests\Features\SecretPreviewLink;

use PressWOW\Security\Admin\Feature_List_Page;
use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Admin\Feature_Settings;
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

	protected function setUp(): void {
		parent::setUp();
		$this->original_get        = $_GET; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Preserve test fixture.
		$_GET                      = array();
		$GLOBALS['wp_rest_server'] = null;
		wp_set_current_user( 0 );
	}

	protected function tearDown(): void {
		$_GET = $this->original_get;
		unregister_post_type( 'pwsec_hidden' );
		unregister_post_type( 'pwsec_visible' );
		unset( $GLOBALS['wp_post_statuses']['pwsec_review'] );
		$GLOBALS['wp_rest_server'] = null;
		parent::tearDown();
	}

	public function test_token_matches_the_original_post_id_and_guid_hash(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post );
		$expected = substr( wp_hash( $post_id . '|' . $post->guid ), 0, 12 );

		$link = new Preview_Link();
		self::assertSame( $expected, $link->generate_token( $post ) );
		self::assertTrue( $link->is_valid_token( $post, $expected ) );
		self::assertFalse( $link->is_valid_token( $post, 'incorrect' ) );
	}

	public function test_request_requires_existing_post_and_exact_scalar_access_token(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post );
		$link = new Preview_Link();

		$_GET = array(
			'p'      => (string) $post_id,
			'access' => $link->generate_token( $post ),
		);
		self::assertTrue( $link->matches_current_request() );

		$_GET = array( 'p' => (string) $post_id );
		self::assertFalse( $link->matches_current_request() );
		$_GET = array(
			'p'      => (string) $post_id,
			'access' => 'incorrect',
		);
		self::assertFalse( $link->matches_current_request() );
		$_GET = array(
			'p'      => array( $post_id ),
			'access' => $link->generate_token( $post ),
		);
		self::assertFalse( $link->matches_current_request() );
		$_GET = array(
			'p'      => (string) $post_id,
			'access' => array( $link->generate_token( $post ) ),
		);
		self::assertFalse( $link->matches_current_request() );
	}

	public function test_every_existing_post_object_is_eligible(): void {
		register_post_type(
			'pwsec_hidden',
			array(
				'public'  => false,
				'show_ui' => false,
			)
		);
		register_post_type(
			'pwsec_visible',
			array(
				'public'  => false,
				'show_ui' => true,
			)
		);
		register_post_status(
			'pwsec_review',
			array(
				'public'   => false,
				'internal' => true,
			)
		);
		$link = new Preview_Link();

		$hidden_id = self::factory()->post->create(
			array(
				'post_type'   => 'pwsec_hidden',
				'post_status' => 'draft',
			)
		);
		$trash_id  = self::factory()->post->create( array( 'post_status' => 'trash' ) );
		$auto_id   = self::factory()->post->create( array( 'post_status' => 'auto-draft' ) );
		$custom_id = self::factory()->post->create(
			array(
				'post_type'   => 'pwsec_visible',
				'post_status' => 'pwsec_review',
			)
		);
		$attach_id = self::factory()->post->create(
			array(
				'post_type'   => 'attachment',
				'post_status' => 'inherit',
			)
		);
		$revision  = wp_save_post_revision( self::factory()->post->create() );

		foreach ( array( $hidden_id, $trash_id, $auto_id, $attach_id, (int) $revision, $custom_id ) as $eligible_id ) {
			$eligible_post = get_post( $eligible_id );
			self::assertInstanceOf( WP_Post::class, $eligible_post );
			$_GET = array(
				'p'      => (string) $eligible_id,
				'access' => $link->generate_token( $eligible_post ),
			);
			self::assertTrue( $link->matches_current_request(), (string) $eligible_id );
		}

		$_GET = array(
			'p'      => '99999999',
			'access' => 'nonexistent',
		);
		self::assertFalse( $link->matches_current_request() );
	}

	public function test_qualification_allows_supported_builtin_statuses(): void {
		$link = new Preview_Link();

		foreach ( array( 'publish', 'private', 'draft', 'pending', 'future' ) as $status ) {
			$post_id = self::factory()->post->create( array( 'post_status' => $status ) );
			$post    = get_post( $post_id );
			self::assertInstanceOf( WP_Post::class, $post );
			$_GET = array(
				'p'      => (string) $post_id,
				'access' => $link->generate_token( $post ),
			);
			self::assertTrue( $link->matches_current_request(), $status );
		}
	}

	public function test_rest_permission_requires_edit_posts_and_access_to_the_requested_post(): void {
		$controller = new Endpoints( new Preview_Link() );
		$missing    = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/99999999' );
		$missing->set_param( 'id', 99999999 );
		$result = $controller->get_item( $missing );
		self::assertInstanceOf( WP_Error::class, $result );
		self::assertSame( 404, $result->get_error_data()['status'] );

		$post_id = self::factory()->post->create(
			array(
				'post_status' => 'draft',
				'post_author' => 1,
			)
		);
		$request = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $post_id );
		$request->set_param( 'id', $post_id );
		$result = $controller->permissions_check( $request );
		self::assertInstanceOf( WP_Error::class, $result );
		self::assertSame( 403, $result->get_error_data()['status'] );

		$author_id = self::factory()->user->create( array( 'role' => 'author' ) );
		wp_set_current_user( $author_id );
		$result = $controller->permissions_check( $request );
		self::assertInstanceOf( WP_Error::class, $result );
		self::assertSame( 403, $result->get_error_data()['status'] );

		$own_post_id = self::factory()->post->create(
			array(
				'post_status' => 'draft',
				'post_author' => $author_id,
			)
		);
		$own_request = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $own_post_id );
		$own_request->set_param( 'id', $own_post_id );
		self::assertTrue( $controller->permissions_check( $own_request ) );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		self::assertTrue( $controller->permissions_check( $request ) );
	}

	public function test_rest_route_and_url_use_deterministic_access_token(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'private' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post );
		$link    = new Preview_Link();
		$feature = new Feature();
		$feature->register_hooks();
		do_action( 'rest_api_init' );

		self::assertArrayHasKey( '/pwsec/v1/preview-link/(?P<id>\\d+)', rest_get_server()->get_routes() );
		$request = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $post_id );
		$request->set_param( 'id', $post_id );
		$response = ( new Endpoints( $link ) )->get_item( $request );
		self::assertSame( home_url( '/?p=' . $post_id . '&access=' . $link->generate_token( $post ) ), $response->get_data()['url'] );
		$_GET = array( 'p' => (string) $post_id );
		self::assertFalse( $link->matches_current_request() );
	}

	public function test_rest_cookie_authentication_chain_enforces_the_nonce_before_dispatch(): void {
		global $wp_rest_auth_cookie;

		$post_id    = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$user_id    = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$controller = new Endpoints( new Preview_Link() );
		$controller->register_hooks();
		do_action( 'rest_api_init' );
		$server                 = rest_get_server();
		$request                = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/' . $post_id );
		$had_server_nonce       = array_key_exists( 'HTTP_X_WP_NONCE', $_SERVER );
		$original_server_nonce  = $_SERVER['HTTP_X_WP_NONCE'] ?? null;
		$had_request_nonce      = array_key_exists( '_wpnonce', $_REQUEST ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Preserve the authentication test fixture.
		$original_request_nonce = $_REQUEST['_wpnonce'] ?? null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Preserve the authentication test fixture.
		$had_auth_cookie        = array_key_exists( 'wp_rest_auth_cookie', $GLOBALS );
		$original_auth_cookie   = $GLOBALS['wp_rest_auth_cookie'] ?? null;

		try {
			wp_set_current_user( $user_id );
			$wp_rest_auth_cookie        = true;
			$_SERVER['HTTP_X_WP_NONCE'] = wp_create_nonce( 'wp_rest' );
			self::assertTrue( $server->check_authentication() );
			self::assertSame( $user_id, get_current_user_id() );
			$response = $server->dispatch( $request );
			self::assertSame( 200, $response->get_status() );

			wp_set_current_user( $user_id );
			$wp_rest_auth_cookie        = true;
			$_SERVER['HTTP_X_WP_NONCE'] = 'invalid';
			$invalid                    = $server->check_authentication();
			self::assertInstanceOf( WP_Error::class, $invalid );
			self::assertSame( 'rest_cookie_invalid_nonce', $invalid->get_error_code() );

			wp_set_current_user( $user_id );
			$wp_rest_auth_cookie = true;
			unset( $_SERVER['HTTP_X_WP_NONCE'], $_REQUEST['_wpnonce'] );
			self::assertTrue( $server->check_authentication() );
			self::assertSame( 0, get_current_user_id() );
			$response = $server->dispatch( $request );
			self::assertSame( 403, $response->get_status() );
			self::assertSame( 'pwsec_preview_link_forbidden', $response->get_data()['code'] );
		} finally {
			if ( $had_server_nonce ) {
				$_SERVER['HTTP_X_WP_NONCE'] = $original_server_nonce;
			} else {
				unset( $_SERVER['HTTP_X_WP_NONCE'] );
			}
			if ( $had_request_nonce ) {
				$_REQUEST['_wpnonce'] = $original_request_nonce;
			} else {
				unset( $_REQUEST['_wpnonce'] );
			}
			if ( $had_auth_cookie ) {
				$wp_rest_auth_cookie = $original_auth_cookie;
			} else {
				unset( $GLOBALS['wp_rest_auth_cookie'] );
			}
			$server->remove_header( 'X-WP-Nonce' );
			remove_filter( 'rest_send_nocache_headers', '__return_true', 20 );
			wp_set_current_user( 0 );
		}
	}

	public function test_editor_assets_localize_the_fallback_and_rest_nonce(): void {
		global $post;

		$post_id     = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post        = get_post( $post_id ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Editor test fixture.
		$post_object = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post_object );
		$link    = new Preview_Link();
		$feature = new Feature();
		$feature->register_admin_hooks();
		self::assertNotFalse( has_action( 'enqueue_block_editor_assets', array( $feature, 'enqueue_editor_assets' ) ) );
		self::assertFalse( has_action( 'admin_enqueue_scripts', array( $feature, 'enqueue_editor_assets' ) ) );
		$feature->enqueue_editor_assets();

		self::assertTrue( wp_script_is( 'pwsec-secret-preview-link-editor', 'enqueued' ) );
		$localized = (string) wp_scripts()->get_data( 'pwsec-secret-preview-link-editor', 'data' );
		self::assertStringContainsString( '"postId":"' . $post_id . '"', $localized );
		self::assertStringContainsString( '"fallbackUrl":"' . home_url( '/?p=' . $post_id . '&access=' . $link->generate_token( $post_object ) ) . '"', $localized );
		self::assertStringContainsString( '"restPath":"/pwsec/v1/preview-link"', $localized );
		self::assertStringContainsString( '"restNonce":', $localized );
	}

	public function test_feature_has_no_settings_accordion(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$manager = new Feature_Manager();
		self::assertTrue( $manager->activate( 'secret-preview-link' ) );
		$_GET['pwsec_settings'] = 'secret-preview-link';

		ob_start();
		( new Feature_List_Page( $manager, new Feature_Settings() ) )->render_tool_box();
		$html = (string) ob_get_clean();

		self::assertStringContainsString( 'Secret Preview Link', $html );
		self::assertStringNotContainsString( 'pwsec_save_settings_secret-preview-link', $html );
		self::assertStringNotContainsString( 'pwsec_secret_preview_link_parameter', $html );
	}

	public function test_public_handler_changes_the_canonical_main_query_and_preserves_password(): void {
		global $post, $wp_query, $wp_the_query;

		$post_id     = self::factory()->post->create(
			array(
				'post_status'   => 'draft',
				'post_password' => 'secret',
			)
		);
		$post_object = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post_object );
		$_GET         = array(
			'p'      => (string) $post_id,
			'access' => ( new Preview_Link() )->generate_token( $post_object ),
		);
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Canonical main-query fixture.
		$secondary    = new WP_Query();
		$feature      = new Feature();
		$feature->register_hooks();
		do_action( 'template_redirect' );

		self::assertCount( 1, $wp_query->posts );
		self::assertSame( $post_id, $wp_query->post->ID );
		self::assertSame( 'secret', $wp_query->post->post_password );
		self::assertTrue( post_password_required( $wp_query->post ) );
		self::assertSame( 'publish', $wp_query->post->post_status );
		self::assertSame( $wp_query->post, $post );
		self::assertTrue( $wp_query->is_singular );
		self::assertTrue( $wp_query->is_single );
		self::assertFalse( $wp_query->is_404 );
		self::assertEmpty( $secondary->posts );
		self::assertSame( 'draft', get_post( $post_id )->post_status );
	}

	public function test_public_handler_does_not_mutate_a_swapped_secondary_query(): void {
		global $wp_query, $wp_the_query;

		$post_id     = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post_object = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post_object );
		$link         = new Preview_Link();
		$_GET         = array(
			'p'      => (string) $post_id,
			'access' => $link->generate_token( $post_object ),
		);
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Swapped secondary-query fixture.
		$wp_the_query = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Canonical main-query fixture.
		$secondary    = $wp_query;
		$main         = $wp_the_query;

		$link->override_main_query();

		self::assertNotSame( $secondary, $main );
		self::assertEmpty( $secondary->posts );
		self::assertEmpty( $main->posts );
		self::assertFalse( $secondary->is_singular );
		self::assertFalse( $main->is_singular );
	}

	public function test_canonical_filter_matches_only_a_valid_token_and_does_not_bypass_maintenance(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'pending' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post );
		$feature = new Feature();
		$feature->register_hooks();

		$_GET = array( 'p' => (string) $post_id );
		self::assertSame( 'https://example.test/canonical', apply_filters( 'redirect_canonical', 'https://example.test/canonical' ) );
		self::assertFalse( apply_filters( 'pwsec_maintenance_mode_should_bypass', false ) );

		$_GET['access'] = ( new Preview_Link() )->generate_token( $post );
		self::assertFalse( apply_filters( 'redirect_canonical', 'https://example.test/canonical' ) );
		self::assertFalse( apply_filters( 'pwsec_maintenance_mode_should_bypass', false ) );
	}

	public function test_link_filter_cannot_replace_canonical_credentials(): void {
		$post_id = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post    = get_post( $post_id );
		self::assertInstanceOf( \WP_Post::class, $post );
		$link   = new Preview_Link();
		$filter = static fn(): array => array(
			'p'      => 999,
			'access' => 'replaced',
			'extra'  => '',
		);
		add_filter( 'pwsec_secret_preview_link_query_args', $filter );

		try {
			self::assertSame(
				home_url( '/?p=' . $post_id . '&access=' . $link->generate_token( $post ) . '&extra' ),
				$link->for_post( $post )
			);
		} finally {
			remove_filter( 'pwsec_secret_preview_link_query_args', $filter );
		}
	}

	public function test_valid_preview_request_emits_nocache_and_noindex_headers(): void {
		global $wp_query, $wp_the_query;

		$post_id     = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post_object = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post_object );

		$headers  = array();
		$nocache  = 0;
		$link     = new Preview_Link(
			static function ( string $header ) use ( &$headers ): void {
				$headers[] = $header;
			},
			static function () use ( &$nocache ): void {
				++$nocache;
			}
		);
		$token    = $link->generate_token( $post_object );

		$_GET         = array(
			'p'      => (string) $post_id,
			'access' => 'wrong-token',
		);
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$link->override_main_query();
		self::assertSame( 0, $nocache );
		self::assertSame( array(), $headers );

		$_GET         = array(
			'p'      => (string) $post_id,
			'access' => $token,
		);
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Swapped secondary-query fixture.
		$wp_the_query = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$link->override_main_query();
		self::assertSame( 0, $nocache );
		self::assertSame( array(), $headers );

		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$link->override_main_query();
		self::assertSame( 1, $nocache );
		self::assertSame( array( 'X-Robots-Tag: noindex, nofollow' ), $headers );
	}

	public function test_zero_post_id_is_rejected_without_reading_global_post_and_redirect_filter_accepts_mixed(): void {
		global $post, $wp_query, $wp_the_query;

		$post_id     = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$post_object = get_post( $post_id );
		self::assertInstanceOf( WP_Post::class, $post_object );
		$post = $post_object; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Regression fixture for get_post(0).

		$link         = new Preview_Link();
		$token        = $link->generate_token( $post_object );
		$_GET         = array(
			'p'      => '0',
			'access' => $token,
		);
		$wp_query     = new WP_Query(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.
		$wp_the_query = $wp_query; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Main-query fixture.

		self::assertFalse( $link->matches_current_request() );
		$link->override_main_query();
		self::assertEmpty( $wp_query->posts );
		self::assertNull( $link->filter_canonical_redirect( null ) );
		self::assertFalse( $link->filter_canonical_redirect( false ) );
		self::assertSame( 'https://example.test/canonical', $link->filter_canonical_redirect( 'https://example.test/canonical' ) );

		$controller = new Endpoints( $link );
		wp_set_current_user( 0 );
		$request = new WP_REST_Request( 'GET', '/pwsec/v1/preview-link/0' );
		$request->set_param( 'id', 0 );
		$missing = $controller->get_item( $request );
		self::assertInstanceOf( WP_Error::class, $missing );
		self::assertSame( 404, $missing->get_error_data()['status'] );
		self::assertTrue( $controller->can_read_post( array( 'post_id' => 0 ) ) );

		$ability_missing = $controller->execute_ability( array( 'post_id' => 0 ) );
		self::assertInstanceOf( WP_Error::class, $ability_missing );
		self::assertSame( 404, $ability_missing->get_error_data()['status'] );
	}
}
