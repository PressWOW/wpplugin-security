<?php
/**
 * Passkey profile UI and authenticated REST integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Exact plugin-owned test table identifiers.

use PressWOW\Security\Features\Passkeys\Ceremony_Store;
use PressWOW\Security\Features\Passkeys\Credential;
use PressWOW\Security\Features\Passkeys\Credential_Store;
use PressWOW\Security\Features\Passkeys\Profile_Page;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\Recent_Auth;
use PressWOW\Security\Features\Passkeys\REST\Account_Controller;
use PressWOW\Security\Features\Passkeys\Relying_Party_Policy;
use PressWOW\Security\Features\Passkeys\Schema;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;

require_once __DIR__ . '/WebAuthnTestAuthenticator.php';

final class ProfileRestIntegrationTest extends WP_UnitTestCase {

	private const PASSWORD = 'correct horse battery staple';

	private int $now = 1_785_000_000;

	private string $session_token = 'profile-test-session-token';

	private Credential_Store $credentials;

	private Recent_Auth $recent_auth;

	private WebAuthn_Service $webauthn;

	private Account_Controller $controller;

	private WP_User $owner;

	public function set_up(): void {
		parent::set_up();
		global $wpdb;

		$schema = new Schema( $wpdb );
		$schema->install();
		foreach ( $schema->table_names() as $table ) {
			$wpdb->query( "DELETE FROM {$table}" );
		}

		$this->now           = 1_785_000_000;
		$this->session_token = bin2hex( random_bytes( 32 ) );
		$clock               = function (): int {
			return $this->now;
		};
		$policy              = Relying_Party_Policy::from_home_url( 'https://example.org', static fn( string $host ): string => $host );
		$this->credentials   = new Credential_Store( $wpdb, $clock );
		$this->recent_auth   = new Recent_Auth( $clock, fn(): string => $this->session_token );
		$this->webauthn      = new WebAuthn_Service( $policy, $this->credentials, new Ceremony_Store( $wpdb, $clock ), $clock );
		$this->controller    = new Account_Controller(
			$this->credentials,
			$this->webauthn,
			$this->recent_auth,
			new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.30' ) )
		);

		$GLOBALS['wp_rest_server'] = null;
		$this->controller->register_hooks();
		do_action( 'rest_api_init', rest_get_server() );

		$user_id = self::factory()->user->create( array( 'user_login' => 'passkey-profile-owner' ) );
		wp_set_password( self::PASSWORD, $user_id );
		$owner = get_userdata( $user_id );
		self::assertInstanceOf( WP_User::class, $owner );
		$this->owner = $owner;
		wp_set_current_user( $this->owner->ID );
	}

	public function tear_down(): void {
		remove_action( 'rest_api_init', array( $this->controller, 'register_routes' ) );
		$GLOBALS['wp_rest_server'] = null;
		delete_option( 'pwsec_active_features' );
		parent::tear_down();
	}

	public function test_enrollment_confirmations_rename_and_delete_follow_recent_auth_and_emit_hooks(): void {
		wp_set_current_user( 0 );
		self::assertSame( 401, $this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status() );
		wp_set_current_user( $this->owner->ID );

		$locked = $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/start', array( 'label' => 'Laptop' ) );
		self::assertSame( 403, $locked->get_status() );
		self::assertSame( 'pwsec_recent_authentication_required', $locked->get_data()['code'] ?? null );

		// Passkey recent-auth start fails when owner has 0 credentials.
		self::assertSame( 403, $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/passkey/start', array() )->get_status() );

		self::assertSame( 403, $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', array( 'password' => 'wrong' ) )->get_status() );
		self::assertSame( 400, $this->dispatch_raw( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', '{bad' )->get_status() );
		self::assertSame( 400, $this->dispatch_raw( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', '[]' )->get_status() );

		self::assertSame( 200, $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', array( 'password' => self::PASSWORD ) )->get_status() );

		$authenticator = new WebAuthnTestAuthenticator();
		$start         = $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/start', array( 'label' => 'My Laptop' ) );
		self::assertSame( 200, $start->get_status() );
		$start_data = $start->get_data();

		$finish = $this->dispatch_json(
			'POST',
			'/pwsec/v1/passkeys/registration/finish',
			array(
				'token'    => $start_data['token'],
				'response' => json_decode( $authenticator->registration( (string) wp_json_encode( $start_data['options'] ) ), true, 32, JSON_THROW_ON_ERROR ),
			)
		);
		self::assertSame( 201, $finish->get_status() );
		$record_id = (int) ( $finish->get_data()['id'] ?? 0 );
		self::assertGreaterThan( 0, $record_id );

		// Owner cannot self-rename or self-delete without recent authentication.
		delete_user_meta( $this->owner->ID, Recent_Auth::META_KEY );
		self::assertSame( 403, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename", array( 'label' => 'Blocked' ) )->get_status() );
		self::assertSame( 403, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete", array() )->get_status() );

		// Confirm recent authentication via passkey.
		delete_user_meta( $this->owner->ID, Recent_Auth::META_KEY );
		$handle = $this->credentials->find_handle_by_user_id( $this->owner->ID );
		self::assertNotNull( $handle );
		$recent_start = $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/passkey/start', array() );
		self::assertSame( 200, $recent_start->get_status() );
		$recent_data   = $recent_start->get_data();
		$recent_finish = $this->dispatch_json(
			'POST',
			'/pwsec/v1/passkeys/recent-authentication/passkey/finish',
			array(
				'token'    => $recent_data['token'],
				'response' => json_decode( $authenticator->assertion( (string) wp_json_encode( $recent_data['options'] ), $handle, 1 ), true, 32, JSON_THROW_ON_ERROR ),
			)
		);
		self::assertSame( 200, $recent_finish->get_status() );
		self::assertTrue( $this->recent_auth->is_recent( $this->owner->ID ) );

		// Rename emits hook ONLY when label changes.
		$renames     = array();
		$rename_hook = static function ( int $uid, int $cred_id ) use ( &$renames ): void {
			$renames[] = array( $uid, $cred_id );
		};
		add_action( 'pwsec_passkey_renamed', $rename_hook, 10, 2 );
		try {
			self::assertSame( 200, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename", array( 'label' => 'Work MacBook' ) )->get_status() );
			self::assertSame( 200, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename", array( 'label' => 'Work MacBook' ) )->get_status() );
		} finally {
			remove_action( 'pwsec_passkey_renamed', $rename_hook, 10 );
		}
		self::assertSame( array( array( $this->owner->ID, $record_id ) ), $renames );

		$listed = $this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" );
		self::assertSame( 200, $listed->get_status() );
		$items = $listed->get_data()['credentials'] ?? array();
		self::assertCount( 1, $items );
		self::assertSame( 'Work MacBook', $items[0]['label'] );
		self::assertNotEmpty( $items[0]['authenticator'] );

		self::assertSame( 404, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/999999/rename", array( 'label' => 'Missing' ) )->get_status() );

		$deletions   = array();
		$delete_hook = static function ( int $uid, int $cred_id, int $actor_id ) use ( &$deletions ): void {
			$deletions[] = array( $uid, $cred_id, $actor_id );
		};
		add_action( 'pwsec_passkey_deleted', $delete_hook, 10, 3 );
		try {
			self::assertSame( 200, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete", array() )->get_status() );
		} finally {
			remove_action( 'pwsec_passkey_deleted', $delete_hook, 10 );
		}
		self::assertSame( array( array( $this->owner->ID, $record_id, $this->owner->ID ) ), $deletions );
	}

	public function test_enforces_non_owner_admin_and_application_password_boundaries(): void {
		$this->recent_auth->establish( $this->owner->ID );
		$authenticator = new WebAuthnTestAuthenticator();
		$start         = $this->webauthn->start_registration( $this->owner, $this->recent_auth->current_session_binding(), 'Owner key' );
		$credential    = $this->webauthn->finish_registration(
			$this->owner,
			$this->recent_auth->current_session_binding(),
			$start['token'],
			json_decode( $authenticator->registration( (string) wp_json_encode( $start['options'] ) ), true, 32, JSON_THROW_ON_ERROR )
		);
		$record_id     = (int) $credential->id;

		// Sessionless owner (application password) can list but cannot confirm or enroll.
		$this->session_token = '';
		self::assertSame( 200, $this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status() );
		self::assertSame( 403, $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', array( 'password' => self::PASSWORD ) )->get_status() );
		self::assertSame( 403, $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/start', array() )->get_status() );

		// Another subscriber is forbidden.
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		self::assertSame( 403, $this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status() );
		self::assertSame( 403, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete", array() )->get_status() );

		// Non-owner admin can list and delete without recent-auth, but cannot rename; cross-user credential IDOR returns 404.
		$other_owner = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		$this->session_token = bin2hex( random_bytes( 32 ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		self::assertSame( 200, $this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status() );
		self::assertSame( 404, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$other_owner}/{$record_id}/delete", array() )->get_status() );
		self::assertSame( 403, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename", array( 'label' => 'Hijacked' ) )->get_status() );
		self::assertSame( 200, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete", array() )->get_status() );
	}

	public function test_enforces_csrf_nonce_rate_limit_and_cross_session_ceremony_isolation(): void {
		global $wp_rest_auth_cookie;

		// Cross-session ceremony hijacking: session 2 cannot finish session 1's registration ceremony.
		$this->recent_auth->establish( $this->owner->ID );
		$authenticator = new WebAuthnTestAuthenticator();
		$reg_start     = $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/start', array( 'label' => 'Session 1' ) )->get_data();
		$reg_response  = json_decode( $authenticator->registration( (string) wp_json_encode( $reg_start['options'] ) ), true, 32, JSON_THROW_ON_ERROR );
		$this->session_token = bin2hex( random_bytes( 32 ) );
		$this->recent_auth->establish( $this->owner->ID );
		self::assertSame(
			400,
			$this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/finish', array( 'token' => $reg_start['token'], 'response' => $reg_response ) )->get_status()
		);

		// Cookie auth enforces X-WP-Nonce on authenticated passkey routes.
		$server                 = rest_get_server();
		$original_server_nonce  = $_SERVER['HTTP_X_WP_NONCE'] ?? null;
		$original_auth_cookie   = $GLOBALS['wp_rest_auth_cookie'] ?? null;
		try {
			wp_set_current_user( $this->owner->ID );
			$wp_rest_auth_cookie        = true;
			$_SERVER['HTTP_X_WP_NONCE'] = 'invalid';
			$checked                    = $server->check_authentication();
			self::assertInstanceOf( WP_Error::class, $checked );
			self::assertSame( 'rest_cookie_invalid_nonce', $checked->get_error_code() );
		} finally {
			if ( null === $original_server_nonce ) {
				unset( $_SERVER['HTTP_X_WP_NONCE'] );
			} else {
				$_SERVER['HTTP_X_WP_NONCE'] = $original_server_nonce;
			}
			if ( null === $original_auth_cookie ) {
				unset( $GLOBALS['wp_rest_auth_cookie'] );
			} else {
				$wp_rest_auth_cookie = $original_auth_cookie;
			}
			$server->remove_header( 'X-WP-Nonce' );
			remove_filter( 'rest_send_nocache_headers', '__return_true', 20 );
		}

		// Password confirmation consumes auth_finish quota (429 after 10), while rename/delete do not.
		wp_set_current_user( $this->owner->ID );
		$stored = $this->credentials->add(
			new Credential( null, $this->owner->ID, 'rate-cred', '{"publicKeyCredentialId":"cg"}', 0, array(), null, false, false, null, 'Key', new DateTimeImmutable( '@' . $this->now, new DateTimeZone( 'UTC' ) ) )
		);
		for ( $i = 0; $i < 10; ++$i ) {
			$this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', array( 'password' => 'wrong' ) );
		}
		self::assertSame( 429, $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/password', array( 'password' => self::PASSWORD ) )->get_status() );
		self::assertSame( 200, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$stored->id}/rename", array( 'label' => 'Still works' ) )->get_status() );
		self::assertSame( 200, $this->dispatch_json( 'POST', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$stored->id}/delete", array() )->get_status() );
	}

	public function test_profile_page_renders_three_modes_and_falls_back_when_wp_date_fails(): void {
		$page = new Profile_Page( $this->credentials, $this->recent_auth );

		self::assertSame( Profile_Page::MODE_OWNER_READ_ONLY, $page->prepare_view_data( $this->owner )['mode'] ?? null );
		ob_start();
		$page->render_profile( $this->owner );
		$locked_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-confirm-password', $locked_html );
		self::assertStringNotContainsString( 'data-pwsec-add-passkey', $locked_html );

		$this->recent_auth->establish( $this->owner->ID );
		$this->credentials->add(
			new Credential(
				null,
				$this->owner->ID,
				'profile-mode-cred',
				'{"publicKeyCredentialId":"cHJv"}',
				0,
				array(),
				null,
				false,
				false,
				null,
				'"<script>alert(1)</script>Office Key',
				new DateTimeImmutable( '@' . $this->now, new DateTimeZone( 'UTC' ) )
			)
		);
		self::assertSame( Profile_Page::MODE_OWNER_EDITABLE, $page->prepare_view_data( $this->owner )['mode'] ?? null );
		ob_start();
		$page->render_profile( $this->owner );
		$editable_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-add-passkey', $editable_html );
		self::assertStringContainsString( 'data-pwsec-rename', $editable_html );
		self::assertStringContainsString( 'data-pwsec-delete', $editable_html );
		self::assertStringNotContainsString( '<script>alert(1)</script>', $editable_html );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		self::assertNull( $page->prepare_view_data( $this->owner ) );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		self::assertSame( Profile_Page::MODE_ADMINISTRATOR_DELETE, $page->prepare_view_data( $this->owner )['mode'] ?? null );
		ob_start();
		$page->render_profile( $this->owner );
		$admin_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-delete', $admin_html );
		self::assertStringNotContainsString( 'data-pwsec-rename', $admin_html );

		$false_date = static fn(): false => false;
		add_filter( 'wp_date', $false_date );
		try {
			self::assertSame( gmdate( 'Y-m-d H:i:s', 1_785_000_000 ) . ' UTC', $page->format_date( 1_785_000_000 ) );
		} finally {
			remove_filter( 'wp_date', $false_date );
		}
	}

	private function dispatch( string $method, string $route ): WP_REST_Response {
		$response = rest_get_server()->dispatch( new WP_REST_Request( $method, $route ) );
		self::assertInstanceOf( WP_REST_Response::class, $response );
		return $response;
	}

	/**
	 * @param array<string, mixed> $body
	 */
	private function dispatch_json( string $method, string $route, array $body ): WP_REST_Response {
		return $this->dispatch_raw( $method, $route, array() === $body ? '{}' : (string) wp_json_encode( $body ) );
	}

	private function dispatch_raw( string $method, string $route, string $body ): WP_REST_Response {
		$request = new WP_REST_Request( $method, $route );
		$request->set_header( 'Content-Type', 'application/json' );
		$request->set_body( $body );
		$response = rest_get_server()->dispatch( $request );
		self::assertInstanceOf( WP_REST_Response::class, $response );
		return $response;
	}
}
