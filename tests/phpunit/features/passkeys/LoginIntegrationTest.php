<?php
/**
 * Passkey login REST, rate limiter, and login-page integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Exact plugin-owned test table identifiers.

use PressWOW\Security\Features\Passkeys\Ceremony_Store;
use PressWOW\Security\Features\Passkeys\Credential;
use PressWOW\Security\Features\Passkeys\Credential_Store;
use PressWOW\Security\Features\Passkeys\Login_Page;
use PressWOW\Security\Features\Passkeys\Login_Session;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\Recent_Auth;
use PressWOW\Security\Features\Passkeys\REST\Auth_Controller;
use PressWOW\Security\Features\Passkeys\Relying_Party_Policy;
use PressWOW\Security\Features\Passkeys\Schema;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;

require_once __DIR__ . '/WebAuthnTestAuthenticator.php';

final class LoginIntegrationTest extends WP_UnitTestCase {

	private int $now = 1_785_000_000;

	private Credential_Store $credentials;

	private Ceremony_Store $ceremonies;

	private WebAuthn_Service $webauthn;

	private Recent_Auth $recent_auth;

	private Auth_Controller $controller;

	private WP_User $user;

	/**
	 * @var callable
	 */
	private $disable_auth_cookie_output;

	public function set_up(): void {
		parent::set_up();
		global $wpdb;

		$schema = new Schema( $wpdb );
		$schema->install();
		foreach ( $schema->table_names() as $table ) {
			$wpdb->query( "DELETE FROM {$table}" );
		}

		$this->now = 1_785_000_000;
		$clock     = function (): int {
			return $this->now;
		};
		$policy            = Relying_Party_Policy::from_home_url(
			'https://example.org',
			static fn( string $host ): string => $host
		);
		$this->credentials = new Credential_Store( $wpdb, $clock );
		$this->ceremonies  = new Ceremony_Store( $wpdb, $clock );
		$this->webauthn    = new WebAuthn_Service( $policy, $this->credentials, $this->ceremonies, $clock );
		$this->recent_auth = new Recent_Auth( $clock, static fn(): string => 'unused-current-session' );
		$limiter           = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.10' ) );
		$this->controller  = new Auth_Controller( $this->webauthn, new Login_Session( $this->recent_auth ), $limiter );

		$GLOBALS['wp_rest_server'] = null;
		$this->controller->register_hooks();
		do_action( 'rest_api_init', rest_get_server() );

		$user_id = self::factory()->user->create( array( 'user_login' => 'passkey-login-user' ) );
		$user    = get_userdata( $user_id );
		self::assertInstanceOf( WP_User::class, $user );
		$this->user = $user;

		$this->disable_auth_cookie_output = static fn(): bool => false;
		add_filter( 'send_auth_cookies', $this->disable_auth_cookie_output );
	}

	public function tear_down(): void {
		remove_filter( 'send_auth_cookies', $this->disable_auth_cookie_output );
		remove_action( 'rest_api_init', array( $this->controller, 'register_routes' ) );
		$GLOBALS['wp_rest_server'] = null;
		$_REQUEST                  = array();
		self::reset_login_assets();
		parent::tear_down();
	}

	public function test_stateless_json_login_exchange_signs_user_in_without_cookies(): void {
		$authenticator = new WebAuthnTestAuthenticator();
		$stored        = $this->enroll( $authenticator );
		$handle        = $this->credentials->find_handle_by_user_id( $this->user->ID );
		self::assertNotNull( $handle );

		wp_set_current_user( 0 );
		$start = $this->dispatch_json(
			'/pwsec/v1/passkeys/authentication/start',
			array(
				'remember' => true,
				'redirect' => '/wp-admin/profile.php',
			),
			array( 'Origin' => 'https://example.org' )
		);

		self::assertSame( 200, $start->get_status() );
		self::assertSame( 'no-store, private', $start->get_headers()['Cache-Control'] ?? null );
		self::assertSame( 'no-cache', $start->get_headers()['Pragma'] ?? null );
		self::assertArrayNotHasKey( 'Set-Cookie', $start->get_headers() );

		$start_data = $start->get_data();
		self::assertIsArray( $start_data );
		self::assertIsString( $start_data['token'] ?? null );
		self::assertSame( array(), $start_data['options']['allowCredentials'] ?? null );
		self::assertSame( 'required', $start_data['options']['userVerification'] ?? null );

		$assertion = json_decode(
			$authenticator->assertion(
				(string) wp_json_encode( $start_data['options'] ),
				$handle,
				1
			),
			true,
			32,
			JSON_THROW_ON_ERROR
		);

		$wp_logins     = array();
		$pwsec_logins  = array();
		$auth_token    = '';
		$auth_expire   = -1;
		$wp_login_hook = static function ( string $login, WP_User $logged_user ) use ( &$wp_logins ): void {
			$wp_logins[] = array( $login, $logged_user->ID );
		};
		$pwsec_hook    = static function ( int $uid, int $record_id ) use ( &$pwsec_logins ): void {
			$pwsec_logins[] = array( $uid, $record_id );
		};
		$cookie_hook   = static function (
			string $cookie,
			int $expire,
			int $expiration,
			int $uid,
			string $scheme,
			string $token
		) use ( &$auth_token, &$auth_expire ): void {
			unset( $cookie, $expiration, $uid, $scheme );
			$auth_token  = $token;
			$auth_expire = $expire;
		};
		// A password-form CAPTCHA/authenticate filter rejecting empty passwords must not block verified passkeys.
		$password_reject = static fn(): WP_Error => new WP_Error( 'empty_password', 'Password required.' );
		add_filter( 'authenticate', $password_reject, 99 );
		add_action( 'wp_login', $wp_login_hook, 10, 2 );
		add_action( 'pwsec_passkey_authenticated', $pwsec_hook, 10, 2 );
		add_action( 'set_auth_cookie', $cookie_hook, 10, 6 );

		try {
			$finish = $this->dispatch_json(
				'/pwsec/v1/passkeys/authentication/finish',
				array(
					'token'    => $start_data['token'],
					'response' => $assertion,
				),
				array( 'Origin' => 'https://example.org' )
			);
		} finally {
			remove_filter( 'authenticate', $password_reject, 99 );
			remove_action( 'wp_login', $wp_login_hook, 10 );
			remove_action( 'pwsec_passkey_authenticated', $pwsec_hook, 10 );
			remove_action( 'set_auth_cookie', $cookie_hook, 10 );
		}

		self::assertSame( 200, $finish->get_status() );
		self::assertSame( '/wp-admin/profile.php', $finish->get_data()['redirect'] ?? null );
		self::assertSame( $this->user->ID, get_current_user_id() );
		self::assertGreaterThan( time(), $auth_expire );
		self::assertSame( array( array( $this->user->user_login, $this->user->ID ) ), $wp_logins );
		self::assertSame( array( array( $this->user->ID, (int) $stored->id ) ), $pwsec_logins );
		self::assertTrue( $this->recent_auth->is_recent_for_session( $this->user->ID, $auth_token ) );

		// Replay with identical token fails with 400.
		$replay = $this->dispatch_json(
			'/pwsec/v1/passkeys/authentication/finish',
			array(
				'token'    => $start_data['token'],
				'response' => $assertion,
			)
		);
		self::assertSame( 400, $replay->get_status() );
		self::assertSame( 'pwsec_authentication_failed', $replay->get_data()['code'] ?? null );
	}

	public function test_validates_origin_body_shapes_remember_false_and_external_redirects(): void {
		$authenticator = new WebAuthnTestAuthenticator();
		$this->enroll( $authenticator );
		$handle = $this->credentials->find_handle_by_user_id( $this->user->ID );
		self::assertNotNull( $handle );
		wp_set_current_user( 0 );

		self::assertSame(
			400,
			$this->dispatch_json(
				'/pwsec/v1/passkeys/authentication/start',
				array(),
				array( 'Origin' => 'https://attacker.example' )
			)->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_raw( '/pwsec/v1/passkeys/authentication/start', '[]' )->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_json(
				'/pwsec/v1/passkeys/authentication/start',
				array( 'extra' => true )
			)->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_json(
				'/pwsec/v1/passkeys/authentication/start',
				array( 'remember' => 'yes' )
			)->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_raw(
				'/pwsec/v1/passkeys/authentication/start',
				'{"redirect":"' . str_repeat( 'a', 2049 ) . '"}'
			)->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_raw(
				'/pwsec/v1/passkeys/authentication/finish',
				str_repeat( 'x', WebAuthn_Service::MAX_FINISH_BYTES + 1 )
			)->get_status()
		);

		$start = $this->dispatch_json(
			'/pwsec/v1/passkeys/authentication/start',
			array(
				'remember' => false,
				'redirect' => 'https://attacker.example/phish',
			)
		)->get_data();
		$expires     = -1;
		$cookie_hook = static function (
			string $cookie,
			int $expire,
		) use ( &$expires ): void {
			unset( $cookie );
			$expires = $expire;
		};
		add_action( 'set_auth_cookie', $cookie_hook, 10, 2 );
		try {
			$finish = $this->dispatch_json(
				'/pwsec/v1/passkeys/authentication/finish',
				array(
					'token'    => $start['token'],
					'response' => json_decode(
						$authenticator->assertion( (string) wp_json_encode( $start['options'] ), $handle, 1 ),
						true,
						32,
						JSON_THROW_ON_ERROR
					),
				)
			);
		} finally {
			remove_action( 'set_auth_cookie', $cookie_hook, 10 );
		}

		self::assertSame( 200, $finish->get_status() );
		self::assertSame( 0, $expires );
		self::assertSame( admin_url(), $finish->get_data()['redirect'] ?? null );
	}

	public function test_real_mysql_rate_limiter_enforces_network_site_quotas_and_expiry_recovery(): void {
		global $wpdb;
		$now     = 1_785_100_000;
		$clock   = static function () use ( &$now ): int {
			return $now;
		};
		$limiter1 = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.1' ) );
		$limiter2 = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.2' ) );

		for ( $i = 0; $i < 20; ++$i ) {
			self::assertTrue( $limiter1->consume( Rate_Limiter::AUTHENTICATION_START )['allowed'] );
		}
		$blocked = $limiter1->consume( Rate_Limiter::AUTHENTICATION_START );
		self::assertFalse( $blocked['allowed'] );
		self::assertSame( Rate_Limiter::WINDOW_SECONDS, $blocked['retry_after'] );

		// Blocked client does not prevent a second IP from starting.
		self::assertTrue( $limiter2->consume( Rate_Limiter::AUTHENTICATION_START )['allowed'] );

		// Advancing clock to exact expiry boundary resets the bucket cleanly.
		$now += Rate_Limiter::WINDOW_SECONDS;
		self::assertTrue( $limiter1->consume( Rate_Limiter::AUTHENTICATION_START )['allowed'] );

		// Controller returns HTTP 429 with Retry-After once start limit is exhausted.
		for ( $i = 0; $i < 20; ++$i ) {
			$this->dispatch_json( '/pwsec/v1/passkeys/authentication/start', array() );
		}
		$limited_response = $this->dispatch_json( '/pwsec/v1/passkeys/authentication/start', array() );
		self::assertSame( 429, $limited_response->get_status() );
		self::assertSame( 'pwsec_rate_limited', $limited_response->get_data()['code'] ?? null );
		self::assertGreaterThan( 0, (int) ( $limited_response->get_headers()['Retry-After'] ?? 0 ) );
		self::assertSame( 'no-store, private', $limited_response->get_headers()['Cache-Control'] ?? null );
	}

	public function test_login_page_renders_click_controls_localizes_config_and_scopes_actions(): void {
		$page = new Login_Page();
		$page->register_hooks();
		$page->register_hooks();

		$_REQUEST = array( 'action' => 'lostpassword' );
		ob_start();
		$page->render_controls();
		self::assertSame( '', ob_get_clean() );
		$page->enqueue_assets();
		self::assertFalse( wp_script_is( 'pwsec-passkeys-login', 'enqueued' ) );

		$_REQUEST = array( 'action' => 'login' );
		ob_start();
		$page->render_controls();
		$html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-passkey-login', $html );
		self::assertStringContainsString( 'data-pwsec-passkey-submit', $html );
		self::assertStringContainsString( 'data-pwsec-passkey-error', $html );
		self::assertStringContainsString( 'Sign in with passkey', $html );

		$page->enqueue_assets();
		self::assertTrue( wp_script_is( 'pwsec-passkeys-login', 'enqueued' ) );
		$before = wp_scripts()->get_data( 'pwsec-passkeys-login', 'before' );
		self::assertIsArray( $before );
		$inline = implode( "\n", array_filter( $before, 'is_string' ) );
		self::assertMatchesRegularExpression( '/window\.pwsecPasskeyLogin=(\{.*\});/s', $inline );
		preg_match( '/window\.pwsecPasskeyLogin=(\{.*\});/s', $inline, $matches );
		$config = json_decode( $matches[1], true, 16, JSON_THROW_ON_ERROR );
		self::assertArrayHasKey( 'startUrl', $config );
		self::assertArrayHasKey( 'finishUrl', $config );
		self::assertArrayHasKey( 'interimSuccessUrl', $config );
		self::assertArrayHasKey( 'loginError', $config );
		self::assertArrayNotHasKey( 'autoStart', $config );

		$tag = apply_filters(
			'script_loader_tag',
			'<script src="https://example.org/login.js"></script>',
			'pwsec-passkeys-login',
			'https://example.org/login.js'
		);
		self::assertStringContainsString( 'data-cfasync="false"', $tag );
		self::assertSame(
			'<script src="https://example.org/other.js"></script>',
			apply_filters(
				'script_loader_tag',
				'<script src="https://example.org/other.js"></script>',
				'other-script',
				'https://example.org/other.js'
			)
		);

		$_REQUEST = array(
			'action'                        => array( 'login' ),
			'interim-login'                 => array( '1' ),
			'pwsec-passkey-interim-success' => array( '1' ),
			'customize-login'               => array( '1' ),
		);
		ob_start();
		$page->render_controls();
		self::assertStringContainsString( 'data-pwsec-passkey-login', (string) ob_get_clean() );
		$page->maybe_render_interim_success();
	}

	private function enroll( WebAuthnTestAuthenticator $authenticator ): Credential {
		$binding = bin2hex( random_bytes( 16 ) );
		wp_set_current_user( $this->user->ID );
		$start = $this->webauthn->start_registration( $this->user, $binding, 'Device' );
		return $this->webauthn->finish_registration(
			$this->user,
			$binding,
			$start['token'],
			WebAuthn_Service::parse_finish_json(
				$authenticator->registration( (string) wp_json_encode( $start['options'] ) ),
				WebAuthn_Service::PURPOSE_REGISTRATION
			)
		);
	}

	/**
	 * @param array<string, mixed>  $body
	 * @param array<string, string> $headers
	 */
	private function dispatch_json( string $route, array $body, array $headers = array() ): WP_REST_Response {
		$encoded = array() === $body ? '{}' : (string) wp_json_encode( $body );
		return $this->dispatch_raw( $route, $encoded, $headers );
	}

	/**
	 * @param array<string, string> $headers
	 */
	private function dispatch_raw( string $route, string $body, array $headers = array() ): WP_REST_Response {
		$request = new WP_REST_Request( 'POST', $route );
		$request->set_header( 'Content-Type', 'application/json' );
		foreach ( $headers as $name => $value ) {
			$request->set_header( $name, $value );
		}
		$request->set_body( $body );
		$response = rest_get_server()->dispatch( $request );
		self::assertInstanceOf( WP_REST_Response::class, $response );
		return $response;
	}

	private static function reset_login_assets(): void {
		wp_dequeue_script( 'pwsec-passkeys-login' );
		wp_deregister_script( 'pwsec-passkeys-login' );
		wp_dequeue_style( 'pwsec-passkeys-login' );
		wp_deregister_style( 'pwsec-passkeys-login' );
	}
}
