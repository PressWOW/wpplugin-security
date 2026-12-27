<?php
/**
 * Passkey profile UI, authenticated REST, and feature shell integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Exact plugin-owned test table identifiers.

use PressWOW\Security\Features\Passkeys\Ceremony_Store;
use PressWOW\Security\Features\Passkeys\Credential;
use PressWOW\Security\Features\Passkeys\Credential_Store;
use PressWOW\Security\Features\Passkeys\Feature;
use PressWOW\Security\Features\Passkeys\Profile_Page;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\Recent_Auth;
use PressWOW\Security\Features\Passkeys\REST\Account_Controller;
use PressWOW\Security\Features\Passkeys\REST\Auth_Controller;
use PressWOW\Security\Features\Passkeys\Relying_Party_Policy;
use PressWOW\Security\Features\Passkeys\Schema;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;

require_once __DIR__ . '/WebAuthnTestAuthenticator.php';

final class ProfileRestIntegrationTest extends WP_UnitTestCase {

	private const PASSWORD = 'correct horse battery staple';

	private int $now = 1_785_000_000;

	private string $session_token = 'profile-test-session-token';

	private Credential_Store $credentials;

	private Ceremony_Store $ceremonies;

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
		$policy              = Relying_Party_Policy::from_home_url(
			'https://example.org',
			static fn( string $host ): string => $host
		);
		$this->credentials   = new Credential_Store( $wpdb, $clock );
		$this->ceremonies    = new Ceremony_Store( $wpdb, $clock );
		$this->recent_auth   = new Recent_Auth(
			$clock,
			function (): string {
				return $this->session_token;
			}
		);
		$this->webauthn      = new WebAuthn_Service( $policy, $this->credentials, $this->ceremonies, $clock );
		$rate_limiter        = new Rate_Limiter( $wpdb, $clock, array( 'REMOTE_ADDR' => '198.51.100.30' ) );
		$this->controller    = new Account_Controller(
			$this->credentials,
			$this->webauthn,
			$this->recent_auth,
			$rate_limiter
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
		// Unauthenticated request returns 401.
		wp_set_current_user( 0 );
		self::assertSame(
			401,
			$this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status()
		);
		wp_set_current_user( $this->owner->ID );

		// Locked owner cannot enroll before confirming identity.
		$locked = $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/start', array( 'label' => 'Laptop' ) );
		self::assertSame( 403, $locked->get_status() );
		self::assertSame( 'pwsec_recent_authentication_required', $locked->get_data()['code'] ?? null );

		// Invalid password and malformed JSON are rejected.
		self::assertSame(
			403,
			$this->dispatch_json(
				'POST',
				'/pwsec/v1/passkeys/recent-authentication/password',
				array( 'password' => 'wrong-password' )
			)->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_raw(
				'POST',
				'/pwsec/v1/passkeys/recent-authentication/password',
				'{bad'
			)->get_status()
		);
		self::assertSame(
			400,
			$this->dispatch_raw(
				'POST',
				'/pwsec/v1/passkeys/recent-authentication/password',
				'[]'
			)->get_status()
		);

		// Confirm with password -> 200 and allows registration.
		$confirmed = $this->dispatch_json(
			'POST',
			'/pwsec/v1/passkeys/recent-authentication/password',
			array( 'password' => self::PASSWORD )
		);
		self::assertSame( 200, $confirmed->get_status() );

		$authenticator = new WebAuthnTestAuthenticator();
		$start         = $this->dispatch_json(
			'POST',
			'/pwsec/v1/passkeys/registration/start',
			array( 'label' => 'My Laptop' )
		);
		self::assertSame( 200, $start->get_status() );
		$start_data = $start->get_data();

		$finish = $this->dispatch_json(
			'POST',
			'/pwsec/v1/passkeys/registration/finish',
			array(
				'token'    => $start_data['token'],
				'response' => json_decode(
					$authenticator->registration( (string) wp_json_encode( $start_data['options'] ) ),
					true,
					32,
					JSON_THROW_ON_ERROR
				),
			)
		);
		self::assertSame( 201, $finish->get_status() );
		$record_id = (int) ( $finish->get_data()['id'] ?? 0 );
		self::assertGreaterThan( 0, $record_id );

		// Confirm recent authentication via passkey.
		delete_user_meta( $this->owner->ID, Recent_Auth::META_KEY );
		$handle = $this->credentials->find_handle_by_user_id( $this->owner->ID );
		self::assertNotNull( $handle );
		$recent_start = $this->dispatch_json( 'POST', '/pwsec/v1/passkeys/recent-authentication/passkey/start', array() );
		self::assertSame( 200, $recent_start->get_status() );
		$recent_start_data = $recent_start->get_data();
		$recent_finish     = $this->dispatch_json(
			'POST',
			'/pwsec/v1/passkeys/recent-authentication/passkey/finish',
			array(
				'token'    => $recent_start_data['token'],
				'response' => json_decode(
					$authenticator->assertion(
						(string) wp_json_encode( $recent_start_data['options'] ),
						$handle,
						1
					),
					true,
					32,
					JSON_THROW_ON_ERROR
				),
			)
		);
		self::assertSame( 200, $recent_finish->get_status() );
		self::assertTrue( $this->recent_auth->is_recent( $this->owner->ID ) );

		// Rename emits hook ONLY when label changes.
		$renames        = array();
		$rename_hook    = static function ( int $uid, int $cred_id ) use ( &$renames ): void {
			$renames[] = array( $uid, $cred_id );
		};
		add_action( 'pwsec_passkey_renamed', $rename_hook, 10, 2 );
		try {
			self::assertSame(
				200,
				$this->dispatch_json(
					'POST',
					"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename",
					array( 'label' => 'Work MacBook' )
				)->get_status()
			);
			self::assertSame(
				200,
				$this->dispatch_json(
					'POST',
					"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename",
					array( 'label' => 'Work MacBook' )
				)->get_status()
			);
		} finally {
			remove_action( 'pwsec_passkey_renamed', $rename_hook, 10 );
		}
		self::assertSame( array( array( $this->owner->ID, $record_id ) ), $renames );

		// List credentials returns expected fields.
		$listed = $this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" );
		self::assertSame( 200, $listed->get_status() );
		$items = $listed->get_data()['credentials'] ?? array();
		self::assertCount( 1, $items );
		self::assertSame( 'Work MacBook', $items[0]['label'] );
		self::assertSame( 'Device passkey', $items[0]['authenticator'] );

		// Missing record returns 404.
		self::assertSame(
			404,
			$this->dispatch_json(
				'POST',
				"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/999999/rename",
				array( 'label' => 'Missing' )
			)->get_status()
		);

		// Owner delete succeeds and emits hook with owner as actor.
		$deletions   = array();
		$delete_hook = static function ( int $uid, int $cred_id, int $actor_id ) use ( &$deletions ): void {
			$deletions[] = array( $uid, $cred_id, $actor_id );
		};
		add_action( 'pwsec_passkey_deleted', $delete_hook, 10, 3 );
		try {
			$deleted = $this->dispatch_json(
				'POST',
				"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete",
				array()
			);
			self::assertSame( 200, $deleted->get_status() );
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
			WebAuthn_Service::parse_finish_json(
				$authenticator->registration( (string) wp_json_encode( $start['options'] ) ),
				WebAuthn_Service::PURPOSE_REGISTRATION
			)
		);
		$record_id     = (int) $credential->id;

		// Application password / sessionless owner can list, but cannot confirm or enroll.
		$this->session_token = '';
		self::assertSame(
			200,
			$this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status()
		);
		self::assertSame(
			403,
			$this->dispatch_json(
				'POST',
				'/pwsec/v1/passkeys/recent-authentication/password',
				array( 'password' => self::PASSWORD )
			)->get_status()
		);
		self::assertSame(
			403,
			$this->dispatch_json( 'POST', '/pwsec/v1/passkeys/registration/start', array() )->get_status()
		);

		// Another subscriber is forbidden from listing or deleting.
		$other_subscriber = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		wp_set_current_user( $other_subscriber );
		self::assertSame(
			403,
			$this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status()
		);
		self::assertSame(
			403,
			$this->dispatch_json(
				'POST',
				"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete",
				array()
			)->get_status()
		);

		// Non-owner administrator can list and delete without recent-auth, but cannot rename.
		$admin_id            = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$this->session_token = bin2hex( random_bytes( 32 ) );
		wp_set_current_user( $admin_id );

		self::assertSame(
			200,
			$this->dispatch( 'GET', "/pwsec/v1/passkeys/credentials/{$this->owner->ID}" )->get_status()
		);
		self::assertSame(
			403,
			$this->dispatch_json(
				'POST',
				"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/rename",
				array( 'label' => 'Hijacked' )
			)->get_status()
		);
		$admin_delete = $this->dispatch_json(
			'POST',
			"/pwsec/v1/passkeys/credentials/{$this->owner->ID}/{$record_id}/delete",
			array()
		);
		self::assertSame( 200, $admin_delete->get_status() );
	}

	public function test_profile_page_renders_three_modes_and_feature_hooks_are_idempotent_without_security_events(): void {
		$page = new Profile_Page( $this->credentials, $this->recent_auth );

		// Read-only owner mode.
		$view_locked = $page->prepare_view_data( $this->owner );
		self::assertNotNull( $view_locked );
		self::assertSame( Profile_Page::MODE_OWNER_READ_ONLY, $view_locked['mode'] );
		ob_start();
		$page->render_profile( $this->owner );
		$locked_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-confirm-password', $locked_html );
		self::assertStringNotContainsString( 'data-pwsec-add-passkey', $locked_html );

		// Editable owner mode.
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
				'Office Key',
				new DateTimeImmutable( '@' . $this->now, new DateTimeZone( 'UTC' ) )
			)
		);
		$view_editable = $page->prepare_view_data( $this->owner );
		self::assertNotNull( $view_editable );
		self::assertSame( Profile_Page::MODE_OWNER_EDITABLE, $view_editable['mode'] );
		ob_start();
		$page->render_profile( $this->owner );
		$editable_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-add-passkey', $editable_html );
		self::assertStringContainsString( 'data-pwsec-rename', $editable_html );
		self::assertStringContainsString( 'data-pwsec-delete', $editable_html );

		// Administrator delete mode (and unauthorized viewer returns null).
		$subscriber = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		wp_set_current_user( $subscriber );
		self::assertNull( $page->prepare_view_data( $this->owner ) );

		$admin_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $admin_id );
		$view_admin = $page->prepare_view_data( $this->owner );
		self::assertNotNull( $view_admin );
		self::assertSame( Profile_Page::MODE_ADMINISTRATOR_DELETE, $view_admin['mode'] );
		ob_start();
		$page->render_profile( $this->owner );
		$admin_html = (string) ob_get_clean();
		self::assertStringContainsString( 'data-pwsec-delete', $admin_html );
		self::assertStringNotContainsString( 'data-pwsec-rename', $admin_html );

		// Feature hook registration idempotency, lazy REST composition, and absence of Security Events page.
		remove_action( 'rest_api_init', array( $this->controller, 'register_routes' ) );
		$GLOBALS['wp_rest_server'] = null;
		$home_filter               = static fn(): string => 'https://example.org';
		add_filter( 'home_url', $home_filter );
		$feature = null;
		try {
			$feature = new Feature();
			$feature->register_hooks();
			$feature->register_hooks();
			$feature->register_admin_hooks();
			$feature->register_admin_hooks();

			self::assertSame( 1, self::callback_count( 'rest_api_init', Feature::class, 'register_rest_controllers' ) );
			self::assertSame( 0, self::callback_count( 'rest_api_init', Auth_Controller::class, 'register_routes' ) );
			self::assertSame( 0, self::callback_count( 'rest_api_init', Account_Controller::class, 'register_routes' ) );

			do_action( 'rest_api_init', rest_get_server() );
			do_action( 'rest_api_init', rest_get_server() );

			self::assertSame( 1, self::callback_count( 'rest_api_init', Auth_Controller::class, 'register_routes' ) );
			self::assertSame( 1, self::callback_count( 'rest_api_init', Account_Controller::class, 'register_routes' ) );
			self::assertSame( 1, self::callback_count( 'show_user_profile', Profile_Page::class, 'render_profile' ) );
			self::assertSame( 1, self::callback_count( 'edit_user_profile', Profile_Page::class, 'render_profile' ) );

			global $submenu;
			$submenu = array();
			do_action( 'admin_menu' );
			$tools_slugs = array_column( $submenu['tools.php'] ?? array(), 2 );
			self::assertNotContains( 'pwsec-security-events', $tools_slugs );
		} finally {
			remove_filter( 'home_url', $home_filter );
			$GLOBALS['wp_rest_server'] = null;
			Feature::unschedule_cleanup();
			foreach (
				array(
					Feature::CLEANUP_HOOK,
					Feature::CLEANUP_FOLLOW_UP_HOOK,
					'admin_init',
					'pwsec_feature_activated_passkeys',
					'pwsec_feature_deactivated_passkeys',
					'pwsec_plugin_deactivating',
					'deleted_user',
					'rest_api_init',
					'show_user_profile',
					'edit_user_profile',
					'admin_enqueue_scripts',
					'login_enqueue_scripts',
					'login_init',
					'login_form',
				) as $hook_name
			) {
				$hook = $GLOBALS['wp_filter'][ $hook_name ] ?? null;
				if ( ! $hook instanceof WP_Hook ) {
					continue;
				}
				foreach ( $hook->callbacks as $priority => $callbacks ) {
					foreach ( $callbacks as $callback ) {
						$function = $callback['function'] ?? null;
						if (
							is_array( $function )
							&& isset( $function[0] )
							&& (
								$function[0] === $feature
								|| $function[0] instanceof Feature
								|| $function[0] instanceof Auth_Controller
								|| $function[0] instanceof Account_Controller
								|| $function[0] instanceof Profile_Page
								|| $function[0] instanceof \PressWOW\Security\Features\Passkeys\Login_Page
							)
						) {
							remove_filter( $hook_name, $function, (int) $priority );
						}
					}
				}
			}
		}

		$false_date = static fn(): false => false;
		add_filter( 'wp_date', $false_date );
		try {
			self::assertSame( gmdate( 'Y-m-d H:i:s', 1_785_000_000 ) . ' UTC', $page->format_date( 1_785_000_000 ) );
		} finally {
			remove_filter( 'wp_date', $false_date );
		}
	}

	private function dispatch( string $method, string $route ): WP_REST_Response {
		$request  = new WP_REST_Request( $method, $route );
		$response = rest_get_server()->dispatch( $request );
		self::assertInstanceOf( WP_REST_Response::class, $response );
		return $response;
	}

	/**
	 * @param array<string, mixed> $body
	 */
	private function dispatch_json( string $method, string $route, array $body ): WP_REST_Response {
		$encoded = array() === $body ? '{}' : (string) wp_json_encode( $body );
		return $this->dispatch_raw( $method, $route, $encoded );
	}

	private function dispatch_raw( string $method, string $route, string $body ): WP_REST_Response {
		$request = new WP_REST_Request( $method, $route );
		$request->set_header( 'Content-Type', 'application/json' );
		$request->set_body( $body );
		$response = rest_get_server()->dispatch( $request );
		self::assertInstanceOf( WP_REST_Response::class, $response );
		return $response;
	}

	private static function callback_count( string $hook_name, string $class_name, string $method_name ): int {
		$hook = $GLOBALS['wp_filter'][ $hook_name ] ?? null;
		if ( ! $hook instanceof WP_Hook ) {
			return 0;
		}

		$count = 0;
		foreach ( $hook->callbacks as $callbacks ) {
			foreach ( $callbacks as $callback ) {
				$function = $callback['function'] ?? null;
				if (
					is_array( $function )
					&& isset( $function[0], $function[1] )
					&& is_object( $function[0] )
					&& $function[0] instanceof $class_name
					&& $method_name === $function[1]
				) {
					++$count;
				}
			}
		}

		return $count;
	}
}
