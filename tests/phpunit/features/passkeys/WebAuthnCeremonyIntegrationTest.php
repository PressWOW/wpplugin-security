<?php
/**
 * Real-crypto WebAuthn registration and assertion integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Exact plugin-owned test table identifiers.

use PressWOW\Security\Features\Passkeys\Ceremony_Store;
use PressWOW\Security\Features\Passkeys\Credential;
use PressWOW\Security\Features\Passkeys\Credential_Store;
use PressWOW\Security\Features\Passkeys\Passkey_Exception;
use PressWOW\Security\Features\Passkeys\Relying_Party_Policy;
use PressWOW\Security\Features\Passkeys\Schema;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;

require_once __DIR__ . '/WebAuthnTestAuthenticator.php';

final class WebAuthnCeremonyIntegrationTest extends WP_UnitTestCase {

	private int $now = 1_785_000_000;

	private Credential_Store $credentials;

	private Ceremony_Store $ceremonies;

	private WebAuthn_Service $webauthn;

	private WP_User $user;

	private string $session_binding;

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
		$this->credentials = new Credential_Store( $wpdb, $clock );
		$this->ceremonies  = new Ceremony_Store( $wpdb, $clock );
		$this->webauthn    = new WebAuthn_Service(
			Relying_Party_Policy::from_home_url( 'https://example.org', static fn( string $host ): string => $host ),
			$this->credentials,
			$this->ceremonies,
			$clock
		);

		$user_id = self::factory()->user->create( array( 'user_login' => 'webauthn-owner', 'display_name' => '' ) );
		$user    = get_userdata( $user_id );
		self::assertInstanceOf( WP_User::class, $user );
		$this->user            = $user;
		$this->session_binding = bin2hex( random_bytes( 32 ) );
		wp_set_current_user( $this->user->ID );
	}

	public function test_registration_and_usernameless_authentication_roundtrip_and_counter_cas(): void {
		$authenticator = new WebAuthnTestAuthenticator();
		$registered    = array();
		$listener      = static function ( int $user_id, int $record_id ) use ( &$registered ): void {
			$registered[] = array( $user_id, $record_id );
		};
		add_action( 'pwsec_passkey_registered', $listener, 10, 2 );
		try {
			$stored = $this->enroll( $authenticator, ' <b>MacBook</b> ' );
		} finally {
			remove_action( 'pwsec_passkey_registered', $listener, 10 );
		}

		self::assertSame( array( array( $this->user->ID, (int) $stored->id ) ), $registered );
		self::assertSame( 'MacBook', $stored->label );
		self::assertSame( 0, $stored->signature_counter );
		self::assertNull( $stored->last_used_at );

		$handle = $this->credentials->find_handle_by_user_id( $this->user->ID );
		self::assertNotNull( $handle );

		$this->now += 30;
		wp_set_current_user( 0 );
		$zero_auth = $this->authenticate( $authenticator, $handle, 0 );
		self::assertSame( $this->user->ID, $zero_auth['user']->ID );
		self::assertSame( 0, $zero_auth['credential']->signature_counter );
		self::assertNotNull( $zero_auth['credential']->last_used_at );

		$this->now += 30;
		self::assertSame( 5, $this->authenticate( $authenticator, $handle, 5 )['credential']->signature_counter );
		$this->now += 30;
		self::assertSame( 6, $this->authenticate( $authenticator, $handle, 6 )['credential']->signature_counter );

		$regressions  = array();
		$reg_listener = static function ( int $user_id ) use ( &$regressions ): void {
			$regressions[] = $user_id;
		};
		add_action( 'pwsec_passkey_counter_regression', $reg_listener, 10, 1 );
		try {
			$this->assert_passkey_failure( fn(): array => $this->authenticate( $authenticator, $handle, 4 ) );
		} finally {
			remove_action( 'pwsec_passkey_counter_regression', $reg_listener, 10 );
		}
		self::assertSame( array( $this->user->ID ), $regressions );
		self::assertSame( 6, $this->credentials->find_by_record_id( (int) $stored->id, $this->user->ID )?->signature_counter );
	}

	public function test_zero_counter_passkey_enforces_counter_revision_cas(): void {
		$authenticator = new WebAuthnTestAuthenticator();
		$stored        = $this->enroll( $authenticator, 'Synced Passkey' );
		$handle        = $this->credentials->find_handle_by_user_id( $this->user->ID );
		self::assertNotNull( $handle );

		$snapshot_a = $this->credentials->find_by_credential_id( $stored->credential_id );
		$snapshot_b = $this->credentials->find_by_credential_id( $stored->credential_id );
		self::assertNotNull( $snapshot_a );
		self::assertNotNull( $snapshot_b );

		$used_at = new DateTimeImmutable( '@' . $this->now, new DateTimeZone( 'UTC' ) );
		self::assertTrue( $this->credentials->update_after_assertion( (int) $snapshot_a->id, $snapshot_a->user_id, $snapshot_a->signature_counter, $snapshot_a->counter_revision, 0, $snapshot_a->backup_eligible, $snapshot_a->backup_state, $used_at ) );
		self::assertFalse( $this->credentials->update_after_assertion( (int) $snapshot_b->id, $snapshot_b->user_id, $snapshot_b->signature_counter, $snapshot_b->counter_revision, 0, $snapshot_b->backup_eligible, $snapshot_b->backup_state, $used_at ) );

		$reloaded = $this->credentials->find_by_credential_id( $stored->credential_id );
		self::assertSame( 0, $reloaded?->signature_counter );
		self::assertSame( 1, $reloaded?->counter_revision );

		wp_set_current_user( 0 );
		self::assertSame( 2, $this->authenticate( $authenticator, $handle, 0 )['credential']->counter_revision );
	}

	public function test_accepts_level_three_fields_and_clamps_timeout_filters(): void {
		$creation_filter = static fn(): int => 999999;
		$request_filter  = static fn(): string => 'invalid-type';
		add_filter( 'pwsec_passkey_creation_timeout', $creation_filter );
		add_filter( 'pwsec_passkey_request_timeout', $request_filter );
		try {
			$start = $this->webauthn->start_registration( $this->user, $this->session_binding, 'Key' );
			self::assertSame( 300000, $start['options']['timeout'] );
			self::assertSame( $this->user->user_login, $start['options']['user']['displayName'] );

			$authenticator                             = new WebAuthnTestAuthenticator();
			$payload                                   = $this->decode( $authenticator->registration( (string) wp_json_encode( $start['options'] ) ) );
			$payload['authenticatorAttachment']        = 'unexpected-extension-value';
			$payload['response']['publicKeyAlgorithm'] = -7;
			$payload['response']['publicKey']          = 'AQID';
			$payload['response']['authenticatorData']  = 'AQID';
			$payload['clientExtensionResults']         = array( 'credProps' => array( 'rk' => true ) );

			$stored = $this->webauthn->finish_registration( $this->user, $this->session_binding, $start['token'], $payload );
			self::assertNull( $stored->authenticator_attachment );
			self::assertSame( 120000, $this->webauthn->start_authentication( true, '' )['options']['timeout'] );
		} finally {
			remove_filter( 'pwsec_passkey_creation_timeout', $creation_filter );
			remove_filter( 'pwsec_passkey_request_timeout', $request_filter );
		}
	}

	public function test_rejects_duplicate_private_key_tampered_replay_backup_change_and_blocked_user(): void {
		$authenticator = new WebAuthnTestAuthenticator();
		$stored        = $this->enroll( $authenticator, 'Primary' );
		$handle        = $this->credentials->find_handle_by_user_id( $this->user->ID );
		self::assertNotNull( $handle );

		// Duplicate credential ID and private COSE key.
		$dup_start = $this->webauthn->start_registration( $this->user, $this->session_binding, 'Duplicate' );
		$this->assert_passkey_failure(
			fn(): Credential => $this->webauthn->finish_registration(
				$this->user,
				$this->session_binding,
				$dup_start['token'],
				$this->decode( $authenticator->registration( (string) wp_json_encode( $dup_start['options'] ), array( 'credential_id' => $stored->credential_id ) ) )
			)
		);

		$priv_start = $this->webauthn->start_registration( $this->user, $this->session_binding, 'Private' );
		$priv_auth  = new WebAuthnTestAuthenticator();
		$this->assert_passkey_failure(
			fn(): Credential => $this->webauthn->finish_registration(
				$this->user,
				$this->session_binding,
				$priv_start['token'],
				$this->decode( $priv_auth->registration( (string) wp_json_encode( $priv_start['options'] ), array( 'private_key' => random_bytes( 32 ) ) ) )
			)
		);

		// Cross-origin, tampered signature, bad origin/RP, missing UP/UV, wrong handle, backup eligibility mutation.
		foreach (
			array(
				array( 'cross_origin' => true ),
				array( 'cross_origin' => false, 'top_origin' => 'https://attacker.example' ),
				array( 'origin' => 'https://attacker.example' ),
				array( 'rp_id' => 'attacker.example' ),
				array( 'invalid_signature' => true ),
				array( 'flags' => 0x01 ),
				array( 'flags' => 0x04 ),
				array( 'flags' => 0x0d ),
				array( 'user_handle' => null ),
				array( 'user_handle' => random_bytes( 64 ) ),
				array( 'raw_id' => 'different-credential-id' ),
			) as $changes
		) {
			$start = $this->webauthn->start_authentication();
			$this->assert_passkey_failure(
				fn(): array => $this->webauthn->finish_authentication(
					$start['token'],
					$this->decode( $authenticator->assertion( (string) wp_json_encode( $start['options'] ), $handle, 1, $changes ) )
				)
			);
		}

		// Ceremony burned on first failure cannot be replayed even with a valid assertion.
		$burned = $this->webauthn->start_authentication();
		$valid  = $this->decode( $authenticator->assertion( (string) wp_json_encode( $burned['options'] ), $handle, 1 ) );
		$this->assert_passkey_failure( fn(): array => $this->webauthn->finish_authentication( $burned['token'], array( 'response' => array() ) ) );
		$this->assert_passkey_failure( fn(): array => $this->webauthn->finish_authentication( $burned['token'], $valid ) );

		// wp_authenticate_user filter rejection blocks login.
		$reject = static fn(): WP_Error => new WP_Error( 'blocked', 'Account disabled.' );
		add_filter( 'wp_authenticate_user', $reject );
		try {
			$this->assert_passkey_failure( fn(): array => $this->authenticate( $authenticator, $handle, 1 ) );
		} finally {
			remove_filter( 'wp_authenticate_user', $reject );
		}
	}

	private function enroll( WebAuthnTestAuthenticator $authenticator, string $label ): Credential {
		$start = $this->webauthn->start_registration( $this->user, $this->session_binding, $label );
		return $this->webauthn->finish_registration(
			$this->user,
			$this->session_binding,
			$start['token'],
			$this->decode( $authenticator->registration( (string) wp_json_encode( $start['options'] ) ) )
		);
	}

	/**
	 * @return array{user: WP_User, credential: Credential, remember: bool, redirect: string}
	 */
	private function authenticate( WebAuthnTestAuthenticator $authenticator, string $user_handle, int $counter ): array {
		$start = $this->webauthn->start_authentication();
		return $this->webauthn->finish_authentication(
			$start['token'],
			$this->decode( $authenticator->assertion( (string) wp_json_encode( $start['options'] ), $user_handle, $counter ) )
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function decode( string $json ): array {
		return json_decode( $json, true, 32, JSON_THROW_ON_ERROR );
	}

	private function assert_passkey_failure( callable $operation ): void {
		$caught = null;
		try {
			$operation();
		} catch ( Passkey_Exception $exception ) {
			$caught = $exception;
		}
		self::assertInstanceOf( Passkey_Exception::class, $caught );
	}
}
