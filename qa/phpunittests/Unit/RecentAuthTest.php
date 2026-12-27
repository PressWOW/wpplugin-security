<?php
/**
 * Recent-authentication unit tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Features\Passkeys\Passkey_Exception;
use PressWOW\Security\Features\Passkeys\Recent_Auth;

$GLOBALS['pwsec_test_current_user_id'] = 0;
$GLOBALS['pwsec_test_user_meta']       = array();

if ( ! function_exists( 'get_current_user_id' ) ) {
	function get_current_user_id(): int {
		return (int) ( $GLOBALS['pwsec_test_current_user_id'] ?? 0 );
	}
}

if ( ! function_exists( 'get_user_meta' ) ) {
	function get_user_meta( int $user_id, string $key = '', bool $single = false ): mixed {
		unset( $single );
		return $GLOBALS['pwsec_test_user_meta'][ $user_id ][ $key ] ?? '';
	}
}

if ( ! function_exists( 'update_user_meta' ) ) {
	function update_user_meta( int $user_id, string $key, mixed $value ): int|bool {
		$GLOBALS['pwsec_test_user_meta'][ $user_id ][ $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'wp_check_password' ) ) {
	function wp_check_password( string $password, string $hash, int|string $user_id = '' ): bool {
		unset( $user_id );
		return hash_equals( $hash, $password );
	}
}

final class RecentAuthTest extends TestCase {

	private int $user_id = 7;

	private int $previous_user_id = 0;

	private bool $created_wp_user = false;

	protected function setUp(): void {
		$GLOBALS['pwsec_test_user_meta'] = array();
		if ( function_exists( 'wp_set_current_user' ) && function_exists( 'wp_insert_user' ) ) {
			$this->previous_user_id = get_current_user_id();
			$user_id                = wp_insert_user(
				array(
					'user_login' => 'pwsec_unit_' . bin2hex( random_bytes( 4 ) ),
					'user_pass'  => 'correct-password',
					'user_email' => 'pwsec_unit_' . bin2hex( random_bytes( 4 ) ) . '@example.test',
				)
			);
			self::assertIsInt( $user_id );
			$this->user_id         = $user_id;
			$this->created_wp_user = true;
			wp_set_current_user( $this->user_id );
		} else {
			$this->user_id                        = 7;
			$GLOBALS['pwsec_test_current_user_id'] = 7;
		}
	}

	protected function tearDown(): void {
		$GLOBALS['pwsec_test_current_user_id'] = 0;
		$GLOBALS['pwsec_test_user_meta']       = array();
		if ( $this->created_wp_user && function_exists( 'delete_user_meta' ) ) {
			delete_user_meta( $this->user_id, Recent_Auth::META_KEY );
			if ( function_exists( 'wp_delete_user' ) ) {
				require_once ABSPATH . 'wp-admin/includes/user.php';
				wp_delete_user( $this->user_id );
			}
			wp_set_current_user( $this->previous_user_id );
		}
	}

	public function test_establishes_proof_within_600_seconds_and_expires_at_601(): void {
		$now     = 1_785_000_000;
		$session = 'wordpress-session-token';
		$auth    = new Recent_Auth(
			static function () use ( &$now ): int {
				return $now;
			},
			static fn(): string => $session
		);

		self::assertSame( hash( 'sha256', $session ), $auth->current_session_binding() );
		self::assertFalse( $auth->is_recent( $this->user_id ) );

		$auth->establish( $this->user_id );
		self::assertTrue( $auth->is_recent_for_session( $this->user_id, $session ) );

		$now += Recent_Auth::MAX_AGE_SECONDS;
		self::assertTrue( $auth->is_recent( $this->user_id ) );
		$auth->require_recent( $this->user_id );

		++$now;
		self::assertFalse( $auth->is_recent( $this->user_id ) );
		$this->expectException( Passkey_Exception::class );
		$auth->require_recent( $this->user_id );
	}

	public function test_isolates_sessions_and_rejects_missing_session_token(): void {
		$now     = 1_785_000_000;
		$session = 'session-one';
		$auth    = new Recent_Auth(
			static fn(): int => $now,
			static function () use ( &$session ): string {
				return $session;
			}
		);

		$auth->establish( $this->user_id );
		self::assertTrue( $auth->is_recent( $this->user_id ) );
		self::assertFalse( $auth->is_recent_for_session( $this->user_id, 'session-two' ) );

		$session = '';
		self::assertFalse( $auth->is_recent( $this->user_id ) );
		$this->expectException( Passkey_Exception::class );
		$auth->current_session_binding();
	}
}
