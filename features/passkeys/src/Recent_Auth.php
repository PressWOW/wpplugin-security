<?php
/**
 * Current-session recent-authentication proof storage.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use Closure;
use WP_User;

final class Recent_Auth {

	public const MAX_AGE_SECONDS = 600;

	public const META_KEY = '_pwsec_recent_authentication';

	/**
	 * @var Closure(): int
	 */
	private Closure $now;

	/**
	 * @var Closure(): string
	 */
	private Closure $session_token_provider;

	/**
	 * @param (Closure(): int)|null    $now                    Optional UTC timestamp provider.
	 * @param (Closure(): string)|null $session_token_provider Optional WordPress session token provider.
	 */
	public function __construct(
		?Closure $now = null,
		?Closure $session_token_provider = null,
	) {
		$this->now                    = $now ?? static fn(): int => time();
		$this->session_token_provider = $session_token_provider ?? static fn(): string => wp_get_session_token();
	}

	public function current_session_binding(): string {
		return hash( 'sha256', $this->current_session_token() );
	}

	public function confirm_password( WP_User $user, string $password ): void {
		if (
			$user->ID < 1
			|| get_current_user_id() !== $user->ID
			|| '' === $password
			|| strlen( $password ) > 4096
			|| ! wp_check_password( $password, (string) $user->user_pass, $user->ID )
		) {
			throw new Passkey_Exception( 'Authentication could not be confirmed.' );
		}

		$this->establish( $user->ID );
	}

	public function establish( int $user_id ): void {
		$this->establish_for_session( $user_id, $this->current_session_token() );
	}

	public function establish_for_session( int $user_id, string $session_token ): void {
		if ( $user_id < 1 || get_current_user_id() !== $user_id ) {
			throw new Passkey_Exception( 'Authentication could not be confirmed.' );
		}
		self::assert_session_token( $session_token );

		$now                  = ( $this->now )();
		$proofs               = $this->proofs( $user_id, $now );
		$proof_key            = hash( 'sha256', $session_token );
		$proofs[ $proof_key ] = $now;

		if ( false === update_user_meta( $user_id, self::META_KEY, $proofs ) ) {
			$stored = get_user_meta( $user_id, self::META_KEY, true );
			if ( ! is_array( $stored ) || (int) ( $stored[ $proof_key ] ?? 0 ) !== $now ) {
				throw new Passkey_Exception( 'Authentication could not be confirmed.' );
			}
		}
	}

	public function is_recent( int $user_id ): bool {
		$token = ( $this->session_token_provider )();
		if ( ! self::is_valid_session_token( $token ) ) {
			return false;
		}

		return $this->is_recent_for_session( $user_id, $token );
	}

	public function is_recent_for_session( int $user_id, string $session_token ): bool {
		if ( $user_id < 1 || get_current_user_id() !== $user_id || ! self::is_valid_session_token( $session_token ) ) {
			return false;
		}

		$proof_key = hash( 'sha256', $session_token );
		$proofs    = $this->proofs( $user_id, ( $this->now )() );
		return isset( $proofs[ $proof_key ] );
	}

	public function require_recent( int $user_id ): void {
		if ( ! $this->is_recent( $user_id ) ) {
			throw new Passkey_Exception( 'Recent authentication is required.' );
		}
	}

	/**
	 * @return array<string, int>
	 */
	private function proofs( int $user_id, int $now ): array {
		$stored = get_user_meta( $user_id, self::META_KEY, true );
		if ( ! is_array( $stored ) ) {
			return array();
		}

		$proofs = array();
		foreach ( $stored as $session_hash => $authenticated_at ) {
			if (
				is_string( $session_hash )
				&& 64 === strlen( $session_hash )
				&& ctype_xdigit( $session_hash )
				&& is_numeric( $authenticated_at )
				&& $now - (int) $authenticated_at >= 0
				&& $now - (int) $authenticated_at <= self::MAX_AGE_SECONDS
			) {
				$proofs[ strtolower( $session_hash ) ] = (int) $authenticated_at;
			}
		}

		return $proofs;
	}

	private function current_session_token(): string {
		$token = ( $this->session_token_provider )();
		self::assert_session_token( $token );

		return $token;
	}

	private static function is_valid_session_token( mixed $token ): bool {
		return is_string( $token ) && '' !== $token && strlen( $token ) <= 4096;
	}

	private static function assert_session_token( mixed $token ): void {
		if ( ! self::is_valid_session_token( $token ) ) {
			throw new Passkey_Exception( 'Authentication could not be confirmed.' );
		}
	}
}
