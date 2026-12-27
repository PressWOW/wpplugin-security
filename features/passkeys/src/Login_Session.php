<?php
/**
 * WordPress session establishment after verified passkey authentication.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use RuntimeException;
use Throwable;
use WP_Session_Tokens;
use WP_User;

final class Login_Session {

	public function __construct( private Recent_Auth $recent_auth ) {}

	/**
	 * Establish the WordPress session cookie and recent-authentication proof for a verified passkey user.
	 *
	 * @param WP_User    $user       Verified WordPress user.
	 * @param Credential $credential Verified passkey credential.
	 * @param bool       $remember   Whether to issue a persistent authentication cookie.
	 * @param string     $redirect   Optional requested redirect destination.
	 * @return string Safe destination URL.
	 */
	public function sign_in(
		WP_User $user,
		Credential $credential,
		bool $remember,
		string $redirect,
	): string {
		if ( $user->ID < 1 || null === $credential->id ) {
			throw new RuntimeException( 'Passkey authentication failed.' );
		}

		$stored = get_userdata( $user->ID );
		if ( ! $stored instanceof WP_User || $stored->ID !== $user->ID ) {
			throw new RuntimeException( 'Passkey authentication failed.' );
		}

		$previous_user = wp_get_current_user();
		wp_set_current_user( $stored->ID );
		$session_token = '';
		$establish     = function (
			mixed $cookie,
			mixed $expire,
			mixed $expiration,
			mixed $user_id,
			mixed $scheme,
			mixed $token,
		) use (
			$stored,
			&$session_token
		): void {
			unset( $cookie, $expire, $expiration, $scheme );
			if ( ! is_scalar( $user_id ) || (int) $user_id !== $stored->ID || ! is_string( $token ) || '' === $token ) {
				throw new RuntimeException( 'Passkey authentication failed.' );
			}
			$session_token = $token;
			$this->recent_auth->establish_for_session( $stored->ID, $token );
		};

		add_action( 'set_auth_cookie', $establish, PHP_INT_MAX, 6 );
		try {
			wp_set_auth_cookie( $stored->ID, $remember );
			if ( '' === $session_token ) {
				throw new RuntimeException( 'Passkey authentication failed.' );
			}
		} catch ( Throwable $exception ) {
			if ( '' !== $session_token ) {
				WP_Session_Tokens::get_instance( $stored->ID )->destroy( $session_token );
			}
			wp_set_current_user( $previous_user->ID );
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Cause is chained internally and never output.
			throw new RuntimeException( 'Passkey authentication failed.', 0, $exception );
		} finally {
			remove_action( 'set_auth_cookie', $establish, PHP_INT_MAX );
		}

		do_action( 'wp_login', $stored->user_login, $stored );

		/**
		 * Fires after a user signs in with a passkey.
		 *
		 * @param int $user_id   WordPress user ID.
		 * @param int $record_id Passkey credential record ID.
		 */
		do_action(
			'pwsec_passkey_authenticated',
			$stored->ID,
			(int) $credential->id
		);

		$requested_redirect = trim( $redirect );
		if ( '' === $requested_redirect ) {
			return admin_url();
		}

		return wp_validate_redirect( $requested_redirect, admin_url() );
	}
}
