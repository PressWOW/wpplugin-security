<?php
/**
 * Atomic single-use WebAuthn ceremony storage.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use RuntimeException;
use wpdb;

final class Ceremony_Store {

	public const LIFETIME_SECONDS = 300;

	private const MAX_OPTIONS_BYTES = 65536;

	private const MAX_CONTEXT_BYTES = 4096;

	/**
	 * @var Closure(): int
	 */
	private Closure $now;

	/**
	 * @param wpdb                  $database WordPress database connection.
	 * @param (Closure(): int)|null $now      Optional UTC timestamp provider.
	 */
	public function __construct(
		private wpdb $database,
		?Closure $now = null,
	) {
		$this->now = $now ?? static fn(): int => time();
	}

	public function create(
		string $purpose,
		?int $user_id,
		?string $session_binding,
		string $relying_party_id,
		string $origin,
		string $options_json,
		string $context_json = '{}',
	): string {
		if (
			! preg_match( '/^[a-z][a-z0-9_-]{0,31}$/D', $purpose )
			|| ( null !== $user_id && $user_id < 1 )
			|| ( null !== $session_binding && '' === $session_binding )
			|| '' === $relying_party_id
			|| strlen( $relying_party_id ) > 253
			|| '' === $origin
			|| strlen( $origin ) > 512
			|| '' === $options_json
			|| strlen( $options_json ) > self::MAX_OPTIONS_BYTES
			|| strlen( $context_json ) > self::MAX_CONTEXT_BYTES
		) {
			throw new InvalidArgumentException( 'The passkey ceremony parameters are invalid.' );
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- WebAuthn tokens use RFC 4648 base64url.
		$token        = rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
		$now          = ( $this->now )();
		$session_hash = null === $session_binding ? null : hash( 'sha256', $session_binding, true );

		$inserted = $this->database->insert(
			$this->table_name(),
			array(
				'token_hash'       => hash( 'sha256', $token, true ),
				'purpose'          => $purpose,
				'user_id'          => $user_id,
				'session_hash'     => $session_hash,
				'relying_party_id' => $relying_party_id,
				'origin'           => $origin,
				'options'          => $options_json,
				'context'          => $context_json,
				'created_at'       => gmdate( 'Y-m-d H:i:s', $now ),
				'expires_at'       => gmdate( 'Y-m-d H:i:s', $now + self::LIFETIME_SECONDS ),
			),
			array( '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);

		if ( false === $inserted ) {
			throw new RuntimeException( 'Unable to persist a passkey ceremony.' );
		}

		return $token;
	}

	/**
	 * Atomically consume a ceremony token and return its stored record when valid.
	 *
	 * @return array{
	 *     purpose: string,
	 *     user_id: ?int,
	 *     relying_party_id: string,
	 *     origin: string,
	 *     options: string,
	 *     context: string,
	 *     created_at: DateTimeImmutable,
	 *     expires_at: DateTimeImmutable
	 * }|null
	 */
	public function consume(
		string $token,
		string $purpose,
		?int $user_id,
		?string $session_binding,
	): ?array {
		if (
			'' === $token
			|| strlen( $token ) > 128
			|| ! preg_match( '/^[A-Za-z0-9_-]+$/D', $token )
			|| ( null !== $session_binding && '' === $session_binding )
		) {
			return null;
		}

		$token_hash = hash( 'sha256', $token, true );
		$now_ts     = ( $this->now )();
		$updated    = $this->database->query(
			$this->database->prepare(
				"UPDATE {$this->table_name()}
				SET consumed_at = %s
				WHERE token_hash = %s AND consumed_at IS NULL",
				gmdate( 'Y-m-d H:i:s', $now_ts ),
				$token_hash
			)
		);

		if ( 1 !== $updated ) {
			return null;
		}

		$row = $this->database->get_row(
			$this->database->prepare(
				"SELECT purpose, user_id, session_hash, relying_party_id, origin, options, context, created_at, expires_at
				FROM {$this->table_name()} WHERE token_hash = %s LIMIT 1",
				$token_hash
			)
		);

		if (
			null === $row
			|| (string) $row->purpose !== $purpose
			|| ( null === $row->user_id ? null : (int) $row->user_id ) !== $user_id
		) {
			return null;
		}

		if ( null === $session_binding ) {
			if ( null !== $row->session_hash ) {
				return null;
			}
		} elseif (
			! is_string( $row->session_hash )
			|| '' === $row->session_hash
			|| ! hash_equals( $row->session_hash, hash( 'sha256', $session_binding, true ) )
		) {
			return null;
		}

		$expires_at = self::parse_utc( (string) $row->expires_at );
		$now        = new DateTimeImmutable( '@' . $now_ts, new DateTimeZone( 'UTC' ) );
		if ( $expires_at <= $now ) {
			return null;
		}

		return array(
			'purpose'          => (string) $row->purpose,
			'user_id'          => null === $row->user_id ? null : (int) $row->user_id,
			'relying_party_id' => (string) $row->relying_party_id,
			'origin'           => (string) $row->origin,
			'options'          => (string) $row->options,
			'context'          => (string) $row->context,
			'created_at'       => self::parse_utc( (string) $row->created_at ),
			'expires_at'       => $expires_at,
		);
	}

	public function cancel_pending(): int {
		$updated = $this->database->query(
			$this->database->prepare(
				"UPDATE {$this->table_name()} SET consumed_at = %s WHERE consumed_at IS NULL",
				gmdate( 'Y-m-d H:i:s', ( $this->now )() )
			)
		);

		return is_int( $updated ) ? $updated : 0;
	}

	public function delete_for_user( int $user_id ): void {
		if ( $user_id < 1 ) {
			return;
		}

		$this->database->delete( $this->table_name(), array( 'user_id' => $user_id ), array( '%d' ) );
	}

	public function delete_expired( int $limit = 500 ): int {
		$limit   = max( 1, $limit );
		$deleted = $this->database->query(
			$this->database->prepare(
				"DELETE FROM {$this->table_name()} WHERE expires_at < %s ORDER BY expires_at ASC LIMIT %d",
				gmdate( 'Y-m-d H:i:s', ( $this->now )() ),
				$limit
			)
		);

		return is_int( $deleted ) ? $deleted : 0;
	}

	private function table_name(): string {
		return $this->database->prefix . 'pwsec_passkey_ceremonies';
	}

	private static function parse_utc( string $value ): DateTimeImmutable {
		return new DateTimeImmutable( $value, new DateTimeZone( 'UTC' ) );
	}
}
