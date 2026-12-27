<?php
/**
 * Single-statement atomic rate limiter for passkey endpoints.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Throwable;
use wpdb;

final class Rate_Limiter {

	public const AUTHENTICATION_START = 'auth_start';

	public const AUTHENTICATION_FINISH = 'auth_finish';

	public const WINDOW_SECONDS = 300;

	public const LIMITS = array(
		self::AUTHENTICATION_START  => array( 20, 300 ),
		self::AUTHENTICATION_FINISH => array( 10, 150 ),
	);

	/**
	 * @var Closure(): int
	 */
	private Closure $now;

	/**
	 * @var array<string, mixed>|null
	 */
	private ?array $server;

	/**
	 * @param wpdb                       $database WordPress database connection.
	 * @param (Closure(): int)|null      $now      Optional UTC timestamp provider.
	 * @param array<string, mixed>|null  $server   Optional server variables override for testing.
	 */
	public function __construct(
		private wpdb $database,
		?Closure $now = null,
		?array $server = null,
	) {
		$this->now    = $now ?? static fn(): int => time();
		$this->server = $server;
	}

	public function client_address(): string {
		$server  = $this->server ?? $_SERVER;
		$default = self::normalize_ip( $server['REMOTE_ADDR'] ?? null ) ?? 'unavailable';

		/**
		 * Filters the client address after an installation has established a trusted proxy policy.
		 *
		 * Forwarding headers are intentionally ignored by default. The filtered value must be a valid
		 * IPv4 or IPv6 address; invalid values fall back to validated REMOTE_ADDR or "unavailable".
		 *
		 * @param string               $default Validated REMOTE_ADDR or "unavailable".
		 * @param array<string, mixed> $server  Original server variables.
		 */
		$filtered = apply_filters( 'pwsec_client_address', $default, $server );

		return self::normalize_ip( $filtered ) ?? $default;
	}

	public function network_key( string $bucket ): string {
		$this->assert_bucket( $bucket );

		return $bucket . ':net:' . hash_hmac( 'sha256', $this->client_address(), wp_salt( 'auth' ) );
	}

	public function site_key( string $bucket ): string {
		$this->assert_bucket( $bucket );

		return $bucket . ':site:global';
	}

	/**
	 * Consume one attempt for the given rate-limit bucket, failing closed on storage errors.
	 *
	 * @return array{allowed:bool, retry_after:int}
	 */
	public function consume( string $bucket ): array {
		$this->assert_bucket( $bucket );

		$now_ts             = ( $this->now )();
		list( $net, $site ) = self::LIMITS[ $bucket ];

		try {
			$network = $this->increment_bucket( $this->network_key( $bucket ), $net, $now_ts );
			if ( ! $network['allowed'] ) {
				return $network;
			}

			return $this->increment_bucket( $this->site_key( $bucket ), $site, $now_ts );
		} catch ( Throwable ) {
			return array(
				'allowed'     => false,
				'retry_after' => self::WINDOW_SECONDS,
			);
		}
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

	/**
	 * @return array{allowed:bool, retry_after:int}
	 */
	private function increment_bucket( string $bucket_key, int $limit, int $now_ts ): array {
		$now_sql     = gmdate( 'Y-m-d H:i:s', $now_ts );
		$expires_sql = gmdate( 'Y-m-d H:i:s', $now_ts + self::WINDOW_SECONDS );
		$table       = $this->table_name();

		// Assign `attempts` before `expires_at` so MySQL evaluates both checks against the prior `expires_at`.
		$upserted = $this->database->query(
			$this->database->prepare(
				"INSERT INTO {$table} (bucket_key, attempts, expires_at)
				VALUES (%s, 1, %s)
				ON DUPLICATE KEY UPDATE
					attempts = IF(expires_at <= %s, 1, LEAST(attempts + 1, 1000000)),
					expires_at = IF(expires_at <= %s, %s, expires_at)",
				$bucket_key,
				$expires_sql,
				$now_sql,
				$now_sql,
				$expires_sql
			)
		);
		if ( false === $upserted ) {
			return array(
				'allowed'     => false,
				'retry_after' => self::WINDOW_SECONDS,
			);
		}

		$row = $this->database->get_row(
			$this->database->prepare(
				"SELECT attempts, expires_at FROM {$table} WHERE bucket_key = %s LIMIT 1",
				$bucket_key
			)
		);
		if ( null === $row || ! isset( $row->attempts, $row->expires_at ) ) {
			return array(
				'allowed'     => false,
				'retry_after' => self::WINDOW_SECONDS,
			);
		}

		$attempts = (int) $row->attempts;
		if ( $attempts <= $limit ) {
			return array(
				'allowed'     => true,
				'retry_after' => 0,
			);
		}

		$expires_at = ( new DateTimeImmutable( (string) $row->expires_at, new DateTimeZone( 'UTC' ) ) )->getTimestamp();
		return array(
			'allowed'     => false,
			'retry_after' => max( 1, $expires_at - $now_ts ),
		);
	}

	private function assert_bucket( string $bucket ): void {
		if ( ! isset( self::LIMITS[ $bucket ] ) ) {
			throw new InvalidArgumentException( 'The rate-limit bucket is invalid.' );
		}
	}

	private function table_name(): string {
		return $this->database->prefix . 'pwsec_passkey_rate_limits';
	}

	private static function normalize_ip( mixed $address ): ?string {
		if ( ! is_string( $address ) || '' === $address || false === filter_var( $address, FILTER_VALIDATE_IP ) ) {
			return null;
		}

		$binary = inet_pton( $address );
		if ( false === $binary ) {
			return null;
		}

		$normalized = inet_ntop( $binary );
		return false === $normalized ? null : $normalized;
	}
}
