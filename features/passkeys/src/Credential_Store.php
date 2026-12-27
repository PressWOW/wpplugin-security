<?php
/**
 * Storage for passkey user handles and credentials.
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

final class Credential_Store {

	private const HANDLE_BYTES = 64;

	private const GENERATION_ATTEMPTS = 5;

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

	public function get_or_create_user_handle( int $user_id ): string {
		if ( $user_id < 1 ) {
			throw new InvalidArgumentException( 'A passkey user requires a positive WordPress user ID.' );
		}

		$existing = $this->find_handle_by_user_id( $user_id );
		if ( null !== $existing ) {
			return $existing;
		}

		$created_at = gmdate( 'Y-m-d H:i:s', ( $this->now )() );
		for ( $attempt = 0; $attempt < self::GENERATION_ATTEMPTS; ++$attempt ) {
			$handle   = random_bytes( self::HANDLE_BYTES );
			$inserted = $this->database->insert(
				$this->users_table(),
				array(
					'user_id'     => $user_id,
					'user_handle' => $handle,
					'created_at'  => $created_at,
				),
				array( '%d', '%s', '%s' )
			);

			if ( false !== $inserted ) {
				return $handle;
			}

			$existing = $this->find_handle_by_user_id( $user_id );
			if ( null !== $existing ) {
				return $existing;
			}
		}

		throw new RuntimeException( 'Unable to allocate a unique passkey user handle.' );
	}

	public function find_handle_by_user_id( int $user_id ): ?string {
		if ( $user_id < 1 ) {
			return null;
		}

		$handle = $this->database->get_var(
			$this->database->prepare(
				"SELECT user_handle FROM {$this->users_table()} WHERE user_id = %d LIMIT 1",
				$user_id
			)
		);

		return is_string( $handle ) && self::HANDLE_BYTES === strlen( $handle ) ? $handle : null;
	}

	public function find_user_id_by_handle( string $handle ): ?int {
		if ( self::HANDLE_BYTES !== strlen( $handle ) ) {
			return null;
		}

		$user_id = $this->database->get_var(
			$this->database->prepare(
				"SELECT user_id FROM {$this->users_table()} WHERE user_handle = %s LIMIT 1",
				$handle
			)
		);

		return null === $user_id ? null : (int) $user_id;
	}

	public function add( Credential $credential ): Credential {
		$transports = array_values( array_unique( array_filter( $credential->transports, 'is_string' ) ) );
		$json       = wp_json_encode( $transports );
		if ( false === $json || strlen( $json ) > 255 ) {
			throw new InvalidArgumentException( 'Credential transports are invalid.' );
		}

		$inserted = $this->database->insert(
			$this->credentials_table(),
			array(
				'user_id'                  => $credential->user_id,
				'credential_id'            => $credential->credential_id,
				'credential_id_hash'       => $credential->lookup_hash(),
				'credential_source'        => $credential->credential_source,
				'signature_counter'        => $credential->signature_counter,
				'transports'               => $json,
				'authenticator_attachment' => $credential->authenticator_attachment,
				'backup_eligible'          => $credential->backup_eligible ? 1 : 0,
				'backup_state'             => $credential->backup_state ? 1 : 0,
				'aaguid'                   => $credential->aaguid,
				'label'                    => $credential->label,
				'created_at'               => self::format_utc( $credential->created_at ),
				'last_used_at'             => null === $credential->last_used_at ? null : self::format_utc( $credential->last_used_at ),
			),
			array( '%d', '%s', '%s', '%s', '%d', '%s', '%s', '%d', '%d', '%s', '%s', '%s', '%s' )
		);

		if ( false === $inserted ) {
			throw new RuntimeException( 'Unable to store the passkey credential.' );
		}

		$stored = $this->find_by_record_id( (int) $this->database->insert_id, $credential->user_id );
		if ( null === $stored ) {
			throw new RuntimeException( 'The stored passkey credential could not be loaded.' );
		}

		return $stored;
	}

	public function find_by_credential_id( string $credential_id ): ?Credential {
		if ( '' === $credential_id ) {
			return null;
		}

		$row = $this->database->get_row(
			$this->database->prepare(
				"SELECT * FROM {$this->credentials_table()} WHERE credential_id_hash = %s LIMIT 1",
				hash( 'sha256', $credential_id, true )
			)
		);

		if ( null === $row || ! hash_equals( (string) $row->credential_id, $credential_id ) ) {
			return null;
		}

		return $this->map_credential( $row );
	}

	public function find_by_record_id( int $record_id, int $user_id ): ?Credential {
		if ( $record_id < 1 || $user_id < 1 ) {
			return null;
		}

		$row = $this->database->get_row(
			$this->database->prepare(
				"SELECT * FROM {$this->credentials_table()} WHERE id = %d AND user_id = %d LIMIT 1",
				$record_id,
				$user_id
			)
		);

		return null === $row ? null : $this->map_credential( $row );
	}

	/**
	 * @return array<int, Credential>
	 */
	public function find_by_user( int $user_id ): array {
		if ( $user_id < 1 ) {
			return array();
		}

		$rows = $this->database->get_results(
			$this->database->prepare(
				"SELECT * FROM {$this->credentials_table()} WHERE user_id = %d ORDER BY id ASC",
				$user_id
			)
		);

		if ( ! is_array( $rows ) ) {
			return array();
		}

		return array_map( fn( object $row ): Credential => $this->map_credential( $row ), $rows );
	}

	public function rename_for_user( int $record_id, int $user_id, string $label ): ?bool {
		$label = sanitize_text_field( $label );
		if ( $record_id < 1 || $user_id < 1 || mb_strlen( $label ) > 100 ) {
			return null;
		}

		$updated = $this->database->update(
			$this->credentials_table(),
			array( 'label' => $label ),
			array(
				'id'      => $record_id,
				'user_id' => $user_id,
			),
			array( '%s' ),
			array( '%d', '%d' )
		);
		if ( false === $updated ) {
			return null;
		}
		if ( 1 === $updated ) {
			return true;
		}

		$existing = $this->find_by_record_id( $record_id, $user_id );
		return null !== $existing && hash_equals( $existing->label, $label ) ? false : null;
	}

	public function delete_for_user( int $record_id, int $user_id ): bool {
		if ( $record_id < 1 || $user_id < 1 ) {
			return false;
		}

		return 1 === $this->database->delete(
			$this->credentials_table(),
			array(
				'id'      => $record_id,
				'user_id' => $user_id,
			),
			array( '%d', '%d' )
		);
	}

	public function update_after_assertion(
		int $record_id,
		int $user_id,
		int $expected_counter,
		int $expected_counter_revision,
		int $new_counter,
		bool $backup_eligible,
		bool $backup_state,
		DateTimeImmutable $used_at,
	): bool {
		if (
			$record_id < 1
			|| $user_id < 1
			|| $expected_counter < 0
			|| $expected_counter_revision < 0
			|| $new_counter < 0
			|| ( $backup_state && ! $backup_eligible )
			|| ! self::accepts_counter( $expected_counter, $new_counter )
		) {
			return false;
		}

		$updated = $this->database->query(
			$this->database->prepare(
				"UPDATE {$this->credentials_table()}
				SET signature_counter = %d, counter_revision = counter_revision + 1,
					backup_state = %d, last_used_at = %s
				WHERE id = %d AND user_id = %d AND signature_counter = %d
					AND counter_revision = %d AND backup_eligible = %d",
				$new_counter,
				$backup_state ? 1 : 0,
				self::format_utc( $used_at ),
				$record_id,
				$user_id,
				$expected_counter,
				$expected_counter_revision,
				$backup_eligible ? 1 : 0
			)
		);

		return 1 === $updated;
	}

	public function delete_user_data( int $user_id ): void {
		if ( $user_id < 1 ) {
			return;
		}

		$this->database->delete( $this->credentials_table(), array( 'user_id' => $user_id ), array( '%d' ) );
		$this->database->delete( $this->users_table(), array( 'user_id' => $user_id ), array( '%d' ) );
	}

	private function users_table(): string {
		return $this->database->prefix . 'pwsec_passkey_users';
	}

	private function credentials_table(): string {
		return $this->database->prefix . 'pwsec_passkey_credentials';
	}

	private function map_credential( object $row ): Credential {
		$transports = json_decode( (string) $row->transports, true );
		$transports = is_array( $transports ) ? array_values( array_filter( $transports, 'is_string' ) ) : array();

		return new Credential(
			(int) $row->id,
			(int) $row->user_id,
			(string) $row->credential_id,
			(string) $row->credential_source,
			(int) $row->signature_counter,
			$transports,
			null === $row->authenticator_attachment ? null : (string) $row->authenticator_attachment,
			(bool) $row->backup_eligible,
			(bool) $row->backup_state,
			null === $row->aaguid ? null : (string) $row->aaguid,
			(string) $row->label,
			self::parse_utc( (string) $row->created_at ),
			null === $row->last_used_at ? null : self::parse_utc( (string) $row->last_used_at ),
			isset( $row->counter_revision ) ? (int) $row->counter_revision : 0
		);
	}

	private static function format_utc( DateTimeImmutable $date ): string {
		return $date->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' );
	}

	private static function parse_utc( string $value ): DateTimeImmutable {
		return new DateTimeImmutable( $value, new DateTimeZone( 'UTC' ) );
	}

	private static function accepts_counter( int $stored_counter, int $new_counter ): bool {
		if ( 0 === $stored_counter && 0 === $new_counter ) {
			return true;
		}

		return $new_counter > $stored_counter;
	}
}
