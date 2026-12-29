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

	private static ?DateTimeZone $utc = null;

	/** @var Closure(): int */
	private readonly Closure $now;

	/** @param (Closure(): int)|null $now Optional UTC timestamp provider. */
	public function __construct( private readonly wpdb $database, ?Closure $now = null ) {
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
			$handle = random_bytes( self::HANDLE_BYTES );
			if ( false !== $this->database->insert(
				$this->table( 'users' ),
				array(
					'user_id'     => $user_id,
					'user_handle' => $handle,
					'created_at'  => $created_at,
				),
				array( '%d', '%s', '%s' )
			) ) {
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
			$this->database->prepare( "SELECT user_handle FROM {$this->table( 'users' )} WHERE user_id = %d LIMIT 1", $user_id )
		);
		return is_string( $handle ) && self::HANDLE_BYTES === strlen( $handle ) ? $handle : null;
	}

	public function add( Credential $credential ): Credential {
		$transports = array_values( array_unique( array_filter( $credential->transports, 'is_string' ) ) );
		$json       = wp_json_encode( $transports );
		if ( false === $json || strlen( $json ) > 255 ) {
			throw new InvalidArgumentException( 'Credential transports are invalid.' );
		}

		$inserted = $this->database->insert(
			$this->table( 'credentials' ),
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

		if ( false === $inserted || (int) $this->database->insert_id < 1 ) {
			throw new RuntimeException( 'Unable to store the passkey credential.' );
		}

		return $credential->with(
			array(
				'id'         => (int) $this->database->insert_id,
				'transports' => $transports,
			)
		);
	}

	public function find_by_credential_id( string $credential_id ): ?Credential {
		if ( '' === $credential_id ) {
			return null;
		}

		$row = $this->database->get_row(
			$this->database->prepare( "SELECT * FROM {$this->table( 'credentials' )} WHERE credential_id_hash = %s LIMIT 1", hash( 'sha256', $credential_id, true ) )
		);
		return null !== $row && hash_equals( (string) $row->credential_id, $credential_id ) ? $this->map_credential( $row ) : null;
	}

	public function find_by_record_id( int $record_id, int $user_id ): ?Credential {
		if ( $record_id < 1 || $user_id < 1 ) {
			return null;
		}

		$row = $this->database->get_row(
			$this->database->prepare( "SELECT * FROM {$this->table( 'credentials' )} WHERE id = %d AND user_id = %d LIMIT 1", $record_id, $user_id )
		);
		return null === $row ? null : $this->map_credential( $row );
	}

	/** @return array<int, Credential> */
	public function find_by_user( int $user_id ): array {
		if ( $user_id < 1 ) {
			return array();
		}

		$rows = $this->database->get_results(
			$this->database->prepare( "SELECT * FROM {$this->table( 'credentials' )} WHERE user_id = %d ORDER BY id ASC", $user_id )
		);
		return is_array( $rows ) ? array_map( $this->map_credential( ... ), $rows ) : array();
	}

	public function rename_for_user( int $record_id, int $user_id, string $label ): ?bool {
		$label = sanitize_text_field( $label );
		if ( $record_id < 1 || $user_id < 1 || mb_strlen( $label ) > 100 ) {
			return null;
		}

		$updated = $this->database->update(
			$this->table( 'credentials' ),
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
		return $record_id > 0 && $user_id > 0
		&& 1 === $this->database->delete(
			$this->table( 'credentials' ),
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
		$counter_ok = ( 0 === $expected_counter && 0 === $new_counter ) || $new_counter > $expected_counter;
		if (
			$record_id < 1 || $user_id < 1 || $expected_counter < 0 || $expected_counter_revision < 0 || $new_counter < 0
			|| ( $backup_state && ! $backup_eligible ) || ! $counter_ok
		) {
			return false;
		}

		return 1 === $this->database->query(
			$this->database->prepare(
				"UPDATE {$this->table( 'credentials' )}
				SET signature_counter = %d, counter_revision = counter_revision + 1, backup_state = %d, last_used_at = %s
				WHERE id = %d AND user_id = %d AND signature_counter = %d AND counter_revision = %d AND backup_eligible = %d",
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
	}

	public function delete_user_data( int $user_id ): void {
		if ( $user_id < 1 ) {
			return;
		}
		$this->database->delete( $this->table( 'credentials' ), array( 'user_id' => $user_id ), array( '%d' ) );
		$this->database->delete( $this->table( 'users' ), array( 'user_id' => $user_id ), array( '%d' ) );
	}

	private function table( string $suffix ): string {
		return $this->database->prefix . 'pwsec_passkey_' . $suffix;
	}

	private function map_credential( object $row ): Credential {
		$transports = json_decode( (string) $row->transports, true );
		$transports = is_array( $transports ) ? array_values( array_filter( $transports, 'is_string' ) ) : array();
		$utc        = self::utc();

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
			new DateTimeImmutable( (string) $row->created_at, $utc ),
			null === $row->last_used_at ? null : new DateTimeImmutable( (string) $row->last_used_at, $utc ),
			isset( $row->counter_revision ) ? (int) $row->counter_revision : 0
		);
	}

	private static function format_utc( DateTimeImmutable $date ): string {
		return $date->setTimezone( self::utc() )->format( 'Y-m-d H:i:s' );
	}

	private static function utc(): DateTimeZone {
		return self::$utc ??= new DateTimeZone( 'UTC' );
	}
}
