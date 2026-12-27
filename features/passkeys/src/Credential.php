<?php
/**
 * Stored passkey credential value object.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use DateTimeImmutable;
use InvalidArgumentException;

final readonly class Credential {

	private const MAX_CREDENTIAL_ID_BYTES = 65536;

	private const MAX_CREDENTIAL_SOURCE_BYTES = 1048576;

	/**
	 * @param array<int, string> $transports
	 */
	public function __construct(
		public ?int $id,
		public int $user_id,
		public string $credential_id,
		public string $credential_source,
		public int $signature_counter,
		public array $transports,
		public ?string $authenticator_attachment,
		public bool $backup_eligible,
		public bool $backup_state,
		public ?string $aaguid,
		public string $label,
		public DateTimeImmutable $created_at,
		public ?DateTimeImmutable $last_used_at = null,
		public int $counter_revision = 0,
	) {
		if (
			$user_id < 1
			|| '' === $credential_id
			|| strlen( $credential_id ) > self::MAX_CREDENTIAL_ID_BYTES
			|| '' === $credential_source
			|| strlen( $credential_source ) > self::MAX_CREDENTIAL_SOURCE_BYTES
		) {
			throw new InvalidArgumentException( 'A credential requires an owner, identifier, and source.' );
		}

		if ( $signature_counter < 0 ) {
			throw new InvalidArgumentException( 'A credential counter cannot be negative.' );
		}

		if ( $counter_revision < 0 ) {
			throw new InvalidArgumentException( 'A credential counter revision cannot be negative.' );
		}

		if ( $backup_state && ! $backup_eligible ) {
			throw new InvalidArgumentException( 'Backup state requires backup eligibility.' );
		}

		if ( null !== $aaguid && 16 !== strlen( $aaguid ) ) {
			throw new InvalidArgumentException( 'An AAGUID must contain exactly 16 bytes.' );
		}

		if (
			null !== $authenticator_attachment
			&& ! in_array( $authenticator_attachment, array( 'platform', 'cross-platform' ), true )
		) {
			throw new InvalidArgumentException( 'The authenticator attachment is invalid.' );
		}

		if ( mb_strlen( $label ) > 100 ) {
			throw new InvalidArgumentException( 'A passkey label cannot exceed 100 characters.' );
		}
	}

	public function lookup_hash(): string {
		return hash( 'sha256', $this->credential_id, true );
	}
}
