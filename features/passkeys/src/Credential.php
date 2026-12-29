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

	/** @param array<int, string> $transports */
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
			|| '' === $credential_id || strlen( $credential_id ) > self::MAX_CREDENTIAL_ID_BYTES
			|| '' === $credential_source || strlen( $credential_source ) > self::MAX_CREDENTIAL_SOURCE_BYTES
			|| $signature_counter < 0
			|| $counter_revision < 0
			|| ( $backup_state && ! $backup_eligible )
			|| ( null !== $aaguid && 16 !== strlen( $aaguid ) )
			|| ( null !== $authenticator_attachment && ! in_array( $authenticator_attachment, array( 'platform', 'cross-platform' ), true ) )
			|| mb_strlen( $label ) > 100
		) {
			throw new InvalidArgumentException( 'The passkey credential properties are invalid.' );
		}
	}

	public function lookup_hash(): string {
		return hash( 'sha256', $this->credential_id, true );
	}

	/** @param array<string, mixed> $changes Property overrides. */
	public function with( array $changes ): self {
		return new self(
			array_key_exists( 'id', $changes ) ? $changes['id'] : $this->id,
			$changes['user_id'] ?? $this->user_id,
			$changes['credential_id'] ?? $this->credential_id,
			$changes['credential_source'] ?? $this->credential_source,
			$changes['signature_counter'] ?? $this->signature_counter,
			$changes['transports'] ?? $this->transports,
			array_key_exists( 'authenticator_attachment', $changes ) ? $changes['authenticator_attachment'] : $this->authenticator_attachment,
			$changes['backup_eligible'] ?? $this->backup_eligible,
			$changes['backup_state'] ?? $this->backup_state,
			array_key_exists( 'aaguid', $changes ) ? $changes['aaguid'] : $this->aaguid,
			$changes['label'] ?? $this->label,
			$changes['created_at'] ?? $this->created_at,
			array_key_exists( 'last_used_at', $changes ) ? $changes['last_used_at'] : $this->last_used_at,
			$changes['counter_revision'] ?? $this->counter_revision
		);
	}
}
