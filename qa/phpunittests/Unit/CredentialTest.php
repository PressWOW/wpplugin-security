<?php
/**
 * Passkey credential value unit tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Features\Passkeys\Credential;

final class CredentialTest extends TestCase {

	public function test_stores_values_and_computes_sha256_lookup_hash(): void {
		$credential = $this->credential();

		self::assertSame(
			hash( 'sha256', 'credential-id', true ),
			$credential->lookup_hash()
		);
	}

	public function test_rejects_invalid_user_id_or_empty_credential_fields(): void {
		$this->expectException( InvalidArgumentException::class );
		new Credential(
			null,
			0,
			'credential-id',
			'serialized-source',
			0,
			array(),
			null,
			false,
			false,
			null,
			'Passkey',
			new DateTimeImmutable( '2026-07-25 12:00:00 UTC' )
		);
	}

	public function test_rejects_oversized_credential_identifiers(): void {
		$this->expectException( InvalidArgumentException::class );
		new Credential(
			null,
			1,
			str_repeat( 'a', 65537 ),
			'source',
			0,
			array(),
			null,
			false,
			false,
			null,
			'Passkey',
			new DateTimeImmutable( '2026-07-25 12:00:00 UTC' )
		);
	}

	public function test_rejects_negative_signature_counter(): void {
		$this->expectException( InvalidArgumentException::class );
		$this->credential( signature_counter: -1 );
	}

	public function test_rejects_backup_state_without_backup_eligibility(): void {
		$this->expectException( InvalidArgumentException::class );
		$this->credential( backup_eligible: false, backup_state: true );
	}

	public function test_rejects_invalid_aaguid_length(): void {
		$this->expectException( InvalidArgumentException::class );
		$this->credential( aaguid: 'short' );
	}

	public function test_rejects_invalid_authenticator_attachment(): void {
		$this->expectException( InvalidArgumentException::class );
		$this->credential( authenticator_attachment: 'roaming' );
	}

	public function test_rejects_labels_over_100_characters(): void {
		$this->expectException( InvalidArgumentException::class );
		$this->credential( label: str_repeat( 'é', 101 ) );
	}

	public function test_stores_and_validates_counter_revision(): void {
		$default = $this->credential();
		self::assertSame( 0, $default->counter_revision );

		$custom = $this->credential( counter_revision: 3 );
		self::assertSame( 3, $custom->counter_revision );

		$this->expectException( InvalidArgumentException::class );
		$this->credential( counter_revision: -1 );
	}

	private function credential(
		int $signature_counter = 0,
		bool $backup_eligible = true,
		bool $backup_state = false,
		?string $aaguid = null,
		?string $authenticator_attachment = 'platform',
		string $label = 'Passkey',
		int $counter_revision = 0,
	): Credential {
		return new Credential(
			null,
			1,
			'credential-id',
			'serialized-source',
			$signature_counter,
			array( 'internal' ),
			$authenticator_attachment,
			$backup_eligible,
			$backup_state,
			$aaguid ?? random_bytes( 16 ),
			$label,
			new DateTimeImmutable( '2026-07-25 12:00:00 UTC' ),
			null,
			$counter_revision
		);
	}
}
