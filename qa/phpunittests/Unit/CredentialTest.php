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

	public function test_stores_values_counter_revision_and_sha256_lookup_hash(): void {
		$default = $this->make();
		self::assertSame( hash( 'sha256', 'credential-id', true ), $default->lookup_hash() );
		self::assertSame( 0, $default->counter_revision );
		self::assertSame( 3, $this->make( array( 'counter_revision' => 3 ) )->counter_revision );
	}

	/**
	 * @dataProvider invalid_credentials
	 *
	 * @param array<string, mixed> $overrides
	 */
	public function test_rejects_invalid_credential_values( array $overrides ): void {
		$this->expectException( InvalidArgumentException::class );
		$this->make( $overrides );
	}

	/**
	 * @return array<string, array{array<string, mixed>}>
	 */
	public function invalid_credentials(): array {
		return array(
			'non-positive user id'        => array( array( 'user_id' => 0 ) ),
			'empty credential id'         => array( array( 'credential_id' => '' ) ),
			'empty credential source'     => array( array( 'credential_source' => '' ) ),
			'oversized credential id'     => array( array( 'credential_id' => str_repeat( 'a', 65537 ) ) ),
			'negative signature counter'  => array( array( 'signature_counter' => -1 ) ),
			'backed up without eligible'  => array( array( 'backup_eligible' => false, 'backup_state' => true ) ),
			'invalid aaguid length'       => array( array( 'aaguid' => 'short' ) ),
			'invalid attachment'          => array( array( 'authenticator_attachment' => 'roaming' ) ),
			'label over 100 multibyte'    => array( array( 'label' => str_repeat( 'é', 101 ) ) ),
			'negative counter revision'   => array( array( 'counter_revision' => -1 ) ),
		);
	}

	/**
	 * @param array<string, mixed> $overrides
	 */
	private function make( array $overrides = array() ): Credential {
		return new Credential(
			null,
			$overrides['user_id'] ?? 1,
			$overrides['credential_id'] ?? 'credential-id',
			$overrides['credential_source'] ?? 'serialized-source',
			$overrides['signature_counter'] ?? 0,
			array( 'internal' ),
			array_key_exists( 'authenticator_attachment', $overrides ) ? $overrides['authenticator_attachment'] : 'platform',
			$overrides['backup_eligible'] ?? true,
			$overrides['backup_state'] ?? false,
			array_key_exists( 'aaguid', $overrides ) ? $overrides['aaguid'] : random_bytes( 16 ),
			$overrides['label'] ?? 'Passkey',
			new DateTimeImmutable( '2026-07-25 12:00:00 UTC' ),
			null,
			$overrides['counter_revision'] ?? 0
		);
	}
}
