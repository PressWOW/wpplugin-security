<?php
/**
 * WebAuthn JSON payload validation unit tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Features\Passkeys\Passkey_Exception;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;

final class WebAuthnPayloadTest extends TestCase {

	public function test_only_attestation_object_may_exceed_general_scalar_limit(): void {
		$data = $this->response(
			'registration',
			array( 'response.attestationObject' => str_repeat( 'a', 5000 ) )
		);

		$validated = WebAuthn_Service::parse_finish_json(
			$this->json( $data ),
			WebAuthn_Service::PURPOSE_REGISTRATION
		);
		self::assertSame( 5000, strlen( $validated['response']['attestationObject'] ) );
	}

	public function test_accepts_harmless_webauthn_level_three_and_extension_fields(): void {
		$data = $this->response(
			'registration',
			array(
				'response.transports'         => array( 'internal', 'hybrid' ),
				'response.publicKeyAlgorithm' => -7,
				'response.publicKey'          => 'public-key',
				'response.authenticatorData'  => 'authenticator-data',
			)
		);
		$data['unexpectedExtensionMeta'] = 'kept-without-breaking-validation';

		$validated = WebAuthn_Service::parse_finish_json(
			$this->json( $data ),
			WebAuthn_Service::PURPOSE_REGISTRATION
		);
		self::assertSame( -7, $validated['response']['publicKeyAlgorithm'] );
	}

	/**
	 * @dataProvider bounded_fields
	 */
	public function test_general_scalar_fields_accept_4096_bytes_and_reject_4097_bytes(
		string $purpose,
		string $path,
	): void {
		$valid = $this->response( $purpose, array( $path => str_repeat( 'x', 4096 ) ) );
		$parsed = WebAuthn_Service::parse_finish_json( $this->json( $valid ), $purpose );
		self::assertSame( 4096, strlen( $this->value_at( $parsed, $path ) ) );

		$oversized = $this->response( $purpose, array( $path => str_repeat( 'x', 4097 ) ) );
		$this->expectException( Passkey_Exception::class );
		WebAuthn_Service::parse_finish_json( $this->json( $oversized ), $purpose );
	}

	/**
	 * @return array<string, array{string, string}>
	 */
	public function bounded_fields(): array {
		return array(
			'credential id'      => array( 'authentication', 'id' ),
			'raw credential id'  => array( 'authentication', 'rawId' ),
			'client data'        => array( 'authentication', 'response.clientDataJSON' ),
			'authenticator data' => array( 'authentication', 'response.authenticatorData' ),
			'signature'          => array( 'authentication', 'response.signature' ),
			'user handle'        => array( 'authentication', 'response.userHandle' ),
			'registration key'   => array( 'registration', 'response.publicKey' ),
		);
	}

	public function test_rejects_oversized_finish_body_and_invalid_type(): void {
		try {
			WebAuthn_Service::parse_finish_json( str_repeat( 'x', 65537 ), 'authentication' );
			self::fail( 'Expected oversized JSON to fail.' );
		} catch ( Passkey_Exception ) {
			self::assertTrue( true );
		}

		$bad_type         = $this->response( 'authentication' );
		$bad_type['type'] = 'other';
		$this->expectException( Passkey_Exception::class );
		WebAuthn_Service::parse_finish_json( $this->json( $bad_type ), 'authentication' );
	}

	/**
	 * @dataProvider invalid_client_extension_shapes
	 */
	public function test_client_extension_results_requires_json_objects_and_rejects_lists_or_scalars( mixed $extensions ): void {
		$valid                           = $this->response( 'authentication' );
		$valid['clientExtensionResults'] = (object) array( 'credProps' => (object) array( 'rk' => true ) );
		$parsed                          = WebAuthn_Service::parse_finish_json( $this->json( $valid ), 'authentication' );
		self::assertIsArray( $parsed['clientExtensionResults'] );

		$invalid                           = $this->response( 'authentication' );
		$invalid['clientExtensionResults'] = $extensions;
		$this->expectException( Passkey_Exception::class );
		WebAuthn_Service::parse_finish_json( $this->json( $invalid ), 'authentication' );
	}

	/**
	 * @return array<string, array{mixed}>
	 */
	public function invalid_client_extension_shapes(): array {
		return array(
			'empty list' => array( array() ),
			'list'       => array( array( 'appid' ) ),
			'string'     => array( 'appid' ),
			'number'     => array( 1 ),
			'boolean'    => array( true ),
			'null'       => array( null ),
		);
	}

	/**
	 * @param array<string, mixed> $changes
	 * @return array<string, mixed>
	 */
	private function response( string $purpose, array $changes = array() ): array {
		$response = 'registration' === $purpose
			? array(
				'clientDataJSON'    => 'client-data',
				'attestationObject' => 'attestation',
			)
			: array(
				'clientDataJSON'    => 'client-data',
				'authenticatorData' => 'authenticator-data',
				'signature'         => 'signature',
				'userHandle'        => 'user-handle',
			);
		$data     = array(
			'id'       => 'credential',
			'rawId'    => 'credential',
			'type'     => 'public-key',
			'response' => $response,
		);

		foreach ( $changes as $path => $value ) {
			$parts = explode( '.', $path );
			if ( 1 === count( $parts ) ) {
				$data[ $parts[0] ] = $value;
			} else {
				$data[ $parts[0] ][ $parts[1] ] = $value;
			}
		}

		return $data;
	}

	/**
	 * @param array<string, mixed> $data
	 */
	private function value_at( array $data, string $path ): string {
		$parts = explode( '.', $path );
		return 1 === count( $parts )
			? (string) $data[ $parts[0] ]
			: (string) $data[ $parts[0] ][ $parts[1] ];
	}

	/**
	 * @param array<string, mixed> $data
	 */
	private function json( array $data ): string {
		return (string) json_encode( $data, JSON_THROW_ON_ERROR );
	}
}
