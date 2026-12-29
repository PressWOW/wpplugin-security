<?php
/**
 * WebAuthn payload validation unit tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Features\Passkeys\Passkey_Exception;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;

final class WebAuthnPayloadTest extends TestCase {

	public function test_attestation_object_accepts_max_bytes_with_l3_fields_and_rejects_oversized(): void {
		$valid                            = $this->response(
			'registration',
			array(
				'response.attestationObject'  => str_repeat( 'a', WebAuthn_Service::MAX_FINISH_BYTES ),
				'response.transports'         => array( 'internal', 'hybrid' ),
				'response.publicKeyAlgorithm' => -7,
				'response.publicKey'          => 'public-key',
				'response.authenticatorData'  => 'authenticator-data',
			)
		);
		$valid['unexpectedExtensionMeta'] = 'kept-without-breaking-validation';
		$valid['clientExtensionResults']  = array( 'credProps' => array( 'rk' => true ) );

		WebAuthn_Service::validate_payload_tree( $valid, WebAuthn_Service::PURPOSE_REGISTRATION );

		$oversized = $this->response(
			'registration',
			array( 'response.attestationObject' => str_repeat( 'a', WebAuthn_Service::MAX_FINISH_BYTES + 1 ) )
		);
		$this->expectException( Passkey_Exception::class );
		WebAuthn_Service::validate_payload_tree( $oversized, WebAuthn_Service::PURPOSE_REGISTRATION );
	}

	/**
	 * @dataProvider bounded_fields
	 */
	public function test_general_scalar_fields_accept_4096_bytes_and_reject_4097_bytes( string $purpose, string $path ): void {
		WebAuthn_Service::validate_payload_tree(
			$this->response( $purpose, array( $path => str_repeat( 'x', 4096 ) ) ),
			$purpose
		);

		$this->expectException( Passkey_Exception::class );
		WebAuthn_Service::validate_payload_tree(
			$this->response( $purpose, array( $path => str_repeat( 'x', 4097 ) ) ),
			$purpose
		);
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

	/**
	 * @dataProvider invalid_payloads
	 *
	 * @param array<string, mixed> $payload
	 */
	public function test_rejects_bad_type_and_invalid_client_extension_shapes( array $payload ): void {
		$this->expectException( Passkey_Exception::class );
		WebAuthn_Service::validate_payload_tree( $payload, WebAuthn_Service::PURPOSE_AUTHENTICATION );
	}

	/**
	 * @return array<string, array{array<string, mixed>}>
	 */
	public function invalid_payloads(): array {
		$cases = array(
			'bad type' => array( $this->response( 'authentication', array( 'type' => 'other' ) ) ),
		);

		foreach (
			array(
				'ext list'    => array( 'appid' ),
				'ext string'  => 'appid',
				'ext number'  => 1,
				'ext boolean' => true,
			) as $name => $extensions
		) {
			$payload                           = $this->response( 'authentication' );
			$payload['clientExtensionResults'] = $extensions;
			$cases[ $name ]                    = array( $payload );
		}

		return $cases;
	}

	/**
	 * @param array<string, mixed> $changes
	 * @return array<string, mixed>
	 */
	private function response( string $purpose, array $changes = array() ): array {
		$data = array(
			'id'       => 'credential',
			'rawId'    => 'credential',
			'type'     => 'public-key',
			'response' => 'registration' === $purpose
				? array( 'clientDataJSON' => 'client-data', 'attestationObject' => 'attestation' )
				: array( 'clientDataJSON' => 'client-data', 'authenticatorData' => 'authenticator-data', 'signature' => 'signature', 'userHandle' => 'user-handle' ),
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
}
