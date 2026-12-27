<?php
/**
 * Real ES256 WebAuthn fixture generator for integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use CBOR\ByteStringObject;
use CBOR\ListObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;

final class WebAuthnTestAuthenticator {

	private OpenSSLAsymmetricKey $private_key;

	private string $credential_id;

	private string $aaguid;

	private string $cose_key;

	private string $public_x;

	private string $public_y;

	public function __construct() {
		$key = openssl_pkey_new(
			array(
				'curve_name'       => 'prime256v1',
				'private_key_type' => OPENSSL_KEYTYPE_EC,
			)
		);
		if ( false === $key ) {
			throw new RuntimeException( 'Could not generate the WebAuthn test key.' );
		}

		$details = openssl_pkey_get_details( $key );
		if (
			false === $details
			|| ! isset( $details['ec']['x'], $details['ec']['y'] )
			|| ! is_string( $details['ec']['x'] )
			|| ! is_string( $details['ec']['y'] )
		) {
			throw new RuntimeException( 'Could not read the WebAuthn test key.' );
		}

		$public_x = self::coordinate( $details['ec']['x'] );
		$public_y = self::coordinate( $details['ec']['y'] );

		$this->private_key  = $key;
		$this->credential_id = random_bytes( 32 );
		$this->aaguid       = random_bytes( 16 );
		$this->public_x     = $public_x;
		$this->public_y     = $public_y;
		$this->cose_key     = self::cose_es256_key( $public_x, $public_y );
	}

	public function credential_id(): string {
		return $this->credential_id;
	}

	/**
	 * @param array<string, mixed> $changes
	 */
	public function registration( string $options_json, array $changes = array() ): string {
		$options   = self::json_object( $options_json );
		$rp_id     = (string) ( $changes['rp_id'] ?? $options['rp']['id'] );
		$origin    = (string) ( $changes['origin'] ?? 'https://example.org' );
		$challenge = (string) ( $changes['challenge'] ?? $options['challenge'] );
		$flags     = (int) ( $changes['flags'] ?? 0x45 );
		$counter   = (int) ( $changes['counter'] ?? 0 );
		$id        = (string) ( $changes['credential_id'] ?? $this->credential_id );
		$attested_id = (string) ( $changes['attested_credential_id'] ?? $id );
		if ( array_key_exists( 'rsa_private_label', $changes ) ) {
			$cose_key = self::cose_rs256_key( (int) $changes['rsa_private_label'] );
		} elseif ( true === ( $changes['rsa_public_key'] ?? false ) ) {
			$cose_key = self::cose_rs256_key();
		} elseif ( array_key_exists( 'private_key', $changes ) ) {
			$cose_key = self::cose_es256_key(
				$this->public_x,
				$this->public_y,
				(string) $changes['private_key']
			);
		} else {
			$cose_key = $this->cose_key;
		}

		$client_data = self::client_data( 'webauthn.create', $challenge, $origin, $changes );
		$auth_data   = hash( 'sha256', $rp_id, true )
			. chr( $flags )
			. pack( 'N', $counter )
			. $this->aaguid
			. pack( 'n', strlen( $attested_id ) )
			. $attested_id
			. $cose_key;
		$attestation = MapObject::create()
			->add( TextStringObject::create( 'fmt' ), TextStringObject::create( 'none' ) )
			->add( TextStringObject::create( 'attStmt' ), MapObject::create() )
			->add( TextStringObject::create( 'authData' ), ByteStringObject::create( $auth_data ) );

		return self::encode_response(
			$id,
			array(
				'clientDataJSON'    => self::base64url( $client_data ),
				'attestationObject' => self::base64url( (string) $attestation ),
				'transports'        => array( 'internal' ),
			),
			(string) ( $changes['raw_id'] ?? $id ),
			(string) ( $changes['type'] ?? 'public-key' ),
			'platform'
		);
	}

	/**
	 * @param array<string, mixed> $changes
	 */
	public function assertion(
		string $options_json,
		string $user_handle,
		int $counter,
		array $changes = array(),
	): string {
		$options   = self::json_object( $options_json );
		$rp_id     = (string) ( $changes['rp_id'] ?? $options['rpId'] );
		$origin    = (string) ( $changes['origin'] ?? 'https://example.org' );
		$challenge = (string) ( $changes['challenge'] ?? $options['challenge'] );
		$flags     = (int) ( $changes['flags'] ?? 0x05 );
		$id        = (string) ( $changes['credential_id'] ?? $this->credential_id );

		$client_data = self::client_data( 'webauthn.get', $challenge, $origin, $changes );
		$auth_data   = hash( 'sha256', $rp_id, true ) . chr( $flags ) . pack( 'N', $counter );
		$signed_data = $auth_data . hash( 'sha256', $client_data, true );
		$signature   = '';
		if ( ! openssl_sign( $signed_data, $signature, $this->private_key, OPENSSL_ALGO_SHA256 ) ) {
			throw new RuntimeException( 'Could not sign the WebAuthn test assertion.' );
		}
		if ( true === ( $changes['invalid_signature'] ?? false ) ) {
			$signature[0] = chr( ord( $signature[0] ) ^ 1 );
		}

		$returned_handle = array_key_exists( 'user_handle', $changes )
			? $changes['user_handle']
			: $user_handle;
		$response        = array(
			'clientDataJSON'    => self::base64url( $client_data ),
			'authenticatorData' => self::base64url( $auth_data ),
			'signature'         => self::base64url( $signature ),
			'userHandle'        => null === $returned_handle ? null : self::base64url( (string) $returned_handle ),
		);

		return self::encode_response(
			$id,
			$response,
			(string) ( $changes['raw_id'] ?? $id ),
			(string) ( $changes['type'] ?? 'public-key' )
		);
	}

	private static function cose_es256_key( string $x, string $y, ?string $private_key = null ): string {
		$key = MapObject::create()
			->add( UnsignedIntegerObject::create( 1 ), UnsignedIntegerObject::create( 2 ) )
			->add( UnsignedIntegerObject::create( 3 ), NegativeIntegerObject::create( -7 ) )
			->add( NegativeIntegerObject::create( -1 ), UnsignedIntegerObject::create( 1 ) )
			->add( NegativeIntegerObject::create( -2 ), ByteStringObject::create( $x ) )
			->add( NegativeIntegerObject::create( -3 ), ByteStringObject::create( $y ) );
		if ( null !== $private_key ) {
			$key->add( NegativeIntegerObject::create( -4 ), ByteStringObject::create( $private_key ) );
		}

		return (string) $key;
	}

	private static function coordinate( string $coordinate ): string {
		if ( '' === $coordinate || strlen( $coordinate ) > 32 ) {
			throw new RuntimeException( 'The WebAuthn test key has an invalid coordinate.' );
		}

		return str_pad( $coordinate, 32, "\0", STR_PAD_LEFT );
	}

	private static function cose_rs256_key( ?int $private_label = null ): string {
		$key = MapObject::create()
			->add( UnsignedIntegerObject::create( 1 ), UnsignedIntegerObject::create( 3 ) )
			->add( UnsignedIntegerObject::create( 2 ), ByteStringObject::create( 'test-rsa-key' ) )
			->add( UnsignedIntegerObject::create( 3 ), NegativeIntegerObject::create( -257 ) )
			->add(
				UnsignedIntegerObject::create( 4 ),
				ListObject::create( array( UnsignedIntegerObject::create( 2 ) ) )
			)
			->add( UnsignedIntegerObject::create( 5 ), ByteStringObject::create( random_bytes( 16 ) ) )
			->add( NegativeIntegerObject::create( -1 ), ByteStringObject::create( random_bytes( 256 ) ) )
			->add( NegativeIntegerObject::create( -2 ), ByteStringObject::create( "\x01\x00\x01" ) );
		if ( null !== $private_label ) {
			$key->add( NegativeIntegerObject::create( $private_label ), ByteStringObject::create( random_bytes( 32 ) ) );
		}

		return (string) $key;
	}

	/**
	 * @param array<string, mixed> $changes
	 */
	private static function client_data( string $type, string $challenge, string $origin, array $changes ): string {
		$data = array(
			'type'        => $type,
			'challenge'   => $challenge,
			'origin'      => $origin,
			'crossOrigin' => (bool) ( $changes['cross_origin'] ?? false ),
		);
		if ( array_key_exists( 'top_origin', $changes ) ) {
			$data['topOrigin'] = $changes['top_origin'];
		}

		return (string) json_encode( $data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES );
	}

	/**
	 * @param array<string, mixed> $response
	 */
	private static function encode_response(
		string $id,
		array $response,
		string $raw_id,
		string $type,
		?string $attachment = null,
	): string {
		$data = array(
			'id'       => self::base64url( $id ),
			'rawId'    => self::base64url( $raw_id ),
			'type'     => $type,
			'response' => $response,
		);
		if ( null !== $attachment ) {
			$data['authenticatorAttachment'] = $attachment;
		}

		return (string) json_encode( $data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES );
	}

	/**
	 * @return array<string, mixed>
	 */
	private static function json_object( string $json ): array {
		$data = json_decode( $json, true, 32, JSON_THROW_ON_ERROR );
		if ( ! is_array( $data ) || array_is_list( $data ) ) {
			throw new RuntimeException( 'Invalid test options.' );
		}

		return $data;
	}

	private static function base64url( string $value ): string {
		return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' );
	}
}
