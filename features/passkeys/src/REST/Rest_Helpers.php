<?php
/**
 * Shared Passkeys REST JSON parsing, rate-limit, and response helpers.
 *
 * @package PressWOW\Security\Features\Passkeys\REST
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys\REST;

use JsonException;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;
use stdClass;
use WP_REST_Request;
use WP_REST_Response;

final class Rest_Helpers {

	/** @param array<string, mixed> $data Response payload. */
	public static function no_store( array $data, int $status = 200 ): WP_REST_Response {
		$response = new WP_REST_Response( $data, $status );
		$response->header( 'Cache-Control', 'no-store, private' );
		$response->header( 'Pragma', 'no-cache' );
		return $response;
	}

	public static function consume_limit( ?Rate_Limiter $limiter, string $bucket ): ?WP_REST_Response {
		if ( null === $limiter ) {
			return null;
		}
		$decision = $limiter->consume( $bucket );
		if ( $decision['allowed'] ) {
			return null;
		}

		$response = self::no_store(
			array(
				'code'    => 'pwsec_rate_limited',
				'message' => __( 'The passkey request could not be completed.', 'presswow-security' ),
			),
			429
		);
		$response->header( 'Retry-After', (string) $decision['retry_after'] );
		return $response;
	}

	/** @throws JsonException When JSON syntax or nesting depth is invalid. */
	public static function decode_object_tree( string $json, int $depth = 16 ): ?stdClass {
		$decoded = json_decode( $json, false, max( 1, $depth ), JSON_THROW_ON_ERROR );
		return $decoded instanceof stdClass ? $decoded : null;
	}

	/** @return array<string, mixed> */
	public static function object_to_array( stdClass $decoded ): array {
		$result = array();
		foreach ( get_object_vars( $decoded ) as $key => $value ) {
			$result[ (string) $key ] = self::to_array( $value );
		}
		return $result;
	}

	/** @return array<string, mixed>|null */
	public static function decode_json_object( WP_REST_Request $request, int $max_bytes = WebAuthn_Service::MAX_START_BYTES, int $depth = 16 ): ?array {
		$body = $request->get_body();
		if ( strlen( $body ) > $max_bytes ) {
			return null;
		}
		if ( '' === trim( $body ) ) {
			return array();
		}
		$object = self::try_decode_object( $body, $depth );
		return null === $object ? null : self::object_to_array( $object );
	}

	/** @return array{token: string, response: array<string, mixed>}|null */
	public static function decode_ceremony_finish( WP_REST_Request $request ): ?array {
		$body   = $request->get_body();
		$object = strlen( $body ) <= WebAuthn_Service::MAX_FINISH_BYTES ? self::try_decode_object( $body, 32 ) : null;
		if ( null === $object ) {
			return null;
		}

		$vars = get_object_vars( $object );
		if (
			array() !== array_diff( array_map( 'strval', array_keys( $vars ) ), array( 'token', 'response' ) )
			|| ! is_string( $vars['token'] ?? null )
			|| ! ( ( $vars['response'] ?? null ) instanceof stdClass )
		) {
			return null;
		}

		$response = $vars['response'];
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- WebAuthn JSON property name.
		if ( property_exists( $response, 'clientExtensionResults' ) && ! ( $response->clientExtensionResults instanceof stdClass ) ) {
			return null;
		}

		return array(
			'token'    => $vars['token'],
			'response' => self::object_to_array( $response ),
		);
	}

	private static function try_decode_object( string $json, int $depth ): ?stdClass {
		try {
			return self::decode_object_tree( $json, $depth );
		} catch ( JsonException ) {
			return null;
		}
	}

	private static function to_array( mixed $value ): mixed {
		return match ( true ) {
			$value instanceof stdClass => self::object_to_array( $value ),
			is_array( $value )         => array_map( self::to_array( ... ), $value ),
			default                    => $value,
		};
	}
}
