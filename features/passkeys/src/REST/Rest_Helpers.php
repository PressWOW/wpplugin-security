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

	/**
	 * Build a REST response with strict `no-store` cache headers.
	 *
	 * @param array<string, mixed> $data   Response payload.
	 * @param int                  $status HTTP status code.
	 */
	public static function no_store( array $data, int $status = 200 ): WP_REST_Response {
		$response = new WP_REST_Response( $data, $status );
		$response->header( 'Cache-Control', 'no-store, private' );
		$response->header( 'Pragma', 'no-cache' );

		return $response;
	}

	/**
	 * Enforce a rate-limit bucket, returning a 429 response when exhausted.
	 */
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

	/**
	 * Decode JSON in a single pass and accept only JSON objects (`stdClass`).
	 *
	 * @throws JsonException When JSON syntax or nesting depth is invalid.
	 */
	public static function decode_object_tree( string $json, int $depth = 16 ): ?stdClass {
		$decoded = json_decode( $json, false, max( 1, $depth ), JSON_THROW_ON_ERROR );

		return $decoded instanceof stdClass ? $decoded : null;
	}

	/**
	 * Convert a decoded JSON object tree into associative arrays.
	 *
	 * @param stdClass $decoded Decoded JSON object.
	 * @return array<string, mixed>
	 */
	public static function object_to_array( stdClass $decoded ): array {
		$result = array();
		foreach ( get_object_vars( $decoded ) as $key => $value ) {
			$result[ (string) $key ] = self::value_to_array( $value );
		}

		return $result;
	}

	/**
	 * Decode a bounded JSON request body, treating empty bodies as an empty object.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function decode_json_object(
		WP_REST_Request $request,
		int $max_bytes = WebAuthn_Service::MAX_START_BYTES,
		int $depth = 16,
	): ?array {
		$body = $request->get_body();
		if ( strlen( $body ) > $max_bytes ) {
			return null;
		}

		if ( '' === trim( $body ) ) {
			return array();
		}

		try {
			$object = self::decode_object_tree( $body, $depth );
		} catch ( JsonException ) {
			return null;
		}

		return null === $object ? null : self::object_to_array( $object );
	}

	/**
	 * Decode and shape-validate a `{ token, response }` ceremony finish payload in one pass.
	 *
	 * @return array{token: string, response: array<string, mixed>}|null
	 */
	public static function decode_ceremony_finish( WP_REST_Request $request ): ?array {
		$body = $request->get_body();
		if ( strlen( $body ) > WebAuthn_Service::MAX_FINISH_BYTES ) {
			return null;
		}

		try {
			$object = self::decode_object_tree( $body, 32 );
		} catch ( JsonException ) {
			return null;
		}

		if ( null === $object ) {
			return null;
		}

		$vars = get_object_vars( $object );
		$keys = array_map( 'strval', array_keys( $vars ) );
		if (
			array() !== array_diff( $keys, array( 'token', 'response' ) )
			|| ! is_string( $vars['token'] ?? null )
			|| ! ( ( $vars['response'] ?? null ) instanceof stdClass )
		) {
			return null;
		}

		$response_object = $vars['response'];
		if (
			property_exists( $response_object, 'clientExtensionResults' )
			// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- WebAuthn JSON property name.
			&& ! ( $response_object->clientExtensionResults instanceof stdClass )
		) {
			return null;
		}

		return array(
			'token'    => $vars['token'],
			'response' => self::object_to_array( $response_object ),
		);
	}

	private static function value_to_array( mixed $value ): mixed {
		if ( $value instanceof stdClass ) {
			return self::object_to_array( $value );
		}

		if ( is_array( $value ) ) {
			return array_map(
				static fn( mixed $item ): mixed => self::value_to_array( $item ),
				$value
			);
		}

		return $value;
	}
}
