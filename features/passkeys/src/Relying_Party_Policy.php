<?php
/**
 * Canonical WebAuthn relying-party policy.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use InvalidArgumentException;
use PressWOW\Security\Vendor\Symfony\Polyfill\Intl\Idn\Idn;

final readonly class Relying_Party_Policy {

	private function __construct(
		public string $relying_party_id,
		public string $origin,
	) {}

	/** @param (callable(string): (string|false))|null $idn_converter Optional IDNA converter for testing. */
	public static function from_home_url( string $home_url, ?callable $idn_converter = null ): self {
		if ( '' === $home_url || preg_match( '/[\\x00-\\x20\\\\]/', $home_url ) ) {
			throw new InvalidArgumentException( 'The WordPress home URL is invalid.' );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Used both inside and outside WordPress bootstrap.
		$parts = parse_url( $home_url );
		if ( ! is_array( $parts ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
			throw new InvalidArgumentException( 'The WordPress home URL cannot contain credentials, a query, or a fragment.' );
		}

		$scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );
		$host   = strtolower( (string) ( $parts['host'] ?? '' ) );
		$path   = (string) ( $parts['path'] ?? '' );
		$port   = isset( $parts['port'] ) ? (int) $parts['port'] : null;

		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || '' === $host || ( '' !== $path && ! str_starts_with( $path, '/' ) ) || self::has_unsafe_path( $path ) ) {
			throw new InvalidArgumentException( 'The WordPress home URL is not a valid WebAuthn origin.' );
		}

		$ascii_host = self::normalize_host( $host, $idn_converter );
		if ( 'http' === $scheme && ! self::is_loopback( $ascii_host ) ) {
			throw new InvalidArgumentException( 'WebAuthn requires HTTPS outside literal loopback environments.' );
		}

		$origin = $scheme . '://' . ( str_contains( $ascii_host, ':' ) ? '[' . $ascii_host . ']' : $ascii_host );
		if ( null !== $port && ( 'https' === $scheme ? 443 : 80 ) !== $port ) {
			$origin .= ':' . $port;
		}

		return new self( $ascii_host, $origin );
	}

	/** @param (callable(string): (string|false))|null $idn_converter */
	private static function normalize_host( string $host, ?callable $idn_converter ): string {
		$host = trim( $host, '[]' );
		if ( '' === $host || str_ends_with( $host, '.' ) ) {
			throw new InvalidArgumentException( 'The WordPress hostname is invalid.' );
		}

		$packed = inet_pton( $host );
		if ( false !== $packed ) {
			$normalized = inet_ntop( $packed );
			return false !== $normalized ? strtolower( $normalized ) : throw new InvalidArgumentException( 'The WordPress IP address is invalid.' );
		}

		// Pure ASCII non-punycode DNS names are already normalized under UTS46, avoiding Symfony IDN table loads on hot requests.
		if ( null === $idn_converter && ! str_contains( $host, 'xn--' ) && 1 === preg_match( '/^[a-z0-9.-]+$/D', $host ) ) {
			$ascii = $host;
		} else {
			$ascii = null !== $idn_converter
			? $idn_converter( $host )
			: Idn::idn_to_ascii(
				$host,
				Idn::IDNA_USE_STD3_RULES | Idn::IDNA_CHECK_BIDI | Idn::IDNA_CHECK_CONTEXTJ | Idn::IDNA_NONTRANSITIONAL_TO_ASCII,
				Idn::INTL_IDNA_VARIANT_UTS46
			);
			if ( false === $ascii || '' === $ascii ) {
				throw new InvalidArgumentException( 'The WordPress hostname cannot be converted to ASCII.' );
			}
			$ascii = strtolower( $ascii );
		}

		if ( ! preg_match( '/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $ascii ) ) {
			throw new InvalidArgumentException( 'The WordPress hostname is not a valid DNS name.' );
		}

		return $ascii;
	}

	private static function has_unsafe_path( string $path ): bool {
		if ( '' === $path || '/' === $path ) {
			return false;
		}
		$decoded = rawurldecode( $path );
		return str_contains( $decoded, '\\' ) || str_contains( $decoded, "\0" ) || (bool) preg_match( '#(?:^|/)\\.\\.?(/|$)#', $decoded );
	}

	private static function is_loopback( string $host ): bool {
		if ( 'localhost' === $host ) {
			return true;
		}
		$packed = inet_pton( $host );
		if ( false === $packed ) {
			return false;
		}
		if ( 16 === strlen( $packed ) ) {
			$loopback = inet_pton( '::1' );
			return false !== $loopback && hash_equals( $loopback, $packed );
		}
		return 4 === strlen( $packed ) && 127 === ord( $packed[0] );
	}
}
