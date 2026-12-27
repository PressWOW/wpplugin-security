<?php
/**
 * Relying-party policy unit tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Features\Passkeys\Relying_Party_Policy;

final class RelyingPartyPolicyTest extends TestCase {

	public static function setUpBeforeClass(): void {
		require_once PWSEC_PATH . 'vendor-prefixed/autoload.php';
	}

	public function test_normalizes_idna_host_and_exact_non_default_port(): void {
		$policy = Relying_Party_Policy::from_home_url( 'https://bücher.example:8443/wordpress' );

		self::assertSame( 'xn--bcher-kva.example', $policy->relying_party_id );
		self::assertSame( 'https://xn--bcher-kva.example:8443', $policy->origin );
	}

	public function test_omits_default_https_port_and_ignores_safe_subdirectory(): void {
		$policy = Relying_Party_Policy::from_home_url( 'https://Example.COM:443/site/' );

		self::assertSame( 'example.com', $policy->relying_party_id );
		self::assertSame( 'https://example.com', $policy->origin );
	}

	/**
	 * @dataProvider loopback_urls
	 */
	public function test_allows_http_only_for_literal_loopback( string $url, string $origin ): void {
		$policy = Relying_Party_Policy::from_home_url( $url );
		self::assertSame( $origin, $policy->origin );
	}

	/**
	 * @return array<string, array{string,string}>
	 */
	public function loopback_urls(): array {
		return array(
			'localhost'     => array( 'http://localhost:8080', 'http://localhost:8080' ),
			'ipv4'          => array( 'http://127.25.1.2', 'http://127.25.1.2' ),
			'ipv6'          => array( 'http://[::1]:8989', 'http://[::1]:8989' ),
			'expanded ipv6' => array( 'http://[0:0:0:0:0:0:0:1]:8989', 'http://[::1]:8989' ),
		);
	}

	public function test_rejects_http_for_non_loopback(): void {
		$this->expectException( InvalidArgumentException::class );
		Relying_Party_Policy::from_home_url( 'http://example.com' );
	}

	public function test_rejects_failed_or_unavailable_idna_conversion(): void {
		$this->expectException( InvalidArgumentException::class );
		Relying_Party_Policy::from_home_url(
			'https://bücher.example',
			static fn( string $host ): false => false
		);
	}

	/**
	 * @dataProvider abusive_urls
	 */
	public function test_rejects_invalid_or_ambiguous_canonical_urls( string $url ): void {
		$this->expectException( InvalidArgumentException::class );
		Relying_Party_Policy::from_home_url( $url );
	}

	/**
	 * @return array<string, array{string}>
	 */
	public function abusive_urls(): array {
		return array(
			'empty'        => array( '' ),
			'userinfo'     => array( 'https://user@example.com' ),
			'query'        => array( 'https://example.com/?host=evil.test' ),
			'fragment'     => array( 'https://example.com/#evil' ),
			'dot segment'  => array( 'https://example.com/site/../admin' ),
			'backslash'    => array( 'https://example.com\\@evil.test' ),
			'bad label'    => array( 'https://-example.test' ),
			'trailing dot' => array( 'https://example.test.' ),
		);
	}
}
