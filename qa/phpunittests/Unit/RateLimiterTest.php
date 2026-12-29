<?php
/**
 * Rate-limiter unit tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

// phpcs:disable Generic.Files.OneObjectStructurePerFile.MultipleFound -- Focused test double lives beside the test.

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;

if ( ! class_exists( 'wpdb', false ) ) {
	class wpdb {
		public string $prefix = 'wp_';
		public function prepare( $query, ...$args ) { unset( $args ); return (string) $query; }
		public function query( $query ) { unset( $query ); return false; }
		public function get_row( $query = null, $output = 'OBJECT', $y = 0 ) { unset( $query, $output, $y ); return null; }
	}
}

final class RateLimiterFakeWpdb extends wpdb {

	public bool $throw_on_query = false;

	public int|bool $query_result = false;

	public function __construct() {
		$this->prefix = 'wp_';
	}

	public function prepare( $query, ...$args ) {
		unset( $args );
		return (string) $query;
	}

	public function query( $query ) {
		unset( $query );
		if ( $this->throw_on_query ) {
			throw new RuntimeException( 'database unavailable' );
		}
		return $this->query_result;
	}
}

final class RateLimiterTest extends TestCase {

	public function test_client_address_ignores_forwarded_headers_normalizes_ipv6_and_hashes_network_key(): void {
		$limiter = new Rate_Limiter(
			new RateLimiterFakeWpdb(),
			null,
			array(
				'REMOTE_ADDR'          => '2001:0db8:0:0:0:0:0:1',
				'HTTP_X_FORWARDED_FOR' => '203.0.113.250',
			)
		);

		self::assertSame( '2001:db8::1', $limiter->client_address() );
		$key = $limiter->network_key( Rate_Limiter::AUTHENTICATION_START );
		self::assertSame( 'auth_start:net:' . hash_hmac( 'sha256', '2001:db8::1', wp_salt( 'auth' ) ), $key );
		self::assertStringNotContainsString( '2001:db8::1', $key );
		self::assertSame( 'auth_start:site:global', $limiter->site_key( Rate_Limiter::AUTHENTICATION_START ) );
	}

	public function test_client_address_falls_back_on_invalid_ip_and_validates_filter(): void {
		$invalid = new Rate_Limiter( new RateLimiterFakeWpdb(), null, array( 'REMOTE_ADDR' => 'not-an-ip' ) );
		self::assertSame( 'unavailable', $invalid->client_address() );

		$limiter      = new Rate_Limiter( new RateLimiterFakeWpdb(), null, array( 'REMOTE_ADDR' => '198.51.100.10' ) );
		$valid_filter = static fn(): string => '203.0.113.44';
		add_filter( 'pwsec_client_address', $valid_filter );
		try {
			self::assertSame( '203.0.113.44', $limiter->client_address() );
		} finally {
			remove_filter( 'pwsec_client_address', $valid_filter );
		}

		$bad_filter = static fn(): string => 'invalid-proxy-ip';
		add_filter( 'pwsec_client_address', $bad_filter );
		try {
			self::assertSame( '198.51.100.10', $limiter->client_address() );
		} finally {
			remove_filter( 'pwsec_client_address', $bad_filter );
		}
	}

	public function test_rejects_unknown_rate_limit_bucket(): void {
		$this->expectException( InvalidArgumentException::class );
		( new Rate_Limiter( new RateLimiterFakeWpdb() ) )->consume( 'unknown_bucket' );
	}

	public function test_fails_closed_when_database_query_fails_or_throws(): void {
		$wpdb               = new RateLimiterFakeWpdb();
		$wpdb->query_result = false;
		$limiter            = new Rate_Limiter( $wpdb );
		$expected           = array(
			'allowed'     => false,
			'retry_after' => Rate_Limiter::WINDOW_SECONDS,
		);

		self::assertSame( $expected, $limiter->consume( Rate_Limiter::AUTHENTICATION_START ) );
		$wpdb->throw_on_query = true;
		self::assertSame( $expected, $limiter->consume( Rate_Limiter::AUTHENTICATION_FINISH ) );
	}
}
