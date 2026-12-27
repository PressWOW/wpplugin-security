<?php
/**
 * Native Console update client behavior tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

namespace {
	if ( ! class_exists( 'WP_Error' ) ) {
		final class WP_Error {
			public function __construct( private string $code, private string $message ) {}
			public function get_error_code(): string { return $this->code; }
			public function get_error_message(): string { return $this->message; }
		}
	}
}

namespace PressWOW\Security\Generated {
	function add_filter( string $hook, callable $callback, int $priority = 10, int $accepted_args = 1 ): void {
		$GLOBALS['pwsec_console_filters'][ $hook ] = array( $callback, $priority, $accepted_args );
	}

	function plugin_basename( string $file ): string {
		return 'presswow-security/' . basename( $file );
	}

	function is_wp_error( mixed $value ): bool {
		return $value instanceof \WP_Error;
	}

	function wp_safe_remote_get( string $url, array $args = array() ): array|\WP_Error {
		$GLOBALS['pwsec_console_requests'][] = array( 'url' => $url, 'args' => $args );
		$response = array_shift( $GLOBALS['pwsec_console_responses'] );
		if ( $response instanceof \WP_Error ) {
			return $response;
		}
		if ( true === ( $args['stream'] ?? false ) && isset( $response['body_bytes'] ) ) {
			file_put_contents( $args['filename'], $response['body_bytes'] );
		}

		return array(
			'response' => array( 'code' => $response['code'] ?? 200 ),
			'body'     => $response['body'] ?? '',
		);
	}

	function wp_remote_retrieve_response_code( array $response ): int {
		return (int) ( $response['response']['code'] ?? 0 );
	}

	function wp_remote_retrieve_body( array $response ): string {
		return (string) ( $response['body'] ?? '' );
	}

	function wp_parse_url( string $url ): array|false {
		return parse_url( $url );
	}

	function wp_tempnam( string $filename = '', string $dir = '' ): string|false {
		$file = tempnam( sys_get_temp_dir(), 'pwsec-console-' );
		if ( false !== $file ) {
			$GLOBALS['pwsec_console_temporary_files'][] = $file;
		}
		return $file;
	}

	function wp_delete_file( string $file ): void {
		if ( is_file( $file ) ) {
			unlink( $file );
		}
	}

	function get_site_transient( string $name ): mixed {
		return 'update_plugins' === $name ? $GLOBALS['pwsec_console_update_plugins'] : false;
	}
}

namespace {
	use PHPUnit\Framework\TestCase;
	use PressWOW\Security\Generated\Console_Update_Client;

	final class ConsoleUpdateClientTest extends TestCase {

		/**
		 * @runInSeparateProcess
		 * @preserveGlobalState disabled
		 */
		public function test_generated_client_uses_the_native_console_contract(): void {
			$root   = dirname( __DIR__, 3 );
			$client = $root . '/src/Generated/Console_Update_Client.php';
			self::assertFileExists( $client );

			$GLOBALS['pwsec_console_filters']         = array();
			$GLOBALS['pwsec_console_requests']        = array();
			$GLOBALS['pwsec_console_responses']       = array();
			$GLOBALS['pwsec_console_temporary_files'] = array();
			$GLOBALS['pwsec_console_update_plugins']  = false;

			require_once $client;
			$state = new \ReflectionClass( Console_Update_Client::class );
			foreach ( array( 'plugin_file', 'plugin_slug', 'update_uri', 'console_url' ) as $property ) {
				$state->getProperty( $property )->setValue( null, '' );
			}

			$plugin_file = $root . '/presswow-security.php';
			$plugin_key  = 'presswow-security/presswow-security.php';
			$slug        = 'presswow-security';
			$update_uri  = 'https://console.presswow.com/plugins/presswow-security';
			$bytes       = 'valid security package';
			$digest      = hash( 'sha256', $bytes );
			$package     = 'https://console.presswow.com/wp-json/presswow-console/v1/plugins/presswow-security/versions/0.8.0/package?sha256=' . $digest;
			$update      = array(
				'slug'         => $slug,
				'version'      => '0.8.0',
				'url'          => 'https://presswow.com/security',
				'package'      => $package,
				'requires'     => '7.0',
				'requires_php' => '8.2',
				'tested'       => '7.0',
				'sha256'       => $digest,
			);
			$details = array(
				'name'              => 'PressWOW Security & Privacy',
				'slug'              => $slug,
				'version'           => '0.8.0',
				'homepage'          => 'https://presswow.com/security',
				'requires'          => '7.0',
				'requires_php'      => '8.2',
				'tested'            => '7.0',
				'short_description' => 'Security and privacy features for WordPress.',
				'sections'          => array( 'description' => 'Security features.', 'changelog' => 'Console updates.' ),
				'download_link'     => $package,
			);

			Console_Update_Client::register( $plugin_file, $slug, $update_uri, 'https://console.presswow.com' );
			$update_callback   = $GLOBALS['pwsec_console_filters']['update_plugins_console.presswow.com'][0] ?? null;
			$details_callback  = $GLOBALS['pwsec_console_filters']['plugins_api'][0] ?? null;
			$download_callback = $GLOBALS['pwsec_console_filters']['upgrader_pre_download'][0] ?? null;
			self::assertSame( $plugin_key, $state->getProperty( 'plugin_file' )->getValue() );
			self::assertIsCallable( $update_callback );
			self::assertIsCallable( $details_callback );
			self::assertIsCallable( $download_callback );

			$request_count = count( $GLOBALS['pwsec_console_requests'] );
			self::assertFalse( $update_callback( false, array( 'UpdateURI' => $update_uri ), $plugin_key, array() ) );
			self::assertCount( $request_count, $GLOBALS['pwsec_console_requests'], 'Credentials must be read at request time.' );

			define( 'PW_CONSOLE_USER', 'security-user' );
			define( 'PW_CONSOLE_LICENSE', 'security-license' );
			$sentinel_update  = (object) array( 'sentinel' => 'update' );
			$sentinel_details = (object) array( 'sentinel' => 'details' );
			$sentinel_error   = new \WP_Error( 'sentinel', 'Sentinel.' );
			$request_count    = count( $GLOBALS['pwsec_console_requests'] );
			self::assertSame( $sentinel_update, $update_callback( $sentinel_update, array( 'UpdateURI' => $update_uri ), $plugin_key, array() ) );
			self::assertSame( $sentinel_details, $details_callback( $sentinel_details, 'plugin_information', (object) array( 'slug' => $slug ) ) );
			self::assertSame( $sentinel_error, $details_callback( $sentinel_error, 'plugin_information', (object) array( 'slug' => $slug ) ) );
			self::assertCount( $request_count, $GLOBALS['pwsec_console_requests'] );

			$GLOBALS['pwsec_console_responses'][] = array( 'body' => '[]' );
			self::assertFalse( $update_callback( false, array( 'UpdateURI' => $update_uri ), $plugin_key, array() ) );
			$foreign            = $update;
			$foreign['package'] = 'https://example.com/package.zip?sha256=' . $digest;
			$GLOBALS['pwsec_console_responses'][] = array( 'body' => json_encode( $foreign, JSON_THROW_ON_ERROR ) );
			self::assertFalse( $update_callback( false, array( 'UpdateURI' => $update_uri ), $plugin_key, array() ) );

			$GLOBALS['pwsec_console_responses'][] = array( 'body' => json_encode( $update, JSON_THROW_ON_ERROR ) );
			$offer = $update_callback( false, array( 'UpdateURI' => $update_uri ), $plugin_key, array() );
			self::assertIsArray( $offer );
			self::assertSame( $package, $offer['package'] ?? null );
			self::assertSame( $digest, $offer['sha256'] ?? null );
			$metadata_request = end( $GLOBALS['pwsec_console_requests'] );
			self::assertSame( 'https://console.presswow.com/wp-json/presswow-console/v1/plugins/presswow-security/update', $metadata_request['url'] ?? null );
			self::assertSame( 'Basic ' . base64_encode( 'security-user:security-license' ), $metadata_request['args']['headers']['Authorization'] ?? null );

			$GLOBALS['pwsec_console_responses'][] = array( 'body' => json_encode( $details, JSON_THROW_ON_ERROR ) );
			$information = $details_callback( false, 'plugin_information', (object) array( 'slug' => $slug ) );
			self::assertIsObject( $information );
			self::assertSame( 'PressWOW Security & Privacy', $information->name ?? null );
			self::assertSame( $package, $information->download_link ?? null );

			$request_count = count( $GLOBALS['pwsec_console_requests'] );
			self::assertInstanceOf( \WP_Error::class, $download_callback( false, 'https://example.com/package.zip?sha256=' . $digest, null, array( 'plugin' => $plugin_key ) ) );
			self::assertInstanceOf( \WP_Error::class, $download_callback( false, $package . '&sha256=' . $digest, null, array( 'plugin' => $plugin_key ) ) );
			self::assertCount( $request_count, $GLOBALS['pwsec_console_requests'] );

			$GLOBALS['pwsec_console_update_plugins'] = (object) array(
				'response' => array(
					$plugin_key => (object) array( 'package' => $package, 'new_version' => '0.8.0', 'sha256' => $digest ),
				),
			);
			$GLOBALS['pwsec_console_responses'][] = array( 'body_bytes' => $bytes );
			$downloaded = $download_callback( false, $package, null, array( 'plugin' => $plugin_key ) );
			self::assertIsString( $downloaded );
			self::assertSame( $bytes, file_get_contents( $downloaded ) );
			$package_request = end( $GLOBALS['pwsec_console_requests'] );
			self::assertTrue( $package_request['args']['stream'] ?? false );
			self::assertSame( 0, $package_request['args']['redirection'] ?? null );
			self::assertSame( $downloaded, $package_request['args']['filename'] ?? null );
			unlink( $downloaded );

			$GLOBALS['pwsec_console_responses'][] = array( 'body_bytes' => 'tampered package' );
			$digest_error = $download_callback( false, $package, null, array( 'plugin' => $plugin_key ) );
			$partial      = end( $GLOBALS['pwsec_console_temporary_files'] );
			self::assertInstanceOf( \WP_Error::class, $digest_error );
			self::assertSame( 'presswow_console_package_digest_mismatch', $digest_error->get_error_code() );
			self::assertFileDoesNotExist( $partial );

			$GLOBALS['pwsec_console_responses'][] = new \WP_Error( 'unsafe_upstream', 'Unsafe upstream detail.' );
			$request_error = $download_callback( false, $package, null, array( 'plugin' => $plugin_key ) );
			$partial       = end( $GLOBALS['pwsec_console_temporary_files'] );
			self::assertInstanceOf( \WP_Error::class, $request_error );
			self::assertSame( 'presswow_console_package_request_failed', $request_error->get_error_code() );
			self::assertSame( 'The plugin package could not be downloaded.', $request_error->get_error_message() );
			self::assertFileDoesNotExist( $partial );
		}
	}
}
