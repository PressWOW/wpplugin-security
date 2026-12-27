<?php
/**
 * Maintenance Mode request enforcement.
 *
 * @package PressWOW\Security\Features\MaintenanceMode
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\MaintenanceMode;

use Closure;
use WP;
use WP_Error;
use WP_HTTP_Response;
use WP_Post;

final class Maintenance_Controller {

	private const COOKIE_NAME = 'pwsec_maintenance_bypass';

	private const ERROR_MARKER = 'pwsec_maintenance_mode';

	private const PASSKEYS_AUTH_ROUTES = array(
		'/pwsec/v1/passkeys/authentication/start',
		'/pwsec/v1/passkeys/authentication/finish',
	);

	private Closure $cookie_writer;

	private Closure $header_writer;

	private Closure $nocache_writer;

	/**
	 * @param Closure(string,string,array<string,mixed>):bool|null $cookie_writer Cookie writer override for tests.
	 * @param Closure(string):void|null                            $header_writer Header writer override for tests.
	 * @param Closure():void|null                                  $nocache_writer No-cache writer override for tests.
	 */
	public function __construct(
		private readonly Settings $settings,
		?Closure $cookie_writer = null,
		?Closure $header_writer = null,
		?Closure $nocache_writer = null,
	) {
		$this->cookie_writer  = $cookie_writer
		?? static fn( string $name, string $value, array $options ): bool => setcookie( $name, $value, $options );
		$this->header_writer  = $header_writer
		?? static function ( string $header ): void {
			header( $header, true );
		};
		$this->nocache_writer = $nocache_writer ?? static function (): void {
			nocache_headers();
		};
	}

	public function register_hooks(): void {
		add_action( 'template_redirect', array( $this, 'enforce_front_end' ), 0 );
		add_filter( 'rest_authentication_errors', array( $this, 'filter_rest_authentication' ), PHP_INT_MAX );
		add_filter( 'rest_post_dispatch', array( $this, 'add_rest_headers' ), 10, 3 );
		add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc_enabled' ) );
		add_action( 'init', array( $this, 'register_polylang_string' ) );
		add_filter( 'pwsec_secret_preview_link_query_args', array( $this, 'add_preview_link_bypass' ), 10, 2 );
	}

	public function enforce_front_end(): void {
		if ( ! $this->settings->is_enabled() || $this->should_bypass() ) {
			return;
		}

		( $this->nocache_writer )();
		( $this->header_writer )( 'Retry-After: ' . $this->settings->get_retry_after() );
		wp_die(
			esc_html( $this->settings->get_message() ),
			esc_html__( 'Maintenance', 'presswow-security' ),
			array(
				'response'  => 503,
				'back_link' => false,
			)
		);
	}

	public function filter_rest_authentication( mixed $result ): mixed {
		if ( null !== $result && true !== $result ) {
			return $result;
		}

		if ( true === $result && is_user_logged_in() ) {
			return $result;
		}

		if ( ! $this->settings->is_enabled() ) {
			return $result;
		}

		if ( $this->is_passkeys_authentication_route() ) {
			return $result;
		}

		if ( $this->should_bypass() ) {
			return $result;
		}

		return new WP_Error(
			'maintenance_mode',
			$this->settings->get_message(),
			array(
				'status'           => 503,
				self::ERROR_MARKER => true,
			)
		);
	}

	public function add_rest_headers(
		mixed $response,
		mixed $server = null,
		mixed $request = null,
	): mixed {
		unset( $server, $request );
		if ( ! $response instanceof WP_HTTP_Response ) {
			return $response;
		}

		$data       = $response->get_data();
		$error_data = is_array( $data ) ? ( $data['data'] ?? null ) : null;
		if (
			503 !== $response->get_status()
			|| ! is_array( $data )
			|| 'maintenance_mode' !== ( $data['code'] ?? null )
			|| ! is_array( $error_data )
			|| 503 !== ( $error_data['status'] ?? null )
			|| true !== ( $error_data[ self::ERROR_MARKER ] ?? null )
		) {
			return $response;
		}

		unset( $error_data[ self::ERROR_MARKER ] );
		$data['data'] = $error_data;
		$response->set_data( $data );
		$response->header( 'Retry-After', (string) $this->settings->get_retry_after() );
		$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		$response->header( 'Pragma', 'no-cache' );

		return $response;
	}

	public function filter_xmlrpc_enabled( mixed $enabled ): bool {
		if ( ! $this->settings->is_enabled() || $this->should_bypass() ) {
			return (bool) $enabled;
		}

		return false;
	}

	public function register_polylang_string(): void {
		if ( 'polylang' === $this->settings->get_multilingual_provider() && function_exists( 'pll_register_string' ) ) {
			pll_register_string(
				'pwsec_maintenance_mode_message',
				$this->settings->get_source_message(),
				'PressWOW Security & Privacy'
			);
		}
	}

	/**
	 * Append the configured bypass query parameter to generated preview links when Maintenance Mode is enabled.
	 *
	 * @param mixed $query_args Preview-link query arguments from earlier callbacks.
	 * @param mixed $post       Target post object.
	 * @return array<string, mixed>
	 */
	public function add_preview_link_bypass( mixed $query_args, mixed $post = null ): array {
		unset( $post );
		$query_args = is_array( $query_args ) ? $query_args : array();
		if ( $this->settings->is_enabled() ) {
			$query_args[ $this->settings->get_bypass_parameter() ] = '';
		}

		return $query_args;
	}

	private function is_passkeys_authentication_route(): bool {
		$route = $this->resolve_rest_route();
		if ( null === $route ) {
			return false;
		}

		$normalized = strtolower( '/' . trim( $route, '/' ) );

		return in_array( $normalized, self::PASSKEYS_AUTH_ROUTES, true );
	}

	private function resolve_rest_route(): ?string {
		$wp = $GLOBALS['wp'] ?? null;
		if ( $wp instanceof WP ) {
			$rest_route = $wp->query_vars['rest_route'] ?? null;
			if ( is_string( $rest_route ) && '' !== $rest_route ) {
				return $rest_route;
			}
		}

		$path_route = $this->rest_route_from_request_uri();
		if ( null !== $path_route ) {
			return $path_route;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only route inspection for anonymous passkey login exemption.
		$raw_rest_route = $_GET['rest_route'] ?? null;
		if ( is_string( $raw_rest_route ) && '' !== trim( wp_unslash( $raw_rest_route ) ) ) {
			return (string) wp_unslash( $raw_rest_route );
		}

		return null;
	}

	private function rest_route_from_request_uri(): ?string {
		$raw_request_uri = $_SERVER['REQUEST_URI'] ?? null;
		if ( ! is_string( $raw_request_uri ) || '' === $raw_request_uri ) {
			return null;
		}

		$request_path = wp_parse_url( (string) wp_unslash( $raw_request_uri ), PHP_URL_PATH );
		if ( ! is_string( $request_path ) || '' === $request_path ) {
			return null;
		}

		$prefix = trim( rest_get_url_prefix(), '/' );
		if ( '' === $prefix ) {
			return null;
		}

		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_base = is_string( $home_path ) ? rtrim( $home_path, '/' ) : '';
		foreach ( array( $home_base . '/' . $prefix, $home_base . '/index.php/' . $prefix ) as $rest_base ) {
			if ( str_starts_with( $request_path, $rest_base . '/' ) ) {
				return substr( $request_path, strlen( $rest_base ) );
			}
		}

		return null;
	}

	private function should_bypass(): bool {
		if ( is_user_logged_in() ) {
			return true;
		}

		// Presence is intentional. This visitor-controlled convenience bypass is not an authorization boundary.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- The parameter grants no privileged capability.
		if ( array_key_exists( $this->settings->get_bypass_parameter(), $_GET ) ) {
			$this->write_bypass_cookie();
			return true;
		}

		/**
		 * Filters whether the current anonymous request bypasses Maintenance Mode.
		 *
		 * Returning `true` sets the `pwsec_maintenance_bypass` session cookie.
		 *
		 * @param bool $should_bypass Whether the request should bypass maintenance mode.
		 */
		if ( (bool) apply_filters( 'pwsec_maintenance_mode_should_bypass', false ) ) {
			$this->write_bypass_cookie();
			return true;
		}

		return array_key_exists( self::COOKIE_NAME, $_COOKIE );
	}

	private function write_bypass_cookie(): void {
		( $this->cookie_writer )(
			self::COOKIE_NAME,
			'1',
			array(
				'expires'  => 0,
				'path'     => '/',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}
}
