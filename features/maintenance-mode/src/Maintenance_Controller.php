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
	 * @param Closure(string,string,array<string,mixed>):bool|null $cookie_writer
	 * @param Closure(string):void|null                            $header_writer
	 * @param Closure():void|null                                  $nocache_writer
	 */
	public function __construct(
		private readonly Settings $settings,
		?Closure $cookie_writer = null,
		?Closure $header_writer = null,
		?Closure $nocache_writer = null,
	) {
		$this->cookie_writer  = $cookie_writer ?? static fn( string $n, string $v, array $o ): bool => setcookie( $n, $v, $o );
		$this->header_writer  = $header_writer ?? static function ( string $header ): void {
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
		if (
			( null !== $result && true !== $result )
			|| ( true === $result && is_user_logged_in() )
			|| ! $this->settings->is_enabled()
			|| $this->is_passkeys_authentication_route()
			|| $this->should_bypass()
		) {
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

	public function add_rest_headers( mixed $response, mixed $server = null, mixed $request = null ): mixed {
		unset( $server, $request );
		if ( ! $response instanceof WP_HTTP_Response || 503 !== $response->get_status() ) {
			return $response;
		}

		$data = $response->get_data();
		if ( ! is_array( $data ) || ! is_array( $data['data'] ?? null ) || true !== ( $data['data'][ self::ERROR_MARKER ] ?? null ) ) {
			return $response;
		}

		unset( $data['data'][ self::ERROR_MARKER ] );
		$response->set_data( $data );
		$response->header( 'Retry-After', (string) $this->settings->get_retry_after() );
		$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		$response->header( 'Pragma', 'no-cache' );

		return $response;
	}

	public function filter_xmlrpc_enabled( mixed $enabled ): bool {
		return ( ! $this->settings->is_enabled() || $this->should_bypass() ) && (bool) $enabled;
	}

	/** @return array<string, mixed> */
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
		return null !== $route && in_array( strtolower( '/' . trim( $route, '/' ) ), self::PASSKEYS_AUTH_ROUTES, true );
	}

	private function resolve_rest_route(): ?string {
		$wp = $GLOBALS['wp'] ?? null;
		if ( $wp instanceof WP && is_string( $wp->query_vars['rest_route'] ?? null ) && '' !== $wp->query_vars['rest_route'] ) {
			return $wp->query_vars['rest_route'];
		}

		$raw_uri      = is_string( $_SERVER['REQUEST_URI'] ?? null ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$request_path = '' !== $raw_uri ? wp_parse_url( $raw_uri, PHP_URL_PATH ) : null;
		$prefix       = trim( rest_get_url_prefix(), '/' );
		if ( is_string( $request_path ) && '' !== $request_path && '' !== $prefix ) {
			$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
			$home_base = is_string( $home_path ) ? rtrim( $home_path, '/' ) : '';
			foreach ( array( $home_base . '/' . $prefix, $home_base . '/index.php/' . $prefix ) as $rest_base ) {
				if ( str_starts_with( $request_path, $rest_base . '/' ) ) {
					return substr( $request_path, strlen( $rest_base ) );
				}
			}
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only route inspection for anonymous passkey login exemption.
		$raw_rest_route = $_GET['rest_route'] ?? null;
		return is_string( $raw_rest_route ) && '' !== trim( wp_unslash( $raw_rest_route ) )
		? (string) wp_unslash( $raw_rest_route )
		: null;
	}

	private function should_bypass(): bool {
		if ( is_user_logged_in() ) {
			return true;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Presence-only convenience bypass; grants no privileged capability.
		if ( array_key_exists( $this->settings->get_bypass_parameter(), $_GET ) || (bool) apply_filters( 'pwsec_maintenance_mode_should_bypass', false ) ) {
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
			return true;
		}

		return array_key_exists( self::COOKIE_NAME, $_COOKIE );
	}
}
