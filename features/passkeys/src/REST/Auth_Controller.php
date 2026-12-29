<?php
/**
 * Anonymous passkey login REST routes.
 *
 * @package PressWOW\Security\Features\Passkeys\REST
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys\REST;

use PressWOW\Security\Features\Passkeys\Login_Session;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;
use Throwable;
use WP_REST_Request;
use WP_REST_Response;

final class Auth_Controller {

	private const NAMESPACE = 'pwsec/v1';

	private const REST_BASE = '/passkeys/authentication/';

	private bool $registered = false;

	public function __construct(
		private readonly WebAuthn_Service $webauthn,
		private readonly Login_Session $login_session,
		private readonly ?Rate_Limiter $limiter = null,
	) {}

	public function register_hooks(): void {
		if ( $this->registered ) {
			return;
		}
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		$this->registered = true;
	}

	public function register_routes(): void {
		$opt_str = array(
			'type'     => 'string',
			'required' => false,
		);
		foreach (
			array(
				'start'  => array(
					'remember' => array(
						'type'     => 'boolean',
						'required' => false,
					),
					'redirect' => $opt_str,
				),
				'finish' => array(
					'token'    => $opt_str,
					'response' => array(
						'type'     => 'object',
						'required' => false,
					),
				),
			) as $action => $args
		) {
			register_rest_route(
				self::NAMESPACE,
				self::REST_BASE . $action,
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, $action ),
					'permission_callback' => '__return_true',
					'args'                => $args,
				)
			);
		}
	}

	public function start( WP_REST_Request $request ): WP_REST_Response {
		return $this->run_public(
			$request,
			Rate_Limiter::AUTHENTICATION_START,
			function ( WP_REST_Request $req ): WP_REST_Response {
				$data     = Rest_Helpers::decode_json_object( $req );
				$remember = $data['remember'] ?? true;
				$redirect = $data['redirect'] ?? '';
				if ( null === $data || array() !== array_diff( array_keys( $data ), array( 'remember', 'redirect' ) ) || ! is_bool( $remember ) || ! is_string( $redirect ) ) {
					return $this->failure();
				}
				return Rest_Helpers::no_store( $this->webauthn->start_authentication( $remember, $redirect ) );
			}
		);
	}

	public function finish( WP_REST_Request $request ): WP_REST_Response {
		return $this->run_public(
			$request,
			Rate_Limiter::AUTHENTICATION_FINISH,
			function ( WP_REST_Request $req ): WP_REST_Response {
				$parsed = Rest_Helpers::decode_ceremony_finish( $req );
				if ( null === $parsed ) {
					return $this->failure();
				}
				$verified = $this->webauthn->finish_authentication( $parsed['token'], $parsed['response'] );
				$redirect = $this->login_session->sign_in( $verified['user'], $verified['credential'], $verified['remember'], $verified['redirect'] );
				return Rest_Helpers::no_store( array( 'redirect' => $redirect ) );
			}
		);
	}

	/** @param callable(WP_REST_Request): WP_REST_Response $action */
	private function run_public( WP_REST_Request $request, string $bucket, callable $action ): WP_REST_Response {
		$limited = Rest_Helpers::consume_limit( $this->limiter, $bucket );
		if ( null !== $limited ) {
			return $limited;
		}

		$origin = $request->get_header( 'origin' );
		if ( null !== $origin ) {
			$normalized = strtolower( trim( $origin ) );
			if ( '' === $normalized || ! hash_equals( $this->webauthn->policy()->origin, $normalized ) ) {
				return $this->failure();
			}
		}

		try {
			return $action( $request );
		} catch ( Throwable ) {
			return $this->failure();
		}
	}

	private function failure(): WP_REST_Response {
		return Rest_Helpers::no_store(
			array(
				'code'    => 'pwsec_authentication_failed',
				'message' => __( 'The passkey request could not be completed.', 'presswow-security' ),
			),
			400
		);
	}
}
