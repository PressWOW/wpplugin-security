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
use WP_REST_Controller;
use WP_REST_Request;
use WP_REST_Response;

final class Auth_Controller extends WP_REST_Controller {

	private const NAMESPACE = 'pwsec/v1';

	private bool $registered = false;

	public function __construct(
		private readonly WebAuthn_Service $webauthn,
		private readonly Login_Session $login_session,
		private readonly ?Rate_Limiter $limiter = null,
	) {
		$this->namespace = self::NAMESPACE;
		$this->rest_base = 'passkeys/authentication';
	}

	public function register_hooks(): void {
		if ( $this->registered ) {
			return;
		}

		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		$this->registered = true;
	}

	public function register_routes(): void {
		register_rest_route(
			$this->namespace,
			'/' . $this->rest_base . '/start',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'start' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'remember' => array(
						'type'     => 'boolean',
						'required' => false,
					),
					'redirect' => array(
						'type'     => 'string',
						'required' => false,
					),
				),
			)
		);
		register_rest_route(
			$this->namespace,
			'/' . $this->rest_base . '/finish',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'finish' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'token'    => array(
						'type'     => 'string',
						'required' => false,
					),
					'response' => array(
						'type'     => 'object',
						'required' => false,
					),
				),
			)
		);
	}

	public function start( WP_REST_Request $request ): WP_REST_Response {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_START );
		if ( null !== $limited ) {
			return $limited;
		}

		if ( ! $this->is_allowed_origin( $request ) ) {
			return $this->failure();
		}

		$data = Rest_Helpers::decode_json_object( $request );
		if (
			null === $data
			|| array() !== array_diff( array_keys( $data ), array( 'remember', 'redirect' ) )
		) {
			return $this->failure();
		}

		$remember = $data['remember'] ?? true;
		$redirect = $data['redirect'] ?? '';
		if ( ! is_bool( $remember ) || ! is_string( $redirect ) ) {
			return $this->failure();
		}

		try {
			return Rest_Helpers::no_store( $this->webauthn->start_authentication( $remember, $redirect ) );
		} catch ( Throwable ) {
			return $this->failure();
		}
	}

	public function finish( WP_REST_Request $request ): WP_REST_Response {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
		if ( null !== $limited ) {
			return $limited;
		}

		if ( ! $this->is_allowed_origin( $request ) ) {
			return $this->failure();
		}

		$parsed = Rest_Helpers::decode_ceremony_finish( $request );
		if ( null === $parsed ) {
			return $this->failure();
		}

		try {
			$verified = $this->webauthn->finish_authentication( $parsed['token'], $parsed['response'] );
			$redirect = $this->login_session->sign_in(
				$verified['user'],
				$verified['credential'],
				$verified['remember'],
				$verified['redirect']
			);

			return Rest_Helpers::no_store( array( 'redirect' => $redirect ) );
		} catch ( Throwable ) {
			return $this->failure();
		}
	}

	private function is_allowed_origin( WP_REST_Request $request ): bool {
		$origin = $request->get_header( 'origin' );
		if ( null === $origin ) {
			return true;
		}

		$normalized = strtolower( trim( $origin ) );
		return '' !== $normalized && hash_equals( $this->webauthn->policy()->origin, $normalized );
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
