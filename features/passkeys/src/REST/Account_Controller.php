<?php
/**
 * Authenticated passkey enrollment, confirmation, and credential-management REST routes.
 *
 * @package PressWOW\Security\Features\Passkeys\REST
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys\REST;

use PressWOW\Security\Features\Passkeys\Credential;
use PressWOW\Security\Features\Passkeys\Credential_Store;
use PressWOW\Security\Features\Passkeys\Profile_Page;
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\Recent_Auth;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;
use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_User;

final class Account_Controller {

	private const NAMESPACE = 'pwsec/v1';

	private bool $registered = false;

	public function __construct(
		private readonly Credential_Store $credentials,
		private readonly WebAuthn_Service $webauthn,
		private readonly Recent_Auth $recent_auth,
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
		$opt_str     = array(
			'type'     => 'string',
			'required' => false,
		);
		$finish_args = array(
			'token'    => $opt_str,
			'response' => array(
				'type'     => 'object',
				'required' => false,
			),
		);
		$id_arg      = array(
			'type'     => 'integer',
			'required' => true,
			'minimum'  => 1,
		);
		$target_args = array(
			'user_id'       => $id_arg,
			'credential_id' => $id_arg,
		);

		$routes = array(
			array( '/passkeys/registration/start', 'POST', 'start_registration', 'permission_current_user', array( 'label' => $opt_str ) ),
			array( '/passkeys/registration/finish', 'POST', 'finish_registration', 'permission_current_user', $finish_args ),
			array( '/passkeys/credentials/(?P<user_id>[1-9][0-9]*)', 'GET', 'list_credentials', 'permission_target_user', array( 'user_id' => $id_arg ) ),
			array( '/passkeys/credentials/(?P<user_id>[1-9][0-9]*)/(?P<credential_id>[1-9][0-9]*)/rename', 'POST', 'rename_credential', 'permission_self_only', $target_args + array( 'label' => $opt_str ) ),
			array( '/passkeys/credentials/(?P<user_id>[1-9][0-9]*)/(?P<credential_id>[1-9][0-9]*)/delete', 'POST', 'delete_credential', 'permission_target_user', $target_args ),
			array( '/passkeys/recent-authentication/password', 'POST', 'confirm_password', 'permission_current_user', array( 'password' => $opt_str ) ),
			array( '/passkeys/recent-authentication/passkey/start', 'POST', 'start_recent_passkey', 'permission_current_user', array() ),
			array( '/passkeys/recent-authentication/passkey/finish', 'POST', 'finish_recent_passkey', 'permission_current_user', $finish_args ),
		);

		foreach ( $routes as $config ) {
			register_rest_route(
				self::NAMESPACE,
				$config[0],
				array(
					'methods'             => $config[1],
					'callback'            => array( $this, $config[2] ),
					'permission_callback' => array( $this, $config[3] ),
					'args'                => $config[4],
				)
			);
		}
	}

	public function permission_current_user( WP_REST_Request $request ): true|WP_Error {
		unset( $request );
		return $this->can_edit_user( get_current_user_id() );
	}

	public function permission_target_user( WP_REST_Request $request ): true|WP_Error {
		return $this->can_edit_user( (int) $request['user_id'] );
	}

	public function permission_self_only( WP_REST_Request $request ): true|WP_Error {
		$permission = $this->permission_target_user( $request );
		if ( true !== $permission ) {
			return $permission;
		}
		return get_current_user_id() === (int) $request['user_id']
		? true
		: new WP_Error( 'pwsec_forbidden', __( 'You are not allowed to rename this passkey.', 'presswow-security' ), array( 'status' => 403 ) );
	}

	public function start_registration( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		return $this->handle_for_user(
			$request,
			true,
			true,
			'pwsec_request_failed',
			400,
			static function ( WP_REST_Request $req ): ?array {
				$data = Rest_Helpers::decode_json_object( $req );
				return null !== $data && array() === array_diff( array_keys( $data ), array( 'label' ) ) && is_string( $data['label'] ?? '' ) ? $data : null;
			},
			fn( WP_User $user, array $data ): WP_REST_Response => Rest_Helpers::no_store(
				$this->webauthn->start_registration( $user, $this->recent_auth->current_session_binding(), (string) ( $data['label'] ?? '' ) )
			)
		);
	}

	public function finish_registration( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		return $this->handle_for_user(
			$request,
			true,
			true,
			'pwsec_request_failed',
			400,
			Rest_Helpers::decode_ceremony_finish( ... ),
			function ( WP_User $user, array $parsed ): WP_REST_Response {
				$credential = $this->webauthn->finish_registration( $user, $this->recent_auth->current_session_binding(), $parsed['token'], $parsed['response'] );
				return Rest_Helpers::no_store(
					array(
						'id'      => (int) $credential->id,
						'message' => __( 'Passkey added.', 'presswow-security' ),
					),
					201
				);
			}
		);
	}

	public function list_credentials( WP_REST_Request $request ): WP_REST_Response {
		$items = array_map(
			static fn( Credential $c ): array => array(
				'id'            => (int) $c->id,
				'label'         => $c->label,
				'created_at'    => $c->created_at->format( DATE_ATOM ),
				'last_used_at'  => $c->last_used_at?->format( DATE_ATOM ),
				'authenticator' => Profile_Page::authenticator_description( $c ),
			),
			$this->credentials->find_by_user( (int) $request['user_id'] )
		);
		return Rest_Helpers::no_store( array( 'credentials' => $items ) );
	}

	public function rename_credential( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$user_id       = (int) $request['user_id'];
		$credential_id = (int) $request['credential_id'];

		return $this->handle_for_user(
			$request,
			false,
			true,
			'pwsec_request_failed',
			400,
			static function ( WP_REST_Request $req ): ?array {
				$data  = Rest_Helpers::decode_json_object( $req );
				$label = null !== $data && array( 'label' ) === array_keys( $data ) && is_string( $data['label'] ) ? sanitize_text_field( $data['label'] ) : null;
				return null !== $label && mb_strlen( $label ) <= 100 ? array( 'label' => $label ) : null;
			},
			function ( WP_User $user, array $data ) use ( $user_id, $credential_id ): WP_REST_Response|WP_Error {
				unset( $user );
				$renamed = $this->credentials->rename_for_user( $credential_id, $user_id, $data['label'] );
				if ( null === $renamed ) {
					return $this->generic_error( 'pwsec_credential_unavailable', 404 );
				}
				if ( $renamed ) {
					do_action( 'pwsec_passkey_renamed', $user_id, $credential_id );
				}
				return Rest_Helpers::no_store( array( 'message' => __( 'Passkey renamed.', 'presswow-security' ) ) );
			}
		);
	}

	public function delete_credential( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$actor_id      = get_current_user_id();
		$user_id       = (int) $request['user_id'];
		$credential_id = (int) $request['credential_id'];

		return $this->handle_for_user(
			$request,
			false,
			$actor_id === $user_id,
			'pwsec_request_failed',
			400,
			static function ( WP_REST_Request $req ): ?array {
				$data = Rest_Helpers::decode_json_object( $req );
				return array() === $data ? $data : null;
			},
			function () use ( $actor_id, $user_id, $credential_id ): WP_REST_Response|WP_Error {
				if ( ! $this->credentials->delete_for_user( $credential_id, $user_id ) ) {
					return $this->generic_error( 'pwsec_credential_unavailable', 404 );
				}
				do_action( 'pwsec_passkey_deleted', $user_id, $credential_id, $actor_id );
				return Rest_Helpers::no_store( array( 'message' => __( 'Passkey deleted.', 'presswow-security' ) ) );
			}
		);
	}

	public function confirm_password( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		return $this->handle_for_user(
			$request,
			true,
			false,
			'pwsec_authentication_failed',
			403,
			static function ( WP_REST_Request $req ): ?array {
				$data = Rest_Helpers::decode_json_object( $req );
				return null !== $data && array( 'password' ) === array_keys( $data ) && is_string( $data['password'] ) ? $data : null;
			},
			function ( WP_User $user, array $data ): WP_REST_Response {
				$this->recent_auth->confirm_password( $user, $data['password'] );
				return Rest_Helpers::no_store( array( 'message' => __( 'Authentication confirmed.', 'presswow-security' ) ) );
			}
		);
	}

	public function start_recent_passkey( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		return $this->handle_for_user(
			$request,
			true,
			false,
			'pwsec_authentication_failed',
			403,
			static function ( WP_REST_Request $req ): ?array {
				$data = Rest_Helpers::decode_json_object( $req );
				return array() === $data ? $data : null;
			},
			fn( WP_User $user ): WP_REST_Response => Rest_Helpers::no_store(
				$this->webauthn->start_recent_authentication( $user, $this->recent_auth->current_session_binding() )
			)
		);
	}

	public function finish_recent_passkey( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		return $this->handle_for_user(
			$request,
			true,
			false,
			'pwsec_authentication_failed',
			403,
			Rest_Helpers::decode_ceremony_finish( ... ),
			function ( WP_User $user, array $parsed ): WP_REST_Response {
				$this->webauthn->finish_recent_authentication( $user, $this->recent_auth->current_session_binding(), $parsed['token'], $parsed['response'] );
				$this->recent_auth->establish( $user->ID );
				return Rest_Helpers::no_store( array( 'message' => __( 'Authentication confirmed.', 'presswow-security' ) ) );
			}
		);
	}

	/**
	 * @param callable(WP_REST_Request): ?array<string, mixed>                     $parse
	 * @param callable(WP_User, array<string, mixed>): (WP_REST_Response|WP_Error) $action
	 */
	private function handle_for_user(
		WP_REST_Request $request,
		bool $rate_limit,
		bool $require_recent,
		string $failure_code,
		int $failure_status,
		callable $parse,
		callable $action,
	): WP_REST_Response|WP_Error {
		if ( $rate_limit ) {
			$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
			if ( null !== $limited ) {
				return $limited;
			}
		}

		$payload = $parse( $request );
		if ( null === $payload ) {
			return $this->generic_error();
		}

		try {
			$user = wp_get_current_user();
			if ( ! $user instanceof WP_User || $user->ID < 1 ) {
				return $this->generic_error( 'pwsec_not_authenticated', 401 );
			}
			if ( $require_recent && ! $this->recent_auth->is_recent( $user->ID ) ) {
				return $this->generic_error( 'pwsec_recent_authentication_required', 403 );
			}
			return $action( $user, $payload );
		} catch ( Throwable ) {
			return $this->generic_error( $failure_code, $failure_status );
		}
	}

	private function can_edit_user( int $user_id ): true|WP_Error {
		if ( ! is_user_logged_in() ) {
			return new WP_Error( 'pwsec_not_authenticated', __( 'Authentication is required.', 'presswow-security' ), array( 'status' => 401 ) );
		}
		if ( $user_id < 1 || ! current_user_can( 'edit_user', $user_id ) ) {
			return new WP_Error( 'pwsec_forbidden', __( 'You are not allowed to manage these passkeys.', 'presswow-security' ), array( 'status' => 403 ) );
		}
		return true;
	}

	private function generic_error( string $code = 'pwsec_request_failed', int $status = 400 ): WP_Error {
		return new WP_Error( $code, __( 'The passkey request could not be completed.', 'presswow-security' ), array( 'status' => $status ) );
	}
}
