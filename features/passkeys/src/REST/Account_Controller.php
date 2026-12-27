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
use PressWOW\Security\Features\Passkeys\Rate_Limiter;
use PressWOW\Security\Features\Passkeys\Recent_Auth;
use PressWOW\Security\Features\Passkeys\WebAuthn_Service;
use Throwable;
use WP_Error;
use WP_REST_Controller;
use WP_REST_Request;
use WP_REST_Response;
use WP_User;

final class Account_Controller extends WP_REST_Controller {

	private const NAMESPACE = 'pwsec/v1';

	private bool $registered = false;

	public function __construct(
		private readonly Credential_Store $credentials,
		private readonly WebAuthn_Service $webauthn,
		private readonly Recent_Auth $recent_auth,
		private readonly ?Rate_Limiter $limiter = null,
	) {
		$this->namespace = self::NAMESPACE;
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
			'/passkeys/registration/start',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'start_registration' ),
				'permission_callback' => array( $this, 'permission_current_user' ),
				'args'                => array(
					'label' => array(
						'type'     => 'string',
						'required' => false,
					),
				),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/registration/finish',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'finish_registration' ),
				'permission_callback' => array( $this, 'permission_current_user' ),
				'args'                => self::ceremony_finish_args(),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/credentials/(?P<user_id>[1-9][0-9]*)',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'list_credentials' ),
				'permission_callback' => array( $this, 'permission_target_user' ),
				'args'                => array(
					'user_id' => array(
						'type'     => 'integer',
						'required' => true,
						'minimum'  => 1,
					),
				),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/credentials/(?P<user_id>[1-9][0-9]*)/(?P<credential_id>[1-9][0-9]*)/rename',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rename_credential' ),
				'permission_callback' => array( $this, 'permission_self_only' ),
				'args'                => array_merge(
					self::credential_target_args(),
					array(
						'label' => array(
							'type'     => 'string',
							'required' => false,
						),
					)
				),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/credentials/(?P<user_id>[1-9][0-9]*)/(?P<credential_id>[1-9][0-9]*)/delete',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'delete_credential' ),
				'permission_callback' => array( $this, 'permission_target_user' ),
				'args'                => self::credential_target_args(),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/recent-authentication/password',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'confirm_password' ),
				'permission_callback' => array( $this, 'permission_current_user' ),
				'args'                => array(
					'password' => array(
						'type'     => 'string',
						'required' => false,
					),
				),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/recent-authentication/passkey/start',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'start_recent_passkey' ),
				'permission_callback' => array( $this, 'permission_current_user' ),
				'args'                => array(),
			)
		);
		register_rest_route(
			$this->namespace,
			'/passkeys/recent-authentication/passkey/finish',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'finish_recent_passkey' ),
				'permission_callback' => array( $this, 'permission_current_user' ),
				'args'                => self::ceremony_finish_args(),
			)
		);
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

		if ( get_current_user_id() !== (int) $request['user_id'] ) {
			return new WP_Error(
				'pwsec_forbidden',
				__( 'You are not allowed to rename this passkey.', 'presswow-security' ),
				array( 'status' => 403 )
			);
		}

		return true;
	}

	public function start_registration( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
		if ( null !== $limited ) {
			return $limited;
		}

		$data = Rest_Helpers::decode_json_object( $request );
		if ( null === $data || array() !== array_diff( array_keys( $data ), array( 'label' ) ) ) {
			return $this->generic_error();
		}
		$label = $data['label'] ?? '';
		if ( ! is_string( $label ) ) {
			return $this->generic_error();
		}

		try {
			$user = wp_get_current_user();
			if ( ! $user instanceof WP_User || $user->ID < 1 ) {
				return $this->generic_error( 'pwsec_not_authenticated', 401 );
			}
			if ( ! $this->recent_auth->is_recent( $user->ID ) ) {
				return $this->generic_error( 'pwsec_recent_authentication_required', 403 );
			}
			$started = $this->webauthn->start_registration(
				$user,
				$this->recent_auth->current_session_binding(),
				$label
			);

			return Rest_Helpers::no_store( $started );
		} catch ( Throwable ) {
			return $this->generic_error();
		}
	}

	public function finish_registration( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
		if ( null !== $limited ) {
			return $limited;
		}

		$parsed = Rest_Helpers::decode_ceremony_finish( $request );
		if ( null === $parsed ) {
			return $this->generic_error();
		}

		try {
			$user = wp_get_current_user();
			if ( ! $user instanceof WP_User || $user->ID < 1 ) {
				return $this->generic_error( 'pwsec_not_authenticated', 401 );
			}
			if ( ! $this->recent_auth->is_recent( $user->ID ) ) {
				return $this->generic_error( 'pwsec_recent_authentication_required', 403 );
			}
			$credential = $this->webauthn->finish_registration(
				$user,
				$this->recent_auth->current_session_binding(),
				$parsed['token'],
				$parsed['response']
			);

			return Rest_Helpers::no_store(
				array(
					'id'      => (int) $credential->id,
					'message' => __( 'Passkey added.', 'presswow-security' ),
				),
				201
			);
		} catch ( Throwable ) {
			return $this->generic_error();
		}
	}

	public function list_credentials( WP_REST_Request $request ): WP_REST_Response {
		$user_id = (int) $request['user_id'];
		$items   = array_map(
			static fn( Credential $credential ): array => self::present( $credential ),
			$this->credentials->find_by_user( $user_id )
		);

		return Rest_Helpers::no_store( array( 'credentials' => $items ) );
	}

	public function rename_credential( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$data = Rest_Helpers::decode_json_object( $request );
		if (
			null === $data
			|| array( 'label' ) !== array_keys( $data )
			|| ! is_string( $data['label'] )
		) {
			return $this->generic_error();
		}

		$user_id       = (int) $request['user_id'];
		$credential_id = (int) $request['credential_id'];
		$label         = sanitize_text_field( $data['label'] );
		if ( mb_strlen( $label ) > 100 ) {
			return $this->generic_error();
		}

		try {
			if ( ! $this->recent_auth->is_recent( get_current_user_id() ) ) {
				return $this->generic_error( 'pwsec_recent_authentication_required', 403 );
			}
			$renamed = $this->credentials->rename_for_user( $credential_id, $user_id, $label );
			if ( null === $renamed ) {
				return $this->generic_error( 'pwsec_credential_unavailable', 404 );
			}
			if ( $renamed ) {
				/**
				 * Fires when a passkey label changes.
				 *
				 * @param int $user_id   WordPress user ID that owns the credential.
				 * @param int $record_id Credential record ID.
				 */
				do_action( 'pwsec_passkey_renamed', $user_id, $credential_id );
			}
			return Rest_Helpers::no_store(
				array( 'message' => __( 'Passkey renamed.', 'presswow-security' ) )
			);
		} catch ( Throwable ) {
			return $this->generic_error();
		}
	}

	public function delete_credential( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$data = Rest_Helpers::decode_json_object( $request );
		if ( null === $data || array() !== $data ) {
			return $this->generic_error();
		}

		$actor_id      = get_current_user_id();
		$user_id       = (int) $request['user_id'];
		$credential_id = (int) $request['credential_id'];

		try {
			if ( $actor_id === $user_id && ! $this->recent_auth->is_recent( $actor_id ) ) {
				return $this->generic_error( 'pwsec_recent_authentication_required', 403 );
			}
			if ( ! $this->credentials->delete_for_user( $credential_id, $user_id ) ) {
				return $this->generic_error( 'pwsec_credential_unavailable', 404 );
			}

			/**
			 * Fires after a passkey credential is deleted.
			 *
			 * @param int $user_id       WordPress user ID that owned the credential.
			 * @param int $record_id     Deleted credential record ID.
			 * @param int $actor_user_id WordPress user ID that deleted the credential.
			 */
			do_action( 'pwsec_passkey_deleted', $user_id, $credential_id, $actor_id );

			return Rest_Helpers::no_store(
				array( 'message' => __( 'Passkey deleted.', 'presswow-security' ) )
			);
		} catch ( Throwable ) {
			return $this->generic_error();
		}
	}

	public function confirm_password( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
		if ( null !== $limited ) {
			return $limited;
		}

		$data = Rest_Helpers::decode_json_object( $request );
		if (
			null === $data
			|| array( 'password' ) !== array_keys( $data )
			|| ! is_string( $data['password'] )
		) {
			return $this->generic_error();
		}

		try {
			$user = wp_get_current_user();
			if ( ! $user instanceof WP_User || $user->ID < 1 ) {
				return $this->generic_error( 'pwsec_not_authenticated', 401 );
			}
			$this->recent_auth->confirm_password( $user, $data['password'] );
			return Rest_Helpers::no_store(
				array( 'message' => __( 'Authentication confirmed.', 'presswow-security' ) )
			);
		} catch ( Throwable ) {
			return $this->generic_error( 'pwsec_authentication_failed', 403 );
		}
	}

	public function start_recent_passkey( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
		if ( null !== $limited ) {
			return $limited;
		}

		$data = Rest_Helpers::decode_json_object( $request );
		if ( null === $data || array() !== $data ) {
			return $this->generic_error();
		}

		try {
			$user = wp_get_current_user();
			if ( ! $user instanceof WP_User || $user->ID < 1 ) {
				return $this->generic_error( 'pwsec_not_authenticated', 401 );
			}
			return Rest_Helpers::no_store(
				$this->webauthn->start_recent_authentication(
					$user,
					$this->recent_auth->current_session_binding()
				)
			);
		} catch ( Throwable ) {
			return $this->generic_error( 'pwsec_authentication_failed', 403 );
		}
	}

	public function finish_recent_passkey( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$limited = Rest_Helpers::consume_limit( $this->limiter, Rate_Limiter::AUTHENTICATION_FINISH );
		if ( null !== $limited ) {
			return $limited;
		}

		$parsed = Rest_Helpers::decode_ceremony_finish( $request );
		if ( null === $parsed ) {
			return $this->generic_error();
		}

		try {
			$user = wp_get_current_user();
			if ( ! $user instanceof WP_User || $user->ID < 1 ) {
				return $this->generic_error( 'pwsec_not_authenticated', 401 );
			}
			$this->webauthn->finish_recent_authentication(
				$user,
				$this->recent_auth->current_session_binding(),
				$parsed['token'],
				$parsed['response']
			);
			$this->recent_auth->establish( $user->ID );
			return Rest_Helpers::no_store(
				array( 'message' => __( 'Authentication confirmed.', 'presswow-security' ) )
			);
		} catch ( Throwable ) {
			return $this->generic_error( 'pwsec_authentication_failed', 403 );
		}
	}

	private function can_edit_user( int $user_id ): true|WP_Error {
		if ( ! is_user_logged_in() ) {
			return new WP_Error(
				'pwsec_not_authenticated',
				__( 'Authentication is required.', 'presswow-security' ),
				array( 'status' => 401 )
			);
		}

		if ( $user_id < 1 || ! current_user_can( 'edit_user', $user_id ) ) {
			return new WP_Error(
				'pwsec_forbidden',
				__( 'You are not allowed to manage these passkeys.', 'presswow-security' ),
				array( 'status' => 403 )
			);
		}

		return true;
	}

	private function generic_error(
		string $code = 'pwsec_request_failed',
		int $status = 400,
	): WP_Error {
		return new WP_Error(
			$code,
			__( 'The passkey request could not be completed.', 'presswow-security' ),
			array( 'status' => $status )
		);
	}

	/**
	 * @return array<string, array<string, mixed>>
	 */
	private static function ceremony_finish_args(): array {
		return array(
			'token'    => array(
				'type'     => 'string',
				'required' => false,
			),
			'response' => array(
				'type'     => 'object',
				'required' => false,
			),
		);
	}

	/**
	 * @return array<string, array<string, mixed>>
	 */
	private static function credential_target_args(): array {
		return array(
			'user_id'       => array(
				'type'     => 'integer',
				'required' => true,
				'minimum'  => 1,
			),
			'credential_id' => array(
				'type'     => 'integer',
				'required' => true,
				'minimum'  => 1,
			),
		);
	}

	/**
	 * @return array{id: int, label: string, created_at: string, last_used_at: ?string, authenticator: string}
	 */
	private static function present( Credential $credential ): array {
		$description = match ( $credential->authenticator_attachment ) {
			'platform'       => __( 'Device passkey', 'presswow-security' ),
			'cross-platform' => __( 'Security key or nearby device', 'presswow-security' ),
			default          => __( 'Passkey', 'presswow-security' ),
		};

		return array(
			'id'            => (int) $credential->id,
			'label'         => $credential->label,
			'created_at'    => $credential->created_at->format( DATE_ATOM ),
			'last_used_at'  => $credential->last_used_at?->format( DATE_ATOM ),
			'authenticator' => $description,
		);
	}
}
