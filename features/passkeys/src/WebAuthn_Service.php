<?php
/**
 * WebAuthn registration and authentication ceremony service.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;
use PressWOW\Security\Features\Passkeys\REST\Rest_Helpers;
use PressWOW\Security\Vendor\CBOR\Decoder;
use PressWOW\Security\Vendor\CBOR\Normalizable;
use PressWOW\Security\Vendor\Cose\Algorithms;
use PressWOW\Security\Vendor\Cose\Algorithm\Manager;
use PressWOW\Security\Vendor\Cose\Algorithm\Signature\ECDSA\ES256;
use PressWOW\Security\Vendor\Cose\Algorithm\Signature\RSA\RS256;
use PressWOW\Security\Vendor\Cose\Key\Ec2Key;
use PressWOW\Security\Vendor\Cose\Key\Key;
use PressWOW\Security\Vendor\Cose\Key\RsaKey;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\SerializerInterface;
use PressWOW\Security\Vendor\Webauthn\AttestationStatement\AttestationStatementSupportManager;
use PressWOW\Security\Vendor\Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAssertionResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAssertionResponseValidator;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAttestationResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAttestationResponseValidator;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorSelectionCriteria;
use PressWOW\Security\Vendor\Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use PressWOW\Security\Vendor\Webauthn\CredentialRecord;
use PressWOW\Security\Vendor\Webauthn\Denormalizer\WebauthnSerializerFactory;
use PressWOW\Security\Vendor\Webauthn\Exception\CounterException;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredential;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialCreationOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialDescriptor;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialParameters;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRequestOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRpEntity;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialUserEntity;
use PressWOW\Security\Vendor\Webauthn\StringStream;
use stdClass;
use Throwable;
use WP_User;

final class WebAuthn_Service {

	public const PURPOSE_REGISTRATION = 'registration';

	public const PURPOSE_AUTHENTICATION = 'authentication';

	public const PURPOSE_RECENT_AUTHENTICATION = 'recent-authentication';

	public const MAX_START_BYTES = 4096;

	public const MAX_FINISH_BYTES = 65536;

	public const MAX_SCALAR_BYTES = 4096;

	public const MAX_REDIRECT_BYTES = 2048;

	private const DEFAULT_TIMEOUT = 120000;

	private const MAX_CREDENTIAL_SOURCE_BYTES = 1048576;

	private SerializerInterface $serializer;

	private AuthenticatorAttestationResponseValidator $attestation_validator;

	private AuthenticatorAssertionResponseValidator $assertion_validator;

	/**
	 * @var Closure(): int
	 */
	private Closure $now;

	/**
	 * @param Relying_Party_Policy  $policy      Canonical relying-party policy.
	 * @param Credential_Store      $credentials Passkey credential storage.
	 * @param Ceremony_Store        $ceremonies  One-use ceremony storage.
	 * @param (Closure(): int)|null $now         Optional UTC timestamp provider.
	 */
	public function __construct(
		private Relying_Party_Policy $policy,
		private Credential_Store $credentials,
		private Ceremony_Store $ceremonies,
		?Closure $now = null,
	) {
		$this->now = $now ?? static fn(): int => time();

		$attestation_manager = new AttestationStatementSupportManager(
			array( new NoneAttestationStatementSupport() )
		);
		$algorithm_manager   = Manager::create()->add( ES256::create(), RS256::create() );
		$step_factory        = new CeremonyStepManagerFactory();
		$step_factory->setAllowedOrigins( array( $policy->origin ), false );
		$step_factory->setAttestationStatementSupportManager( $attestation_manager );
		$step_factory->setAlgorithmManager( $algorithm_manager );

		$this->serializer            = ( new WebauthnSerializerFactory( $attestation_manager ) )->create();
		$this->attestation_validator = new AuthenticatorAttestationResponseValidator(
			$step_factory->creationCeremony()
		);
		$this->assertion_validator   = new AuthenticatorAssertionResponseValidator(
			$step_factory->requestCeremony()
		);
	}

	public function policy(): Relying_Party_Policy {
		return $this->policy;
	}

	/**
	 * Parse and validate a bounded JSON finish payload from an HTTP request body.
	 *
	 * @return array<string, mixed>
	 */
	public static function parse_finish_json( string $json, string $purpose ): array {
		$trimmed = trim( $json );
		if (
			'' === $trimmed
			|| strlen( $json ) > self::MAX_FINISH_BYTES
			|| ! str_starts_with( $trimmed, '{' )
			|| ! str_ends_with( $trimmed, '}' )
		) {
			throw new Passkey_Exception( 'The passkey request is invalid.' );
		}

		try {
			$object = Rest_Helpers::decode_object_tree( $json, 32 );
		} catch ( JsonException $exception ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Cause is chained internally and never output.
			throw new Passkey_Exception( 'The passkey request is invalid.', 0, $exception );
		}

		if (
			null === $object
			|| (
				property_exists( $object, 'clientExtensionResults' )
				// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- WebAuthn JSON property name.
				&& ! ( $object->clientExtensionResults instanceof stdClass )
			)
		) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}

		$data = Rest_Helpers::object_to_array( $object );
		self::validate_payload_tree( $data, $purpose );

		return $data;
	}

	/**
	 * Validate a WebAuthn ceremony response array without rejecting harmless WebAuthn L2/L3 extensions.
	 *
	 * @param array<string, mixed> $data    Decoded credential response payload.
	 * @param string               $purpose 'registration' or 'authentication'.
	 */
	public static function validate_payload_tree( array $data, string $purpose ): void {
		if ( ! in_array( $purpose, array( self::PURPOSE_REGISTRATION, self::PURPOSE_AUTHENTICATION ), true ) ) {
			throw new Passkey_Exception( 'The passkey response purpose is invalid.' );
		}

		self::assert_bounded_tree( $data );

		self::assert_non_empty_bounded_string( $data['id'] ?? null );
		self::assert_non_empty_bounded_string( $data['rawId'] ?? null );
		if ( 'public-key' !== ( $data['type'] ?? null ) ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}

		if ( array_key_exists( 'clientExtensionResults', $data ) ) {
			$extensions = $data['clientExtensionResults'];
			if ( ! is_array( $extensions ) || ( array() !== $extensions && array_is_list( $extensions ) ) ) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}
		}

		$response = $data['response'] ?? null;
		if ( ! is_array( $response ) || array() === $response || array_is_list( $response ) ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}

		self::assert_non_empty_bounded_string( $response['clientDataJSON'] ?? null );

		if ( self::PURPOSE_REGISTRATION === $purpose ) {
			self::assert_non_empty_bounded_string( $response['attestationObject'] ?? null, self::MAX_FINISH_BYTES );
			if ( array_key_exists( 'transports', $response ) && null !== $response['transports'] ) {
				if ( ! is_array( $response['transports'] ) || ! array_is_list( $response['transports'] ) ) {
					throw new Passkey_Exception( 'The passkey response is invalid.' );
				}
				foreach ( $response['transports'] as $transport ) {
					self::assert_bounded_string( $transport );
				}
			}
			return;
		}

		self::assert_non_empty_bounded_string( $response['authenticatorData'] ?? null );
		self::assert_non_empty_bounded_string( $response['signature'] ?? null );
		if ( array_key_exists( 'userHandle', $response ) ) {
			self::assert_bounded_string( $response['userHandle'], true );
		}
	}

	/**
	 * Start a passkey registration ceremony for the current user.
	 *
	 * @return array{token: string, options: array<string, mixed>}
	 */
	public function start_registration( WP_User $user, string $session_binding, string $label = '' ): array {
		$this->assert_current_user( $user );
		$clean_label = self::sanitize_label( $label );
		$handle      = $this->credentials->get_or_create_user_handle( $user->ID );
		$exclude     = array_map(
			static fn( Credential $credential ): PublicKeyCredentialDescriptor => new PublicKeyCredentialDescriptor(
				PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
				$credential->credential_id,
				$credential->transports
			),
			$this->credentials->find_by_user( $user->ID )
		);

		$display_name = trim( (string) $user->display_name );
		if ( '' === $display_name ) {
			$display_name = (string) $user->user_login;
		}

		$options = new PublicKeyCredentialCreationOptions(
			new PublicKeyCredentialRpEntity( $this->site_name(), $this->policy->relying_party_id ),
			new PublicKeyCredentialUserEntity( (string) $user->user_login, $handle, $display_name ),
			random_bytes( 32 ),
			array(
				PublicKeyCredentialParameters::createPk( -7 ),
				PublicKeyCredentialParameters::createPk( -257 ),
			),
			new AuthenticatorSelectionCriteria(
				null,
				AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
				AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED
			),
			PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
			$exclude,
			self::timeout( 'pwsec_passkey_creation_timeout' )
		);

		$options_json = $this->serialize_options( $options );
		$context_json = wp_json_encode( array( 'label' => $clean_label ) );
		if ( false === $context_json ) {
			throw new Passkey_Exception( 'The passkey ceremony could not be created.' );
		}

		$token = $this->ceremonies->create(
			self::PURPOSE_REGISTRATION,
			$user->ID,
			$session_binding,
			$this->policy->relying_party_id,
			$this->policy->origin,
			$options_json,
			$context_json
		);

		return array(
			'token'   => $token,
			'options' => $this->decode_options_array( $options_json ),
		);
	}

	/**
	 * Finish a passkey registration ceremony and persist the verified credential.
	 *
	 * @param array<string, mixed> $response_data Decoded WebAuthn attestation response.
	 */
	public function finish_registration(
		WP_User $user,
		string $session_binding,
		string $token,
		array $response_data,
	): Credential {
		$ceremony = $this->ceremonies->consume(
			$token,
			self::PURPOSE_REGISTRATION,
			$user->ID,
			$session_binding
		);
		if ( null === $ceremony ) {
			throw new Passkey_Exception( 'The passkey ceremony is invalid or expired.' );
		}

		// Third-party WebAuthn objects expose immutable camelCase properties matching the protocol model.
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		try {
			$this->assert_current_user( $user );
			$this->assert_policy_matches( $ceremony['relying_party_id'], $ceremony['origin'] );
			self::validate_payload_tree( $response_data, self::PURPOSE_REGISTRATION );

			$canonical_json  = $this->encode_canonical_response( $response_data, self::PURPOSE_REGISTRATION );
			$credential      = $this->serializer->deserialize( $canonical_json, PublicKeyCredential::class, 'json' );
			$options         = $this->serializer->deserialize(
				$ceremony['options'],
				PublicKeyCredentialCreationOptions::class,
				'json'
			);
			$expected_handle = $this->credentials->find_handle_by_user_id( $user->ID );

			if (
				! $credential instanceof PublicKeyCredential
				|| ! $credential->response instanceof AuthenticatorAttestationResponse
				|| ! $options instanceof PublicKeyCredentialCreationOptions
				|| PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY !== $credential->type
				|| null === $expected_handle
				|| ! hash_equals( $options->user->id, $expected_handle )
				|| $options->rp->id !== $ceremony['relying_party_id']
				|| PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE !== $options->attestation
				|| null === $options->authenticatorSelection
				|| AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED !== $options->authenticatorSelection->residentKey
				|| AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED !== $options->authenticatorSelection->userVerification
				|| array( -7, -257 ) !== array_column( $options->pubKeyCredParams, 'alg' )
			) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}

			self::assert_same_origin( $credential->response );

			$record = $this->attestation_validator->check(
				$credential->response,
				$options,
				$ceremony['relying_party_id']
			);
			if ( ! hash_equals( $credential->rawId, $record->publicKeyCredentialId ) ) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}

			self::assert_public_cose_key( $record );

			if ( null !== $this->credentials->find_by_credential_id( $record->publicKeyCredentialId ) ) {
				throw new Passkey_Exception( 'The passkey is already registered.' );
			}

			$context    = self::decode_json_object( $ceremony['context'] );
			$attachment = self::normalize_attachment( $response_data['authenticatorAttachment'] ?? null );
			$transports = array_values(
				array_intersect(
					array_unique( $record->transports ),
					PublicKeyCredentialDescriptor::AUTHENTICATOR_TRANSPORTS
				)
			);

			$stored = $this->credentials->add(
				new Credential(
					null,
					$user->ID,
					$record->publicKeyCredentialId,
					$this->serialize_credential_record( $record ),
					$record->counter,
					$transports,
					$attachment,
					true === $record->backupEligible,
					true === $record->backupStatus,
					$record->aaguid->toBinary(),
					is_string( $context['label'] ?? null ) ? $context['label'] : '',
					$this->utc_now()
				)
			);

			/**
			 * Fires after a passkey credential is registered.
			 *
			 * @param int $user_id   WordPress user ID.
			 * @param int $record_id Stored credential record ID.
			 */
			do_action( 'pwsec_passkey_registered', $user->ID, (int) $stored->id );

			return $stored;
		} catch ( Passkey_Exception $exception ) {
			throw $exception;
		} catch ( Throwable $exception ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Cause is chained internally and never output.
			throw new Passkey_Exception( 'The passkey response could not be verified.', 0, $exception );
		}
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}

	/**
	 * Start a usernameless passkey authentication ceremony.
	 *
	 * @return array{token: string, options: array<string, mixed>}
	 */
	public function start_authentication( bool $remember = true, string $redirect = '' ): array {
		if ( strlen( $redirect ) > self::MAX_REDIRECT_BYTES ) {
			throw new Passkey_Exception( 'The passkey request is invalid.' );
		}

		$options      = $this->request_options();
		$options_json = $this->serialize_options( $options );
		$context_json = wp_json_encode(
			array(
				'remember' => $remember,
				'redirect' => $redirect,
			)
		);
		if ( false === $context_json ) {
			throw new Passkey_Exception( 'The passkey ceremony could not be created.' );
		}

		$token = $this->ceremonies->create(
			self::PURPOSE_AUTHENTICATION,
			null,
			null,
			$this->policy->relying_party_id,
			$this->policy->origin,
			$options_json,
			$context_json
		);

		return array(
			'token'   => $token,
			'options' => $this->decode_options_array( $options_json ),
		);
	}

	/**
	 * Verify a usernameless passkey authentication ceremony.
	 *
	 * @param array<string, mixed> $response_data Decoded WebAuthn assertion response.
	 * @return array{user: WP_User, credential: Credential, remember: bool, redirect: string}
	 */
	public function finish_authentication( string $token, array $response_data ): array {
		$ceremony = $this->ceremonies->consume( $token, self::PURPOSE_AUTHENTICATION, null, null );
		if ( null === $ceremony ) {
			throw new Passkey_Exception( 'The passkey ceremony is invalid or expired.' );
		}

		$verified = $this->verify_assertion( $ceremony, $response_data, null );
		$context  = self::decode_json_object( $ceremony['context'] );
		$remember = $context['remember'] ?? null;
		$redirect = $context['redirect'] ?? null;
		if ( ! is_bool( $remember ) || ! is_string( $redirect ) || strlen( $redirect ) > self::MAX_REDIRECT_BYTES ) {
			throw new Passkey_Exception( 'The passkey ceremony context is invalid.' );
		}

		return array(
			'user'       => $verified['user'],
			'credential' => $verified['credential'],
			'remember'   => $remember,
			'redirect'   => $redirect,
		);
	}

	/**
	 * Start a session-bound recent-authentication passkey ceremony for the current user.
	 *
	 * @return array{token: string, options: array<string, mixed>}
	 */
	public function start_recent_authentication( WP_User $user, string $session_binding ): array {
		$this->assert_current_user( $user );

		$allow = array_map(
			static fn( Credential $credential ): PublicKeyCredentialDescriptor => new PublicKeyCredentialDescriptor(
				PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
				$credential->credential_id,
				$credential->transports
			),
			$this->credentials->find_by_user( $user->ID )
		);
		if ( array() === $allow ) {
			throw new Passkey_Exception( 'Authentication could not be confirmed.' );
		}

		$options_json = $this->serialize_options( $this->request_options( $allow ) );
		$token        = $this->ceremonies->create(
			self::PURPOSE_RECENT_AUTHENTICATION,
			$user->ID,
			$session_binding,
			$this->policy->relying_party_id,
			$this->policy->origin,
			$options_json,
			'{}'
		);

		return array(
			'token'   => $token,
			'options' => $this->decode_options_array( $options_json ),
		);
	}

	/**
	 * Verify a session-bound recent-authentication passkey ceremony for the current user.
	 *
	 * @param array<string, mixed> $response_data Decoded WebAuthn assertion response.
	 */
	public function finish_recent_authentication(
		WP_User $user,
		string $session_binding,
		string $token,
		array $response_data,
	): Credential {
		$this->assert_current_user( $user );

		$ceremony = $this->ceremonies->consume(
			$token,
			self::PURPOSE_RECENT_AUTHENTICATION,
			$user->ID,
			$session_binding
		);
		if ( null === $ceremony ) {
			throw new Passkey_Exception( 'The passkey ceremony is invalid or expired.' );
		}

		$verified = $this->verify_assertion( $ceremony, $response_data, $user->ID );
		if ( $verified['user']->ID !== $user->ID ) {
			throw new Passkey_Exception( 'Authentication could not be confirmed.' );
		}

		return $verified['credential'];
	}

	/**
	 * @param array{
	 *     purpose: string,
	 *     user_id: ?int,
	 *     relying_party_id: string,
	 *     origin: string,
	 *     options: string,
	 *     context: string,
	 *     created_at: DateTimeImmutable,
	 *     expires_at: DateTimeImmutable
	 * } $ceremony
	 * @param array<string, mixed> $response_data
	 * @return array{user: WP_User, credential: Credential}
	 */
	private function verify_assertion(
		array $ceremony,
		array $response_data,
		?int $expected_user_id,
	): array {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		try {
			$this->assert_policy_matches( $ceremony['relying_party_id'], $ceremony['origin'] );
			self::validate_payload_tree( $response_data, self::PURPOSE_AUTHENTICATION );

			$canonical_json = $this->encode_canonical_response( $response_data, self::PURPOSE_AUTHENTICATION );
			$public_key     = $this->serializer->deserialize( $canonical_json, PublicKeyCredential::class, 'json' );
			$options        = $this->serializer->deserialize(
				$ceremony['options'],
				PublicKeyCredentialRequestOptions::class,
				'json'
			);

			if (
				! $public_key instanceof PublicKeyCredential
				|| ! $public_key->response instanceof AuthenticatorAssertionResponse
				|| ! $options instanceof PublicKeyCredentialRequestOptions
				|| PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY !== $public_key->type
				|| $options->rpId !== $ceremony['relying_party_id']
				|| PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED !== $options->userVerification
				|| (
					null === $expected_user_id
					&& array() !== $options->allowCredentials
				)
				|| (
					null !== $expected_user_id
					&& (
						array() === $options->allowCredentials
						|| ! self::credential_is_allowed( $public_key->rawId, $options->allowCredentials )
					)
				)
			) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}

			$response = $public_key->response;
			self::assert_same_origin( $response );

			if (
				( null === $response->userHandle || '' === $response->userHandle )
				&& null === $expected_user_id
			) {
				throw new Passkey_Exception( 'The passkey user is invalid.' );
			}

			$credential = $this->credentials->find_by_credential_id( $public_key->rawId );
			if ( null === $credential || null === $credential->id ) {
				throw new Passkey_Exception( 'The passkey credential is unavailable.' );
			}
			if ( null !== $expected_user_id && $credential->user_id !== $expected_user_id ) {
				throw new Passkey_Exception( 'Authentication could not be confirmed.' );
			}

			$handle = $this->resolve_verified_user_handle( $response->userHandle, $credential, $expected_user_id );
			$record = $this->deserialize_credential_record( $credential->credential_source );
			$this->assert_stored_record( $credential, $handle, $record );
			$record->counter      = $credential->signature_counter;
			$record->backupStatus = $credential->backup_state;

			try {
				$validated = $this->assertion_validator->check(
					$record,
					$response,
					$options,
					$ceremony['relying_party_id'],
					null === $expected_user_id ? null : $handle
				);
			} catch ( CounterException $exception ) {
				/**
				 * Fires when a passkey assertion fails due to a regressed nonzero signature counter.
				 *
				 * @param int $user_id WordPress user ID that owns the credential.
				 */
				do_action( 'pwsec_passkey_counter_regression', $credential->user_id );
				// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Cause is chained internally and never output.
				throw new Passkey_Exception( 'The passkey signature counter regressed.', 0, $exception );
			}

			$user            = $this->allowed_user( $credential->user_id );
			$used_at         = $this->utc_now();
			$backup_eligible = true === $validated->backupEligible;
			$backup_state    = true === $validated->backupStatus;
			if (
				$backup_eligible !== $credential->backup_eligible
				|| ( $backup_state && ! $backup_eligible )
				|| ! $this->credentials->update_after_assertion(
					$credential->id,
					$credential->user_id,
					$credential->signature_counter,
					$credential->counter_revision,
					$validated->counter,
					$backup_eligible,
					$backup_state,
					$used_at
				)
			) {
				throw new Passkey_Exception( 'The passkey credential state changed.' );
			}

			$updated_credential = new Credential(
				$credential->id,
				$credential->user_id,
				$credential->credential_id,
				$credential->credential_source,
				$validated->counter,
				$credential->transports,
				$credential->authenticator_attachment,
				$backup_eligible,
				$backup_state,
				$credential->aaguid,
				$credential->label,
				$credential->created_at,
				$used_at,
				$credential->counter_revision + 1
			);

			return array(
				'user'       => $user,
				'credential' => $updated_credential,
			);
		} catch ( Passkey_Exception $exception ) {
			throw $exception;
		} catch ( Throwable $exception ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Cause is chained internally and never output.
			throw new Passkey_Exception( 'The passkey response could not be verified.', 0, $exception );
		}
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}

	/**
	 * @param array<PublicKeyCredentialDescriptor> $allow_credentials
	 */
	private function request_options( array $allow_credentials = array() ): PublicKeyCredentialRequestOptions {
		return new PublicKeyCredentialRequestOptions(
			random_bytes( 32 ),
			$this->policy->relying_party_id,
			$allow_credentials,
			PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
			self::timeout( 'pwsec_passkey_request_timeout' )
		);
	}

	private function serialize_options( PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options ): string {
		return $this->serializer->serialize(
			$options,
			'json',
			array( AbstractObjectNormalizer::SKIP_NULL_VALUES => true )
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function decode_options_array( string $json ): array {
		$decoded = json_decode( $json, true, 32, JSON_THROW_ON_ERROR );
		if ( ! is_array( $decoded ) || array_is_list( $decoded ) ) {
			throw new Passkey_Exception( 'The passkey ceremony options are invalid.' );
		}

		return $decoded;
	}

	private function serialize_credential_record( CredentialRecord $record ): string {
		$json = $this->serializer->serialize( $record, 'json' );
		if ( '' === $json || strlen( $json ) > self::MAX_CREDENTIAL_SOURCE_BYTES ) {
			throw new Passkey_Exception( 'The passkey credential could not be serialized.' );
		}

		return $json;
	}

	private function deserialize_credential_record( string $json ): CredentialRecord {
		if ( '' === $json || strlen( $json ) > self::MAX_CREDENTIAL_SOURCE_BYTES ) {
			throw new Passkey_Exception( 'The stored passkey credential is invalid.' );
		}

		$record = $this->serializer->deserialize( $json, CredentialRecord::class, 'json' );
		if ( ! $record instanceof CredentialRecord ) {
			throw new Passkey_Exception( 'The stored passkey credential is invalid.' );
		}

		return $record;
	}

	/**
	 * @param array<string, mixed> $data
	 */
	private function encode_canonical_response( array $data, string $purpose ): string {
		$raw_response = $data['response'];
		$canonical    = array(
			'id'       => $data['id'],
			'rawId'    => $data['rawId'],
			'type'     => $data['type'],
			'response' => array(
				'clientDataJSON' => $raw_response['clientDataJSON'],
			),
		);

		if ( self::PURPOSE_REGISTRATION === $purpose ) {
			$canonical['response']['attestationObject'] = $raw_response['attestationObject'];
			if ( isset( $raw_response['transports'] ) && is_array( $raw_response['transports'] ) ) {
				$canonical['response']['transports'] = $raw_response['transports'];
			}
		} else {
			$canonical['response']['authenticatorData'] = $raw_response['authenticatorData'];
			$canonical['response']['signature']         = $raw_response['signature'];
			$canonical['response']['userHandle']        = $raw_response['userHandle'] ?? null;
		}

		$encoded = wp_json_encode( $canonical );
		if ( false === $encoded ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}

		return $encoded;
	}

	private function assert_current_user( WP_User $user ): void {
		$stored = $user->ID > 0 ? get_userdata( $user->ID ) : false;
		if (
			! $stored instanceof WP_User
			|| $stored->ID !== $user->ID
			|| get_current_user_id() !== $user->ID
		) {
			throw new Passkey_Exception( 'The passkey user is unavailable.' );
		}
	}

	private function allowed_user( int $user_id ): WP_User {
		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User || $user->ID !== $user_id ) {
			throw new Passkey_Exception( 'The passkey user is unavailable.' );
		}

		$allowed = apply_filters( 'wp_authenticate_user', $user, '' );
		if (
			is_wp_error( $allowed )
			|| ! $allowed instanceof WP_User
			|| $allowed->ID !== $user->ID
		) {
			throw new Passkey_Exception( 'The passkey user is not allowed to authenticate.' );
		}

		return $allowed;
	}

	private function assert_policy_matches( string $relying_party_id, string $origin ): void {
		if (
			! hash_equals( $this->policy->relying_party_id, $relying_party_id )
			|| ! hash_equals( $this->policy->origin, $origin )
		) {
			throw new Passkey_Exception( 'The passkey relying-party policy changed.' );
		}
	}

	private function resolve_verified_user_handle(
		?string $response_handle,
		Credential $credential,
		?int $expected_user_id,
	): string {
		if ( null === $response_handle || '' === $response_handle ) {
			if ( null === $expected_user_id ) {
				throw new Passkey_Exception( 'The passkey user is invalid.' );
			}
			$stored_handle = $this->credentials->find_handle_by_user_id( $expected_user_id );
			if ( null === $stored_handle || $credential->user_id !== $expected_user_id ) {
				throw new Passkey_Exception( 'The passkey user is invalid.' );
			}
			return $stored_handle;
		}

		$owner_id      = $this->credentials->find_user_id_by_handle( $response_handle );
		$stored_handle = $this->credentials->find_handle_by_user_id( $credential->user_id );
		if (
			null === $owner_id
			|| null === $stored_handle
			|| $owner_id !== $credential->user_id
			|| ! hash_equals( $stored_handle, $response_handle )
		) {
			throw new Passkey_Exception( 'The passkey user is invalid.' );
		}

		return $stored_handle;
	}

	private function assert_stored_record(
		Credential $credential,
		string $user_handle,
		CredentialRecord $record,
	): void {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		if (
			! hash_equals( $credential->credential_id, $record->publicKeyCredentialId )
			|| ! hash_equals( $user_handle, $record->userHandle )
			|| ( true === $record->backupEligible ) !== $credential->backup_eligible
			|| null === $credential->aaguid
			|| ! hash_equals( $credential->aaguid, $record->aaguid->toBinary() )
		) {
			throw new Passkey_Exception( 'The stored passkey credential is inconsistent.' );
		}
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}

	private function site_name(): string {
		$name = trim( wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) );
		return '' === $name ? 'WordPress' : mb_substr( $name, 0, 100 );
	}

	private function utc_now(): DateTimeImmutable {
		return new DateTimeImmutable( '@' . ( $this->now )(), new DateTimeZone( 'UTC' ) );
	}

	private static function assert_same_origin( AuthenticatorResponse $response ): void {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		if (
			true === $response->clientDataJSON->crossOrigin
			|| null !== $response->clientDataJSON->topOrigin
		) {
			throw new Passkey_Exception( 'Cross-origin passkey ceremonies are not allowed.' );
		}
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}

	private static function assert_public_cose_key( CredentialRecord $credential ): void {
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Third-party WebAuthn property.
		$stream = new StringStream( $credential->credentialPublicKey );
		$data   = Decoder::create()->decode( $stream );
		if ( ! $stream->isEOF() || ! $data instanceof Normalizable ) {
			$stream->close();
			throw new Passkey_Exception( 'The passkey credential key is invalid.' );
		}
		$stream->close();

		$normalized = $data->normalize();
		if ( ! is_array( $normalized ) ) {
			throw new Passkey_Exception( 'The passkey credential key is invalid.' );
		}

		/** @var array<int, mixed> $normalized */
		$key = Key::createFromData( $normalized );
		if (
			(
				Algorithms::COSE_ALGORITHM_ES256 === $key->alg()
				&& $key instanceof Ec2Key
				&& ! $key->isPrivate()
				&& self::has_only_labels( $key, array( Ec2Key::DATA_CURVE, Ec2Key::DATA_X, Ec2Key::DATA_Y ) )
			)
			|| (
				Algorithms::COSE_ALGORITHM_RS256 === $key->alg()
				&& $key instanceof RsaKey
				&& ! $key->isPrivate()
				&& self::has_only_labels( $key, array( RsaKey::DATA_N, RsaKey::DATA_E ) )
			)
		) {
			return;
		}

		throw new Passkey_Exception( 'Private passkey credential keys are not allowed.' );
	}

	/**
	 * @param array<int, int> $type_labels
	 */
	private static function has_only_labels( Key $key, array $type_labels ): bool {
		$allowed = array_merge(
			array( Key::TYPE, Key::KID, Key::ALG, Key::KEY_OPS, Key::BASE_IV ),
			$type_labels
		);

		return array() === array_diff( array_keys( $key->getData() ), $allowed );
	}

	/**
	 * @param array<PublicKeyCredentialDescriptor> $allowed
	 */
	private static function credential_is_allowed( string $credential_id, array $allowed ): bool {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		foreach ( $allowed as $descriptor ) {
			if (
				$descriptor instanceof PublicKeyCredentialDescriptor
				&& hash_equals( $descriptor->id, $credential_id )
			) {
				return true;
			}
		}
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase

		return false;
	}

	private static function sanitize_label( mixed $label ): string {
		if ( ! is_string( $label ) || strlen( $label ) > self::MAX_START_BYTES ) {
			throw new Passkey_Exception( 'The passkey label is invalid.' );
		}

		$clean = sanitize_text_field( $label );
		if ( mb_strlen( $clean ) > 100 ) {
			throw new Passkey_Exception( 'The passkey label is invalid.' );
		}

		return $clean;
	}

	private static function normalize_attachment( mixed $attachment ): ?string {
		return in_array( $attachment, array( 'platform', 'cross-platform' ), true )
		? $attachment
		: null;
	}

	/**
	 * @return array<string, mixed>
	 */
	private static function decode_json_object( string $json ): array {
		try {
			$decoded = json_decode( $json, true, 8, JSON_THROW_ON_ERROR );
		} catch ( Throwable $exception ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Cause is chained internally and never output.
			throw new Passkey_Exception( 'The passkey ceremony context is invalid.', 0, $exception );
		}

		return is_array( $decoded ) && ! array_is_list( $decoded ) ? $decoded : array();
	}

	private static function timeout( string $filter ): int {
		$value = apply_filters( $filter, self::DEFAULT_TIMEOUT );
		if ( ! is_int( $value ) ) {
			$value = self::DEFAULT_TIMEOUT;
		}

		return max( 60000, min( 300000, $value ) );
	}

	private static function assert_bounded_tree( mixed $value, string $path = '' ): void {
		if ( is_string( $value ) ) {
			$limit = 'response.attestationObject' === $path ? self::MAX_FINISH_BYTES : self::MAX_SCALAR_BYTES;
			if ( strlen( $value ) > $limit ) {
				throw new Passkey_Exception( 'The passkey request is invalid.' );
			}
			return;
		}

		if ( null === $value || is_int( $value ) || is_float( $value ) || is_bool( $value ) ) {
			return;
		}

		if ( ! is_array( $value ) ) {
			throw new Passkey_Exception( 'The passkey request is invalid.' );
		}

		foreach ( $value as $key => $item ) {
			$key_name = (string) $key;
			if ( strlen( $key_name ) > self::MAX_SCALAR_BYTES ) {
				throw new Passkey_Exception( 'The passkey request is invalid.' );
			}
			self::assert_bounded_tree( $item, '' === $path ? $key_name : $path . '.' . $key_name );
		}
	}

	private static function assert_non_empty_bounded_string( mixed $value, int $max_bytes = self::MAX_SCALAR_BYTES ): void {
		if ( ! is_string( $value ) || '' === $value || strlen( $value ) > $max_bytes ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}
	}

	private static function assert_bounded_string( mixed $value, bool $nullable = false ): void {
		if ( null === $value && $nullable ) {
			return;
		}

		if ( ! is_string( $value ) || strlen( $value ) > self::MAX_SCALAR_BYTES ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}
	}
}
