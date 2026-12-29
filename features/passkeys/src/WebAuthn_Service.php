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

	private static ?DateTimeZone $utc = null;

	private ?AttestationStatementSupportManager $attestation_manager = null;

	private ?CeremonyStepManagerFactory $step_factory = null;

	private ?SerializerInterface $serializer = null;

	private ?AuthenticatorAttestationResponseValidator $attestation_validator = null;

	private ?AuthenticatorAssertionResponseValidator $assertion_validator = null;

	/** @var Closure(): int */
	private readonly Closure $now;

	/** @param (Closure(): int)|null $now Optional UTC timestamp provider. */
	public function __construct(
		private readonly Relying_Party_Policy $policy,
		private readonly Credential_Store $credentials,
		private readonly Ceremony_Store $ceremonies,
		?Closure $now = null,
	) {
		$this->now = $now ?? static fn(): int => time();
	}

	public function policy(): Relying_Party_Policy {
		return $this->policy;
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

		$extensions = $data['clientExtensionResults'] ?? array();
		$response   = $data['response'] ?? null;
		if (
			! self::is_non_empty_string( $data['id'] ?? null )
			|| ! self::is_non_empty_string( $data['rawId'] ?? null )
			|| 'public-key' !== ( $data['type'] ?? null )
			|| ! is_array( $extensions ) || ( array() !== $extensions && array_is_list( $extensions ) )
			|| ! is_array( $response ) || array() === $response || array_is_list( $response )
			|| ! self::is_non_empty_string( $response['clientDataJSON'] ?? null )
		) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}

		if ( self::PURPOSE_REGISTRATION === $purpose ) {
			$transports = $response['transports'] ?? null;
			if (
				! self::is_non_empty_string( $response['attestationObject'] ?? null, self::MAX_FINISH_BYTES )
				|| ( null !== $transports && ( ! is_array( $transports ) || ! array_is_list( $transports ) || array_any( $transports, static fn( mixed $t ): bool => ! is_string( $t ) || strlen( $t ) > self::MAX_SCALAR_BYTES ) ) )
			) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}
			return;
		}

		$user_handle = $response['userHandle'] ?? null;
		if (
			! self::is_non_empty_string( $response['authenticatorData'] ?? null )
			|| ! self::is_non_empty_string( $response['signature'] ?? null )
			|| ( null !== $user_handle && ( ! is_string( $user_handle ) || strlen( $user_handle ) > self::MAX_SCALAR_BYTES ) )
		) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}
	}

	/** @return array{token: string, options: array<string, mixed>} */
	public function start_registration( WP_User $user, string $session_binding, string $label = '' ): array {
		$this->assert_current_user( $user );
		$clean_label  = self::sanitize_label( $label );
		$handle       = $this->credentials->get_or_create_user_handle( $user->ID );
		$display_name = trim( (string) $user->display_name );
		$display_name = '' !== $display_name ? $display_name : (string) $user->user_login;

		$options = new PublicKeyCredentialCreationOptions(
			new PublicKeyCredentialRpEntity( $this->site_name(), $this->policy->relying_party_id ),
			new PublicKeyCredentialUserEntity( (string) $user->user_login, $handle, $display_name ),
			random_bytes( 32 ),
			array( PublicKeyCredentialParameters::createPk( -7 ), PublicKeyCredentialParameters::createPk( -257 ) ),
			new AuthenticatorSelectionCriteria(
				null,
				AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
				AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED
			),
			PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
			$this->user_descriptors( $user->ID ),
			self::timeout( 'pwsec_passkey_creation_timeout' )
		);

		return $this->create_ceremony( self::PURPOSE_REGISTRATION, $user->ID, $session_binding, $options, array( 'label' => $clean_label ) );
	}

	/** @param array<string, mixed> $response_data Decoded WebAuthn attestation response. */
	public function finish_registration( WP_User $user, string $session_binding, string $token, array $response_data ): Credential {
		$ceremony = $this->ceremonies->consume( $token, self::PURPOSE_REGISTRATION, $user->ID, $session_binding );
		if ( null === $ceremony ) {
			throw new Passkey_Exception( 'The passkey ceremony is invalid or expired.' );
		}

		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		try {
			$this->assert_current_user( $user );
			list( $credential, $options ) = $this->deserialize_ceremony( $ceremony, $response_data, self::PURPOSE_REGISTRATION, PublicKeyCredentialCreationOptions::class );
			$expected_handle              = $this->credentials->find_handle_by_user_id( $user->ID );

			if (
				! $credential->response instanceof AuthenticatorAttestationResponse
				|| ! $options instanceof PublicKeyCredentialCreationOptions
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

			$record = $this->attestation_validator()->check( $credential->response, $options, $ceremony['relying_party_id'] );
			if ( ! hash_equals( $credential->rawId, $record->publicKeyCredentialId ) ) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}

			self::assert_public_cose_key( $record );
			if ( null !== $this->credentials->find_by_credential_id( $record->publicKeyCredentialId ) ) {
				throw new Passkey_Exception( 'The passkey is already registered.' );
			}

			$context     = self::decode_json_object( $ceremony['context'] );
			$attachment  = in_array( $response_data['authenticatorAttachment'] ?? null, array( 'platform', 'cross-platform' ), true ) ? $response_data['authenticatorAttachment'] : null;
			$transports  = array_values( array_intersect( array_unique( $record->transports ), PublicKeyCredentialDescriptor::AUTHENTICATOR_TRANSPORTS ) );
			$record_json = $this->serializer()->serialize( $record, 'json' );
			if ( '' === $record_json || strlen( $record_json ) > self::MAX_CREDENTIAL_SOURCE_BYTES ) {
				throw new Passkey_Exception( 'The passkey credential could not be serialized.' );
			}

			$stored = $this->credentials->add(
				new Credential(
					null,
					$user->ID,
					$record->publicKeyCredentialId,
					$record_json,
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

	/** @return array{token: string, options: array<string, mixed>} */
	public function start_authentication( bool $remember = true, string $redirect = '' ): array {
		if ( strlen( $redirect ) > self::MAX_REDIRECT_BYTES ) {
			throw new Passkey_Exception( 'The passkey request is invalid.' );
		}

		return $this->create_ceremony(
			self::PURPOSE_AUTHENTICATION,
			null,
			null,
			$this->request_options(),
			array(
				'remember' => $remember,
				'redirect' => $redirect,
			)
		);
	}

	/**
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

	/** @return array{token: string, options: array<string, mixed>} */
	public function start_recent_authentication( WP_User $user, string $session_binding ): array {
		$this->assert_current_user( $user );
		$allow = $this->user_descriptors( $user->ID );
		if ( array() === $allow ) {
			throw new Passkey_Exception( 'Authentication could not be confirmed.' );
		}

		return $this->create_ceremony( self::PURPOSE_RECENT_AUTHENTICATION, $user->ID, $session_binding, $this->request_options( $allow ) );
	}

	/** @param array<string, mixed> $response_data Decoded WebAuthn assertion response. */
	public function finish_recent_authentication( WP_User $user, string $session_binding, string $token, array $response_data ): Credential {
		$this->assert_current_user( $user );
		$ceremony = $this->ceremonies->consume( $token, self::PURPOSE_RECENT_AUTHENTICATION, $user->ID, $session_binding );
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
	 * @param array{purpose: string, user_id: ?int, relying_party_id: string, origin: string, options: string, context: string, created_at: DateTimeImmutable, expires_at: DateTimeImmutable} $ceremony
	 * @param array<string, mixed> $response_data
	 * @return array{user: WP_User, credential: Credential}
	 */
	private function verify_assertion( array $ceremony, array $response_data, ?int $expected_user_id ): array {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		try {
			list( $public_key, $options ) = $this->deserialize_ceremony( $ceremony, $response_data, self::PURPOSE_AUTHENTICATION, PublicKeyCredentialRequestOptions::class );

			if (
				! $public_key->response instanceof AuthenticatorAssertionResponse
				|| ! $options instanceof PublicKeyCredentialRequestOptions
				|| $options->rpId !== $ceremony['relying_party_id']
				|| PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED !== $options->userVerification
				|| ( null === $expected_user_id && array() !== $options->allowCredentials )
				|| ( null !== $expected_user_id && ( array() === $options->allowCredentials || ! array_any( $options->allowCredentials, static fn( mixed $d ): bool => $d instanceof PublicKeyCredentialDescriptor && hash_equals( $d->id, $public_key->rawId ) ) ) )
			) {
				throw new Passkey_Exception( 'The passkey response is invalid.' );
			}

			$credential = $this->credentials->find_by_credential_id( $public_key->rawId );
			if ( null === $credential || null === $credential->id ) {
				throw new Passkey_Exception( 'The passkey credential is unavailable.' );
			}
			if ( null !== $expected_user_id && $credential->user_id !== $expected_user_id ) {
				throw new Passkey_Exception( 'Authentication could not be confirmed.' );
			}

			$response = $public_key->response;
			$handle   = $this->resolve_verified_user_handle( $response->userHandle, $credential, $expected_user_id );
			$record   = $this->deserialize_credential_record( $credential->credential_source );
			if (
				! hash_equals( $credential->credential_id, $record->publicKeyCredentialId )
				|| ! hash_equals( $handle, $record->userHandle )
				|| ( true === $record->backupEligible ) !== $credential->backup_eligible
				|| null === $credential->aaguid
				|| ! hash_equals( $credential->aaguid, $record->aaguid->toBinary() )
			) {
				throw new Passkey_Exception( 'The stored passkey credential is inconsistent.' );
			}
			$record->counter      = $credential->signature_counter;
			$record->backupStatus = $credential->backup_state;

			try {
				$validated = $this->assertion_validator()->check( $record, $response, $options, $ceremony['relying_party_id'], null === $expected_user_id ? null : $handle );
			} catch ( CounterException $exception ) {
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

			return array(
				'user'       => $user,
				'credential' => $credential->with(
					array(
						'signature_counter' => $validated->counter,
						'backup_eligible'   => $backup_eligible,
						'backup_state'      => $backup_state,
						'last_used_at'      => $used_at,
						'counter_revision'  => $credential->counter_revision + 1,
					)
				),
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
	 * Shared ceremony verification prologue: policy match, payload tree bounds, deserialization, and same-origin check.
	 *
	 * @template T of object
	 * @param array{relying_party_id: string, origin: string, options: string} $ceremony
	 * @param array<string, mixed> $response_data
	 * @param class-string<T> $options_class
	 * @return array{0: PublicKeyCredential, 1: T}
	 */
	private function deserialize_ceremony( array $ceremony, array $response_data, string $purpose, string $options_class ): array {
		if ( ! hash_equals( $this->policy->relying_party_id, $ceremony['relying_party_id'] ) || ! hash_equals( $this->policy->origin, $ceremony['origin'] ) ) {
			throw new Passkey_Exception( 'The passkey relying-party policy changed.' );
		}
		self::validate_payload_tree( $response_data, $purpose );

		$serializer = $this->serializer();
		$credential = $serializer->deserialize( $this->encode_canonical_response( $response_data, $purpose ), PublicKeyCredential::class, 'json' );
		$options    = $serializer->deserialize( $ceremony['options'], $options_class, 'json' );

		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		if ( ! $credential instanceof PublicKeyCredential || ! $options instanceof $options_class || PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY !== $credential->type ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}
		if ( true === $credential->response->clientDataJSON->crossOrigin || null !== $credential->response->clientDataJSON->topOrigin ) {
			throw new Passkey_Exception( 'Cross-origin passkey ceremonies are not allowed.' );
		}
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase

		return array( $credential, $options );
	}

	private function attestation_manager(): AttestationStatementSupportManager {
		return $this->attestation_manager ??= new AttestationStatementSupportManager( array( new NoneAttestationStatementSupport() ) );
	}

	private function serializer(): SerializerInterface {
		return $this->serializer ??= ( new WebauthnSerializerFactory( $this->attestation_manager() ) )->create();
	}

	private function step_factory(): CeremonyStepManagerFactory {
		if ( null === $this->step_factory ) {
			$factory = new CeremonyStepManagerFactory();
			$factory->setAllowedOrigins( array( $this->policy->origin ), false );
			$factory->setAttestationStatementSupportManager( $this->attestation_manager() );
			$factory->setAlgorithmManager( Manager::create()->add( ES256::create(), RS256::create() ) );
			$this->step_factory = $factory;
		}
		return $this->step_factory;
	}

	private function attestation_validator(): AuthenticatorAttestationResponseValidator {
		return $this->attestation_validator ??= new AuthenticatorAttestationResponseValidator( $this->step_factory()->creationCeremony() );
	}

	private function assertion_validator(): AuthenticatorAssertionResponseValidator {
		return $this->assertion_validator ??= new AuthenticatorAssertionResponseValidator( $this->step_factory()->requestCeremony() );
	}

	/** @return array<int, PublicKeyCredentialDescriptor> */
	private function user_descriptors( int $user_id ): array {
		return array_map(
			static fn( Credential $c ): PublicKeyCredentialDescriptor => new PublicKeyCredentialDescriptor( PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY, $c->credential_id, $c->transports ),
			$this->credentials->find_by_user( $user_id )
		);
	}

	/** @param array<PublicKeyCredentialDescriptor> $allow_credentials */
	private function request_options( array $allow_credentials = array() ): PublicKeyCredentialRequestOptions {
		return new PublicKeyCredentialRequestOptions(
			random_bytes( 32 ),
			$this->policy->relying_party_id,
			$allow_credentials,
			PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
			self::timeout( 'pwsec_passkey_request_timeout' )
		);
	}

	/**
	 * @param array<string, mixed> $context
	 * @return array{token: string, options: array<string, mixed>}
	 */
	private function create_ceremony( string $purpose, ?int $user_id, ?string $session_binding, PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options, array $context = array() ): array {
		$options_json = $this->serializer()->serialize( $options, 'json', array( AbstractObjectNormalizer::SKIP_NULL_VALUES => true ) );
		$context_json = array() === $context ? '{}' : wp_json_encode( $context );
		if ( false === $context_json ) {
			throw new Passkey_Exception( 'The passkey ceremony could not be created.' );
		}

		$token   = $this->ceremonies->create( $purpose, $user_id, $session_binding, $this->policy->relying_party_id, $this->policy->origin, $options_json, $context_json );
		$decoded = json_decode( $options_json, true, 32, JSON_THROW_ON_ERROR );
		if ( ! is_array( $decoded ) || array_is_list( $decoded ) ) {
			throw new Passkey_Exception( 'The passkey ceremony options are invalid.' );
		}

		return array(
			'token'   => $token,
			'options' => $decoded,
		);
	}

	private function deserialize_credential_record( string $json ): CredentialRecord {
		$record = '' !== $json && strlen( $json ) <= self::MAX_CREDENTIAL_SOURCE_BYTES
		? $this->serializer()->deserialize( $json, CredentialRecord::class, 'json' )
		: null;
		if ( ! $record instanceof CredentialRecord ) {
			throw new Passkey_Exception( 'The stored passkey credential is invalid.' );
		}
		return $record;
	}

	/** @param array<string, mixed> $data */
	private function encode_canonical_response( array $data, string $purpose ): string {
		$raw = $data['response'];
		$res = array( 'clientDataJSON' => $raw['clientDataJSON'] );
		if ( self::PURPOSE_REGISTRATION === $purpose ) {
			$res['attestationObject'] = $raw['attestationObject'];
			if ( isset( $raw['transports'] ) && is_array( $raw['transports'] ) ) {
				$res['transports'] = $raw['transports'];
			}
		} else {
			$res['authenticatorData'] = $raw['authenticatorData'];
			$res['signature']         = $raw['signature'];
			$res['userHandle']        = $raw['userHandle'] ?? null;
		}

		$encoded = wp_json_encode(
			array(
				'id'       => $data['id'],
				'rawId'    => $data['rawId'],
				'type'     => $data['type'],
				'response' => $res,
			)
		);
		if ( false === $encoded ) {
			throw new Passkey_Exception( 'The passkey response is invalid.' );
		}
		return $encoded;
	}

	private function assert_current_user( WP_User $user ): void {
		$stored = $user->ID > 0 ? get_userdata( $user->ID ) : false;
		if ( ! $stored instanceof WP_User || $stored->ID !== $user->ID || get_current_user_id() !== $user->ID ) {
			throw new Passkey_Exception( 'The passkey user is unavailable.' );
		}
	}

	private function allowed_user( int $user_id ): WP_User {
		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User || $user->ID !== $user_id ) {
			throw new Passkey_Exception( 'The passkey user is unavailable.' );
		}
		$allowed = apply_filters( 'wp_authenticate_user', $user, '' );
		if ( is_wp_error( $allowed ) || ! $allowed instanceof WP_User || $allowed->ID !== $user->ID ) {
			throw new Passkey_Exception( 'The passkey user is not allowed to authenticate.' );
		}
		return $allowed;
	}

	private function resolve_verified_user_handle( ?string $response_handle, Credential $credential, ?int $expected_user_id ): string {
		$stored_handle = $this->credentials->find_handle_by_user_id( $credential->user_id );
		if ( null === $stored_handle ) {
			throw new Passkey_Exception( 'The passkey user is invalid.' );
		}
		if ( null === $response_handle || '' === $response_handle ) {
			if ( null === $expected_user_id ) {
				throw new Passkey_Exception( 'The passkey user is invalid.' );
			}
			return $stored_handle;
		}
		if ( ! hash_equals( $stored_handle, $response_handle ) ) {
			throw new Passkey_Exception( 'The passkey user is invalid.' );
		}
		return $stored_handle;
	}

	private function site_name(): string {
		$name = trim( wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) );
		return '' === $name ? 'WordPress' : mb_substr( $name, 0, 100 );
	}

	private function utc_now(): DateTimeImmutable {
		return new DateTimeImmutable( '@' . ( $this->now )(), self::$utc ??= new DateTimeZone( 'UTC' ) );
	}

	private static function assert_public_cose_key( CredentialRecord $credential ): void {
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Third-party WebAuthn property.
		$stream = new StringStream( $credential->credentialPublicKey );
		$data   = Decoder::create()->decode( $stream );
		$eof    = $stream->isEOF();
		$stream->close();
		$normalized = $eof && $data instanceof Normalizable ? $data->normalize() : null;
		if ( ! is_array( $normalized ) ) {
			throw new Passkey_Exception( 'The passkey credential key is invalid.' );
		}

		/** @var array<int, mixed> $normalized */
		$key         = Key::createFromData( $normalized );
		$common_keys = array( Key::TYPE, Key::KID, Key::ALG, Key::KEY_OPS, Key::BASE_IV );
		$type_keys   = match ( true ) {
			Algorithms::COSE_ALGORITHM_ES256 === $key->alg() && $key instanceof Ec2Key && ! $key->isPrivate() => array( Ec2Key::DATA_CURVE, Ec2Key::DATA_X, Ec2Key::DATA_Y ),
			Algorithms::COSE_ALGORITHM_RS256 === $key->alg() && $key instanceof RsaKey && ! $key->isPrivate() => array( RsaKey::DATA_N, RsaKey::DATA_E ),
			default => null,
		};
		if ( null === $type_keys || array() !== array_diff( array_keys( $key->getData() ), array_merge( $common_keys, $type_keys ) ) ) {
			throw new Passkey_Exception( 'Private passkey credential keys are not allowed.' );
		}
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

	/** @return array<string, mixed> */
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
		return max( 60000, min( 300000, is_int( $value ) ? $value : self::DEFAULT_TIMEOUT ) );
	}

	private static function assert_bounded_tree( mixed $value, string $path = '' ): void {
		if ( is_string( $value ) ) {
			if ( strlen( $value ) > ( 'response.attestationObject' === $path ? self::MAX_FINISH_BYTES : self::MAX_SCALAR_BYTES ) ) {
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

	private static function is_non_empty_string( mixed $value, int $max_bytes = self::MAX_SCALAR_BYTES ): bool {
		return is_string( $value ) && '' !== $value && strlen( $value ) <= $max_bytes;
	}
}
