<?php
/**
 * Passkeys feature composition root, cleanup lifecycle, and asset loading.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use Closure;
use InvalidArgumentException;
use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Contracts\Admin_Feature_Interface;
use PressWOW\Security\Contracts\Feature_Interface;
use PressWOW\Security\Features\Passkeys\REST\Account_Controller;
use PressWOW\Security\Features\Passkeys\REST\Auth_Controller;
use RuntimeException;
use Throwable;
use wpdb;

final class Feature implements Feature_Interface, Admin_Feature_Interface {

	public const CLEANUP_HOOK = 'pwsec_passkey_daily_cleanup';

	public const CLEANUP_FOLLOW_UP_HOOK = 'pwsec_passkey_daily_cleanup_follow_up';

	private const CLEANUP_BATCH_SIZE = 500;

	private const CLEANUP_MAX_BATCHES = 10;

	private const CLEANUP_FOLLOW_UP_DELAY = 300;

	private const ERROR_INVALID_ORIGIN = 'invalid_origin';

	private const ERROR_RUNTIME = 'runtime';

	private ?string $initialization_error = null;

	private bool $hooks_registered = false;

	private bool $admin_hooks_registered = false;

	private bool $rest_controllers_registered = false;

	private bool $notice_registered = false;

	private ?Relying_Party_Policy $policy = null;

	private ?wpdb $database = null;

	/**
	 * @var (Closure(): int)|null
	 */
	private ?Closure $now = null;

	private ?Credential_Store $credentials = null;

	private ?Ceremony_Store $ceremonies = null;

	private ?Rate_Limiter $rate_limiter = null;

	private ?Recent_Auth $recent_auth = null;

	private ?Auth_Controller $auth_controller = null;

	private ?Account_Controller $account_controller = null;

	private ?Login_Page $login_page = null;

	private ?Profile_Page $profile_page = null;

	/**
	 * @param (Closure(): int)|null $now Optional UTC timestamp provider for testing.
	 */
	public function __construct( ?Closure $now = null ) {
		$this->now = $now;

		try {
			$this->policy = Relying_Party_Policy::from_home_url( home_url( '/' ) );
		} catch ( InvalidArgumentException ) {
			$this->initialization_error = self::ERROR_INVALID_ORIGIN;
			return;
		}

		try {
			$this->initialize_runtime();
		} catch ( Throwable $error ) {
			$this->initialization_error = self::ERROR_RUNTIME;
			error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
				sprintf( 'PressWOW Security Passkeys initialization failed: %s', $error->getMessage() )
			);
		}
	}

	/**
	 * Undo an activation when Passkeys cannot initialize for this site.
	 *
	 * @param Feature_Manager $manager Feature activation manager.
	 */
	public static function validate_activation( Feature_Manager $manager ): void {
		$feature = new self();
		if ( null === $feature->initialization_error ) {
			try {
				self::assert_webauthn_runtime();
				$feature->ensure_schema();
				self::schedule_cleanup();
				return;
			} catch ( Throwable $error ) {
				$feature->initialization_error = self::ERROR_RUNTIME;
				error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
					sprintf( 'PressWOW Security Passkeys initialization failed: %s', $error->getMessage() )
				);
			}
		}

		$manager->deactivate( 'passkeys' );
		$redirect_filter = null;
		$redirect_filter = static function ( mixed $location ) use ( &$redirect_filter ): mixed {
			remove_filter( 'wp_redirect', $redirect_filter );

			return is_string( $location ) ? add_query_arg( 'pwsec_passkeys_activation', 'failed', $location ) : $location;
		};
		add_filter( 'wp_redirect', $redirect_filter );
	}

	public static function schedule_cleanup(): void {
		if ( false === wp_next_scheduled( self::CLEANUP_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CLEANUP_HOOK );
		}
	}

	public static function schedule_cleanup_follow_up(): void {
		if ( false === wp_next_scheduled( self::CLEANUP_FOLLOW_UP_HOOK ) ) {
			wp_schedule_single_event( time() + self::CLEANUP_FOLLOW_UP_DELAY, self::CLEANUP_FOLLOW_UP_HOOK );
		}
	}

	public static function unschedule_cleanup(): void {
		wp_unschedule_hook( self::CLEANUP_HOOK );
		wp_unschedule_hook( self::CLEANUP_FOLLOW_UP_HOOK );
	}

	/**
	 * Enqueue one compiled passkey browser entry and its optional stylesheet.
	 *
	 * @param string               $entry         Build entry below features/passkeys/build.
	 * @param string               $handle        WordPress asset handle.
	 * @param string               $configuration JavaScript configuration global name.
	 * @param array<string, mixed> $data          Localized configuration data.
	 */
	public static function enqueue_asset( string $entry, string $handle, string $configuration, array $data ): void {
		$build_path  = 'features/passkeys/build/' . $entry . '/index';
		$script_path = PWSEC_PATH . $build_path . '.js';
		$asset_path  = PWSEC_PATH . $build_path . '.asset.php';
		if ( ! is_readable( $script_path ) || ! is_readable( $asset_path ) ) {
			return;
		}

		$asset = self::load_asset_metadata( $asset_path );
		if (
			! is_array( $asset )
			|| ! is_array( $asset['dependencies'] ?? null )
			|| ! is_string( $asset['version'] ?? null )
		) {
			return;
		}

		wp_enqueue_script(
			$handle,
			PWSEC_URL . $build_path . '.js',
			$asset['dependencies'],
			$asset['version'],
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);
		wp_add_inline_script(
			$handle,
			'window.' . $configuration . '=' . wp_json_encode(
				$data,
				JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
			) . ';',
			'before'
		);

		$style_path = PWSEC_PATH . $build_path . '.css';
		if ( is_readable( $style_path ) ) {
			wp_enqueue_style(
				$handle,
				PWSEC_URL . $build_path . '.css',
				is_admin() ? array( 'wp-theme' ) : array(),
				$asset['version']
			);
		}
	}

	public function register_hooks(): void {
		if ( null !== $this->initialization_error ) {
			$this->register_initialization_notice();
			return;
		}

		if ( $this->hooks_registered ) {
			return;
		}

		add_action( 'rest_api_init', array( $this, 'register_rest_controllers' ), 5 );
		add_action( self::CLEANUP_HOOK, array( $this, 'run_cleanup' ) );
		add_action( self::CLEANUP_FOLLOW_UP_HOOK, array( $this, 'run_cleanup' ) );
		add_action( 'pwsec_feature_activated_passkeys', array( self::class, 'schedule_cleanup' ) );
		add_action( 'pwsec_feature_deactivated_passkeys', array( $this, 'handle_deactivation' ) );
		add_action( 'pwsec_plugin_deactivating', array( $this, 'handle_deactivation' ) );
		add_action( 'deleted_user', array( $this, 'handle_deleted_user' ), 10, 3 );
		$this->login_page()->register_hooks();
		$this->hooks_registered = true;
	}

	public function register_admin_hooks(): void {
		if ( null !== $this->initialization_error || $this->admin_hooks_registered ) {
			return;
		}

		add_action( 'admin_init', array( $this, 'ensure_admin_ready' ) );
		$this->profile_page()->register_hooks();
		$this->admin_hooks_registered = true;
	}

	public function ensure_admin_ready(): void {
		if ( null !== $this->initialization_error ) {
			return;
		}

		try {
			$this->ensure_schema();
			self::schedule_cleanup();
		} catch ( Throwable $error ) {
			$this->initialization_error = self::ERROR_RUNTIME;
			error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
				sprintf( 'PressWOW Security Passkeys initialization failed: %s', $error->getMessage() )
			);
			$this->register_initialization_notice();
		}
	}

	public function register_rest_controllers(): void {
		if (
			null !== $this->initialization_error
			|| $this->rest_controllers_registered
			|| null === $this->policy
			|| null === $this->database
		) {
			return;
		}

		try {
			self::assert_webauthn_runtime();

			if ( null === $this->auth_controller || null === $this->account_controller ) {
				$credentials              = $this->credentials();
				$ceremonies               = $this->ceremonies();
				$limiter                  = $this->rate_limiter();
				$recent_auth              = $this->recent_auth();
				$webauthn                 = new WebAuthn_Service( $this->policy, $credentials, $ceremonies, $this->now );
				$login                    = new Login_Session( $recent_auth );
				$this->auth_controller    = new Auth_Controller( $webauthn, $login, $limiter );
				$this->account_controller = new Account_Controller( $credentials, $webauthn, $recent_auth, $limiter );
			}

			$this->auth_controller->register_hooks();
			$this->account_controller->register_hooks();
			$this->rest_controllers_registered = true;
		} catch ( Throwable $error ) {
			error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
				sprintf( 'PressWOW Security Passkeys REST initialization failed: %s', $error->getMessage() )
			);
		}
	}

	public function run_cleanup(): void {
		if ( null !== $this->initialization_error ) {
			return;
		}

		$this->drain_expired();
	}

	/**
	 * Drain expired ceremonies and rate-limit buckets in bounded batches.
	 *
	 * Schedules a single follow-up event when work remains after hitting the per-run batch limit.
	 *
	 * @param int $batch_size  Maximum rows deleted per batch.
	 * @param int $max_batches Maximum batches per run.
	 * @return bool True when more expired rows remain and a follow-up run was scheduled.
	 */
	public function drain_expired(
		int $batch_size = self::CLEANUP_BATCH_SIZE,
		int $max_batches = self::CLEANUP_MAX_BATCHES,
	): bool {
		$batch_size  = max( 1, $batch_size );
		$max_batches = max( 1, $max_batches );
		$ceremonies  = $this->ceremonies();
		$limiter     = $this->rate_limiter();

		$ceremonies_pending  = true;
		$rate_limits_pending = true;

		for ( $batch = 0; $batch < $max_batches; ++$batch ) {
			if ( $ceremonies_pending ) {
				$ceremonies_pending = $ceremonies->delete_expired( $batch_size ) >= $batch_size;
			}
			if ( $rate_limits_pending ) {
				$rate_limits_pending = $limiter->delete_expired( $batch_size ) >= $batch_size;
			}
			if ( ! $ceremonies_pending && ! $rate_limits_pending ) {
				return false;
			}
		}

		self::schedule_cleanup_follow_up();

		return true;
	}

	public function handle_deactivation(): void {
		if ( null === $this->initialization_error && null !== $this->database ) {
			$this->ceremonies()->cancel_pending();
		}
		self::unschedule_cleanup();
	}

	public function handle_deleted_user( mixed $user_id, mixed $reassign = null, mixed $deleted_user = null ): void {
		unset( $reassign, $deleted_user );
		$uid = is_scalar( $user_id ) ? (int) $user_id : 0;
		if ( $uid < 1 || null !== $this->initialization_error || null === $this->database ) {
			return;
		}

		$this->credentials()->delete_user_data( $uid );
		$this->ceremonies()->delete_for_user( $uid );
		delete_user_meta( $uid, Recent_Auth::META_KEY );
	}

	private function initialize_runtime(): void {
		global $wpdb;
		if ( ! $wpdb instanceof wpdb ) {
			throw new RuntimeException( 'WordPress database access is unavailable.' );
		}
		foreach ( array( 'mbstring', 'openssl' ) as $extension ) {
			if ( ! extension_loaded( $extension ) ) {
				throw new RuntimeException( 'A required Passkeys PHP extension is unavailable.' );
			}
		}

		$this->database = $wpdb;

		if ( Schema::installed_version() < Schema::VERSION ) {
			$this->ensure_schema();
		}
	}

	private function ensure_schema(): void {
		if ( null === $this->database ) {
			throw new RuntimeException( 'WordPress database access is unavailable.' );
		}

		$schema = new Schema( $this->database );
		$schema->ensure_installed();
	}

	private static function assert_webauthn_runtime(): void {
		if ( ! class_exists( 'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential' ) ) {
			throw new RuntimeException( 'The isolated WebAuthn runtime is unavailable.' );
		}
	}

	private function credentials(): Credential_Store {
		if ( null === $this->credentials ) {
			if ( null === $this->database ) {
				throw new RuntimeException( 'WordPress database access is unavailable.' );
			}
			$this->credentials = new Credential_Store( $this->database, $this->now );
		}

		return $this->credentials;
	}

	private function ceremonies(): Ceremony_Store {
		if ( null === $this->ceremonies ) {
			if ( null === $this->database ) {
				throw new RuntimeException( 'WordPress database access is unavailable.' );
			}
			$this->ceremonies = new Ceremony_Store( $this->database, $this->now );
		}

		return $this->ceremonies;
	}

	private function rate_limiter(): Rate_Limiter {
		if ( null === $this->rate_limiter ) {
			if ( null === $this->database ) {
				throw new RuntimeException( 'WordPress database access is unavailable.' );
			}
			$this->rate_limiter = new Rate_Limiter( $this->database, $this->now );
		}

		return $this->rate_limiter;
	}

	private function recent_auth(): Recent_Auth {
		if ( null === $this->recent_auth ) {
			$this->recent_auth = new Recent_Auth( $this->now );
		}

		return $this->recent_auth;
	}

	private function login_page(): Login_Page {
		if ( null === $this->login_page ) {
			$this->login_page = new Login_Page();
		}

		return $this->login_page;
	}

	private function profile_page(): Profile_Page {
		if ( null === $this->profile_page ) {
			$this->profile_page = new Profile_Page( $this->credentials(), $this->recent_auth() );
		}

		return $this->profile_page;
	}

	private function register_initialization_notice(): void {
		if ( $this->notice_registered ) {
			return;
		}

		$error_code = $this->initialization_error;
		add_action(
			'admin_notices',
			static function () use ( $error_code ): void {
				$message = self::ERROR_INVALID_ORIGIN === $error_code
					? __(
						'Passkeys are unavailable because this site does not have a valid secure WebAuthn hostname and origin.',
						'presswow-security'
					)
					: __(
						'Passkeys could not initialize. Review the site error log or reinstall the plugin from an official release package.',
						'presswow-security'
					);

				printf(
					'<div class="notice notice-error"><p>%s</p></div>',
					esc_html( $message )
				);
			}
		);
		$this->notice_registered = true;
	}

	private static function load_asset_metadata( string $asset_path ): mixed {
		return require $asset_path;
	}
}
