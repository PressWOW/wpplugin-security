<?php
/**
 * WordPress user-profile passkey controls and asset registration.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use WP_User;

final class Profile_Page {

	public const MODE_OWNER_READ_ONLY = 'owner_read_only';

	public const MODE_OWNER_EDITABLE = 'owner_editable';

	public const MODE_ADMINISTRATOR_DELETE = 'administrator_delete';

	private bool $registered = false;

	public function __construct(
		private Credential_Store $credentials,
		private Recent_Auth $recent_auth,
	) {}

	public function register_hooks(): void {
		if ( $this->registered ) {
			return;
		}

		add_action( 'show_user_profile', array( $this, 'render_profile' ) );
		add_action( 'edit_user_profile', array( $this, 'render_profile' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		$this->registered = true;
	}

	public function enqueue_assets( mixed $hook_suffix = '' ): void {
		if ( ! is_string( $hook_suffix ) || ! in_array( $hook_suffix, array( 'profile.php', 'user-edit.php' ), true ) ) {
			return;
		}

		Feature::enqueue_asset(
			'profile',
			'pwsec-passkeys-profile',
			'pwsecPasskeyProfile',
			array(
				'restRoot'         => rest_url( 'pwsec/v1/passkeys/' ),
				'genericError'     => __( 'The passkey request could not be completed.', 'presswow-security' ),
				'confirmError'     => __( 'Identity confirmation failed. Try again.', 'presswow-security' ),
				'addError'         => __( 'The passkey couldn’t be added. Confirm your identity, then try again.', 'presswow-security' ),
				'renameError'      => __( 'The passkey name couldn’t be saved. Confirm your identity, then try again.', 'presswow-security' ),
				'deleteError'      => __( 'The passkey couldn’t be deleted. Confirm your identity, then try again.', 'presswow-security' ),
				'adminDeleteError' => __( 'The passkey couldn’t be deleted. Refresh the page and try again.', 'presswow-security' ),
				'unsupported'      => __( 'Passkeys aren’t available in this browser. You can still use your WordPress password.', 'presswow-security' ),
				'deleteConfirm'    => __( 'Delete this passkey from this WordPress account? It will remain on the device or password manager where it’s stored.', 'presswow-security' ),
				'waiting'          => __( 'Use your device’s passkey prompt to continue.', 'presswow-security' ),
				'added'            => __( 'Passkey added.', 'presswow-security' ),
				'renamed'          => __( 'Passkey renamed.', 'presswow-security' ),
				'deleted'          => __( 'Passkey deleted.', 'presswow-security' ),
				'unlabelled'       => __( 'Unlabelled passkey', 'presswow-security' ),
				/* translators: %s: passkey label. */
				'labelAccessible'  => __( 'Passkey label for %s', 'presswow-security' ),
				/* translators: %s: passkey label. */
				'renameAccessible' => __( 'Rename %s', 'presswow-security' ),
				/* translators: %s: passkey label. */
				'deleteAccessible' => __( 'Delete %s', 'presswow-security' ),
			)
		);
	}

	/**
	 * Prepare view context for the profile screen, returning null when the actor lacks permission.
	 *
	 * @return array{
	 *     target_id: int,
	 *     is_owner: bool,
	 *     actor_has_credentials: bool,
	 *     is_recently_authenticated: bool,
	 *     mode: string,
	 *     credentials: array<int, Credential>,
	 *     rest_nonce: string
	 * }|null
	 */
	public function prepare_view_data( WP_User $profile_user ): ?array {
		$actor_id  = get_current_user_id();
		$target_id = $profile_user->ID;
		if ( $actor_id < 1 || $target_id < 1 || ! current_user_can( 'edit_user', $target_id ) ) {
			return null;
		}

		$is_owner                  = $actor_id === $target_id;
		$credentials               = $this->credentials->find_by_user( $target_id );
		$actor_has_credentials     = $is_owner && array() !== $credentials;
		$is_recently_authenticated = $is_owner && $this->recent_auth->is_recent( $actor_id );
		$mode                      = $is_owner
		? ( $is_recently_authenticated ? self::MODE_OWNER_EDITABLE : self::MODE_OWNER_READ_ONLY )
		: self::MODE_ADMINISTRATOR_DELETE;

		return array(
			'target_id'                 => $target_id,
			'is_owner'                  => $is_owner,
			'actor_has_credentials'     => $actor_has_credentials,
			'is_recently_authenticated' => $is_recently_authenticated,
			'mode'                      => $mode,
			'credentials'               => $credentials,
			'rest_nonce'                => wp_create_nonce( 'wp_rest' ),
		);
	}

	public function render_profile( mixed $profile_user ): void {
		if ( ! $profile_user instanceof WP_User ) {
			return;
		}

		$view = $this->prepare_view_data( $profile_user );
		if ( null === $view ) {
			return;
		}

		$profile_page = $this;
		require __DIR__ . '/views/profile.php';
	}

	// phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter -- The included template reads these scoped parameters.
	public function render_credential_row( Credential $credential, string $mode ): void {
		$profile_page = $this;
		require __DIR__ . '/views/credential-row.php';
	}

	public function accessible_name( Credential $credential ): string {
		return '' === $credential->label
		? __( 'Unlabelled passkey', 'presswow-security' )
		: $credential->label;
	}

	public function authenticator_description( Credential $credential ): string {
		return match ( $credential->authenticator_attachment ) {
			'platform'       => __( 'Device passkey', 'presswow-security' ),
			'cross-platform' => __( 'Security key or nearby device', 'presswow-security' ),
			default          => __( 'Passkey', 'presswow-security' ),
		};
	}

	public function format_date( int $timestamp ): string {
		$date_format = get_option( 'date_format', 'Y-m-d' );
		$time_format = get_option( 'time_format', 'H:i' );
		$format      = trim(
			( is_string( $date_format ) ? $date_format : 'Y-m-d' )
			. ' '
			. ( is_string( $time_format ) ? $time_format : 'H:i' )
		);
		if ( '' === $format ) {
			$format = 'Y-m-d H:i:s';
		}

		$formatted = wp_date( $format, $timestamp );

		return is_string( $formatted ) ? $formatted : gmdate( 'Y-m-d H:i:s', $timestamp ) . ' UTC';
	}
}
