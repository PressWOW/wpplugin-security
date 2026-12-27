<?php
/**
 * Standard WordPress login-page passkey controls.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

final class Login_Page {

	private const HANDLE = 'pwsec-passkeys-login';

	private bool $registered = false;

	public function register_hooks(): void {
		if ( $this->registered ) {
			return;
		}

		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'login_init', array( $this, 'maybe_render_interim_success' ) );
		add_action( 'login_form', array( $this, 'render_controls' ) );
		$this->registered = true;
	}

	public function render_controls(): void {
		if ( ! $this->is_login_action() || $this->is_interim_success_request() ) {
			return;
		}
		?>
		<div class="pwsec-passkey-login" data-pwsec-passkey-login hidden>
			<button type="button" class="button button-secondary button-large" data-pwsec-passkey-submit>
		<?php esc_html_e( 'Sign in with passkey', 'presswow-security' ); ?>
			</button>
			<p class="pwsec-passkey-login__error" data-pwsec-passkey-error role="alert" aria-atomic="true" hidden></p>
		</div>
		<?php
	}

	public function enqueue_assets(): void {
		if ( ! $this->is_login_action() || $this->is_interim_success_request() ) {
			return;
		}

		Feature::enqueue_asset(
			'login',
			self::HANDLE,
			'pwsecPasskeyLogin',
			array(
				'startUrl'          => rest_url( 'pwsec/v1/passkeys/authentication/start' ),
				'finishUrl'         => rest_url( 'pwsec/v1/passkeys/authentication/finish' ),
				'interimSuccessUrl' => add_query_arg(
					array(
						'interim-login'                 => '1',
						'pwsec-passkey-interim-success' => '1',
					),
					wp_login_url()
				),
				'loginError'        => __(
					'Passkey sign-in failed. Try again or use your WordPress password.',
					'presswow-security'
				),
			)
		);

		if ( wp_script_is( self::HANDLE, 'registered' ) ) {
			add_filter( 'script_loader_tag', array( $this, 'add_rocket_loader_bypass' ), 10, 3 );
		}
	}

	public function maybe_render_interim_success(): void {
		if ( ! $this->is_interim_success_request() || ! is_user_logged_in() ) {
			return;
		}

		global $interim_login;
		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Core expects this string on interim completion.
		$interim_login   = 'success';
		$customize_login = $this->is_customize_login_request();
		if ( $customize_login ) {
			wp_enqueue_script( 'customize-base' );
		}

		$message = '<p class="message">' . esc_html__( 'You have logged in successfully.', 'presswow-security' ) . '</p>';
		login_header( '', $message );
		?>
		</div>
		<?php
		do_action( 'login_footer' );

		if ( $customize_login ) {
			$customize_url = wp_json_encode( wp_customize_url() );
			$script        = "setTimeout(function(){new wp.customize.Messenger({url:{$customize_url},channel:'login'}).send('login')},1000);";
			wp_print_inline_script_tag( $script );
		}
		?>
		</body></html>
		<?php
		exit;
	}

	/**
	 * Keep the WebAuthn login script and its inline configuration out of Cloudflare Rocket Loader.
	 *
	 * @param mixed $tag    Complete script markup for the handle.
	 * @param mixed $handle Registered WordPress script handle.
	 * @param mixed $src    Registered script source URL.
	 * @return mixed
	 */
	public function add_rocket_loader_bypass( mixed $tag, mixed $handle = '', mixed $src = '' ): mixed {
		unset( $src );

		if ( ! is_string( $tag ) || ! is_string( $handle ) || self::HANDLE !== $handle || str_contains( $tag, 'data-cfasync=' ) ) {
			return $tag;
		}

		return str_replace( '<script ', '<script data-cfasync="false" ', $tag );
	}

	private function is_login_action(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing check on wp-login.php.
		$requested = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] )
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing check on wp-login.php.
		? sanitize_key( wp_unslash( $_REQUEST['action'] ) )
		: 'login';

		return '' === $requested || 'login' === $requested;
	}

	private function is_interim_success_request(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing flags on wp-login.php.
		$raw_interim = $_REQUEST['interim-login'] ?? null;
		$interim     = is_string( $raw_interim ) && '1' === sanitize_text_field( wp_unslash( $raw_interim ) );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing flags on wp-login.php.
		$raw_success = $_REQUEST['pwsec-passkey-interim-success'] ?? null;
		$success     = is_string( $raw_success ) && '1' === sanitize_text_field( wp_unslash( $raw_success ) );

		return $interim && $success;
	}

	private function is_customize_login_request(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only login context flag.
		$raw_customize = $_REQUEST['customize-login'] ?? null;

		return is_string( $raw_customize ) && '1' === sanitize_text_field( wp_unslash( $raw_customize ) );
	}
}
