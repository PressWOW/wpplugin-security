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
				'loginError'        => __( 'Passkey sign-in failed. Try again or use your WordPress password.', 'presswow-security' ),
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
		$customize_login = self::request_flag( 'customize-login' );
		if ( $customize_login ) {
			wp_enqueue_script( 'customize-base' );
		}

		login_header( '', '<p class="message">' . esc_html__( 'You have logged in successfully.', 'presswow-security' ) . '</p>' );
		echo '</div>';
		do_action( 'login_footer' );

		if ( $customize_login ) {
			$customize_url = wp_json_encode( wp_customize_url(), JSON_HEX_TAG );
			wp_print_inline_script_tag( "setTimeout(function(){new wp.customize.Messenger({url:{$customize_url},channel:'login'}).send('login')},1000);" );
		}
		echo '</body></html>';
		exit;
	}

	public function add_rocket_loader_bypass( mixed $tag, mixed $handle = '', mixed $src = '' ): mixed {
		unset( $src );
		return is_string( $tag ) && self::HANDLE === $handle && ! str_contains( $tag, 'data-cfasync=' )
		? str_replace( '<script ', '<script data-cfasync="false" ', $tag )
		: $tag;
	}

	private function is_login_action(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing check on wp-login.php.
		$requested = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login';
		return '' === $requested || 'login' === $requested;
	}

	private function is_interim_success_request(): bool {
		return self::request_flag( 'interim-login' ) && self::request_flag( 'pwsec-passkey-interim-success' );
	}

	private static function request_flag( string $key ): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing flag on wp-login.php.
		$raw = $_REQUEST[ $key ] ?? null;
		return is_string( $raw ) && '1' === sanitize_text_field( wp_unslash( $raw ) );
	}
}
