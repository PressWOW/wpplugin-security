<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: scripts/templates/plugin-kernel/Feature_List_Page.security.php.tpl
 * Regenerate with: scripts/sync-plugin-kernel
 */
/**
 * Feature list section on the core Tools screen.
 *
 * Renders a plugin-list-style feature table with inline settings accordions.
 * The table is printed into the core Tools > Available Tools page via the `tool_box` action
 * so every PressWOW plugin's feature list lives in one predictable place
 * instead of each plugin registering its own admin page.
 *
 * @package PressWOW\Security\Admin
 */

declare( strict_types=1 );

namespace PressWOW\Security\Admin;

/**
 * Admin feature list rendered on the Tools screen.
 */
class Feature_List_Page {

	/**
	 * DOM id of the feature list section and table.
	 *
	 * Doubles as the anchor target for the plugin-row "Settings" link.
	 */
	private const SECTION_ID = 'pwsec-features';

	/**
	 * Constructor.
	 *
	 * @param Feature_Manager  $feature_manager  Feature manager instance.
	 * @param Feature_Settings $feature_settings Feature settings helper.
	 */
	public function __construct(
		private Feature_Manager $feature_manager,
		private Feature_Settings $feature_settings,
	) {}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		add_action( 'tool_box', array( $this, 'render_tool_box' ) );
		add_action( 'admin_init', array( $this->feature_manager, 'migrate_autoload_policy' ), 1 );
		add_action( 'admin_init', array( $this, 'handle_actions' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_filter( 'plugin_action_links_' . PWSEC_BASENAME, array( $this, 'add_plugin_action_links' ) );
	}

	/**
	 * Add a "Settings" action link pointing at the Tools feature list.
	 *
	 * @param array<string> $links Existing action links.
	 * @return array<string>
	 */
	public function add_plugin_action_links( array $links ): array {
		$settings_link = sprintf(
			'<a href="%s">%s</a>',
			esc_url( admin_url( 'tools.php' ) . '#' . self::SECTION_ID ),
			esc_html__( 'Settings', 'presswow-security' )
		);
		array_unshift( $links, $settings_link );
		return $links;
	}

	/**
	 * Handle activate/deactivate and settings-save actions.
	 *
	 * Runs on every admin request, so it stays inert unless one of this
	 * plugin's own prefixed parameters is present.
	 *
	 * @return void
	 */
	public function handle_actions(): void {
		if ( isset( $_POST['pwsec_save_settings'], $_POST['pwsec_feature'] ) ) {
			$this->handle_settings_save();
			return;
		}

		$raw_action = $_GET['pwsec_action'] ?? '';
		$raw_slug   = $_GET['pwsec_feature'] ?? '';
		$action     = is_string( $raw_action ) ? sanitize_text_field( wp_unslash( $raw_action ) ) : '';
		$slug       = is_string( $raw_slug ) ? sanitize_text_field( wp_unslash( $raw_slug ) ) : '';

		if ( ! in_array( $action, array( 'activate', 'deactivate' ), true ) || '' === $slug ) {
			return;
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$raw_nonce = $_GET['_wpnonce'] ?? '';
		$nonce     = is_string( $raw_nonce ) ? sanitize_text_field( wp_unslash( $raw_nonce ) ) : '';
		if ( ! wp_verify_nonce( $nonce, "pwsec_{$action}_{$slug}" ) ) {
			wp_nonce_ays( "pwsec_{$action}_{$slug}" );
		}

		if ( 'activate' === $action ) {
			if ( $this->feature_manager->activate( $slug ) ) {
				$this->validate_passkeys_activation( $slug );
			}
		} elseif ( 'deactivate' === $action ) {
			$this->feature_manager->deactivate( $slug );
		}

		wp_safe_redirect( admin_url( 'tools.php' ) . '#' . $this->get_feature_anchor( $slug ) );
		exit;
	}

	/**
	 * Enqueue admin assets on the Tools screen only.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function enqueue_assets( string $hook ): void {
		if ( 'tools.php' !== $hook ) {
			return;
		}

		wp_enqueue_style(
			'pwsec-feature-list',
			PWSEC_URL . 'assets/css/feature-list.css',
			array( 'wp-theme' ),
			PWSEC_VERSION
		);
	}

	/**
	 * Render the feature list section on the Tools screen.
	 *
	 * @return void
	 */
	public function render_tool_box(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$this->render_passkeys_activation_failure();
		$features = $this->feature_manager->get_all_features();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only settings panel selection.
		$raw_settings_slug = $_GET['pwsec_settings'] ?? '';
		$settings_slug     = is_string( $raw_settings_slug ) ? sanitize_key( wp_unslash( $raw_settings_slug ) ) : '';

		?>
		<div class="pwsec-feature-list-section">
		<?php
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Redirect confirmation notice.
		$raw_saved = $_GET['pwsec_saved'] ?? '';
		if ( is_string( $raw_saved ) && '1' === sanitize_key( wp_unslash( $raw_saved ) ) ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Settings saved.', 'presswow-security' ) . '</p></div>';
		}
		?>
			<h2><?php esc_html_e( 'Security & Privacy Features', 'presswow-security' ); ?></h2>

		<?php if ( empty( $features ) ) : ?>
				<p><?php esc_html_e( 'No features found. Add features to the features/ directory.', 'presswow-security' ); ?></p>
			<?php else : ?>
				<table id="<?php echo esc_attr( self::SECTION_ID ); ?>" class="wp-list-table widefat plugins pwsec-feature-list">
					<thead>
						<tr>
							<th scope="col" class="manage-column column-name column-primary">
				<?php esc_html_e( 'Feature', 'presswow-security' ); ?>
							</th>
							<th scope="col" class="manage-column column-description">
				<?php esc_html_e( 'Description', 'presswow-security' ); ?>
							</th>
						</tr>
					</thead>
					<tbody>
				<?php foreach ( $features as $slug => $feature ) : ?>
					<?php $this->render_feature_row( $slug, $feature, $settings_slug ); ?>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Render a single feature row.
	 *
	 * @param string $slug          Feature slug.
	 * @param array{name?: string, version?: string, description?: string, path?: string} $feature Feature data from feature.json.
	 * @param string $settings_slug Currently open settings slug.
	 * @return void
	 */
	private function render_feature_row( string $slug, array $feature, string $settings_slug ): void {
		$is_active     = $this->feature_manager->is_active( $slug );
		$row_classes   = $is_active ? 'active' : 'inactive';
		$name          = (string) ( $feature['name'] ?? $slug );
		$version       = (string) ( $feature['version'] ?? '' );
		$description   = (string) ( $feature['description'] ?? '' );
		$has_settings  = $this->feature_settings->has_settings( $feature );
		$show_settings = $is_active && $has_settings && $settings_slug === $slug;

		?>
		<tr id="<?php echo esc_attr( $this->get_feature_anchor( $slug ) ); ?>" class="<?php echo esc_attr( $row_classes ); ?>">
			<td class="plugin-title column-primary">
				<strong><?php echo esc_html( $name ); ?></strong>
				<div class="row-actions visible">
		<?php if ( $is_active ) : ?>
						<span class="deactivate">
							<a href="<?php echo esc_url( $this->get_action_url( 'deactivate', $slug ) ); ?>">
			<?php esc_html_e( 'Deactivate', 'presswow-security' ); ?>
							</a>
						</span>
			<?php if ( $has_settings ) : ?>
							<span class="pwsec-separator"> | </span>
							<span class="settings">
								<a href="<?php echo esc_url( $this->get_settings_url( $slug, ! $show_settings ) ); ?>">
				<?php esc_html_e( 'Settings', 'presswow-security' ); ?>
								</a>
							</span>
						<?php endif; ?>
				<?php else : ?>
						<span class="activate">
							<a href="<?php echo esc_url( $this->get_action_url( 'activate', $slug ) ); ?>">
					<?php esc_html_e( 'Activate', 'presswow-security' ); ?>
							</a>
						</span>
					<?php endif; ?>
				</div>
			</td>
			<td class="column-description desc">
				<div class="plugin-description">
					<p><?php echo esc_html( $description ); ?></p>
				</div>
				<div class="second plugin-version-author-uri">
		<?php if ( $version ) : ?>
			<?php
			printf(
							/* translators: %s: version number */
				esc_html__( 'Version %s', 'presswow-security' ),
				esc_html( $version )
			);
			?>
					<?php endif; ?>
				</div>
			</td>
		</tr>
		<?php if ( $show_settings ) : ?>
			<tr class="pwsec-settings-row">
				<td colspan="2">
					<div class="pwsec-settings-accordion">
			<?php $this->feature_settings->render_form( $slug, $feature, $this->get_settings_form_url( $slug ) ); ?>
					</div>
				</td>
			</tr>
		<?php endif; ?>
		<?php
	}

	/**
	 * Handle a native settings save.
	 *
	 * @return void
	 */
	private function handle_settings_save(): void {
		$raw_slug = $_POST['pwsec_feature'] ?? '';
		if ( ! is_string( $raw_slug ) ) {
			return;
		}

		$slug = sanitize_key( wp_unslash( $raw_slug ) );
		if ( '' === $slug || ! $this->feature_manager->is_active( $slug ) ) {
			return;
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		check_admin_referer( 'pwsec_save_settings_' . $slug );

		$feature = $this->feature_manager->get_feature( $slug );
		if ( null === $feature || ! $this->feature_settings->has_settings( $feature ) ) {
			return;
		}

		$settings = isset( $_POST['settings'] ) && is_array( $_POST['settings'] )
		? wp_unslash( $_POST['settings'] )
		: array();

		$this->feature_settings->save( $slug, $feature, $settings );

		wp_safe_redirect(
			add_query_arg(
				array(
					'pwsec_settings' => $slug,
					'pwsec_saved'    => '1',
				),
				admin_url( 'tools.php' )
			) . '#' . $this->get_feature_anchor( $slug )
		);
		exit;
	}

	/**
	 * Build URL for activate/deactivate actions.
	 *
	 * @param string $action Action name (activate or deactivate).
	 * @param string $slug   Feature slug.
	 * @return string
	 */
	private function get_action_url( string $action, string $slug ): string {
		return wp_nonce_url(
			add_query_arg(
				array(
					'pwsec_action'  => $action,
					'pwsec_feature' => $slug,
				),
				admin_url( 'tools.php' )
			),
			"pwsec_{$action}_{$slug}"
		);
	}

	/**
	 * Build URL for toggling the settings accordion.
	 *
	 * @param string $slug Feature slug.
	 * @param bool   $open Whether to open settings.
	 * @return string
	 */
	private function get_settings_url( string $slug, bool $open = true ): string {
		$url = admin_url( 'tools.php' );

		if ( $open ) {
			$url = add_query_arg( array( 'pwsec_settings' => $slug ), $url );
		}

		return $url . '#' . $this->get_feature_anchor( $slug );
	}

	/**
	 * Build the settings form action URL.
	 *
	 * @param string $slug Feature slug.
	 * @return string
	 */
	private function get_settings_form_url( string $slug ): string {
		return add_query_arg(
			array( 'pwsec_settings' => $slug ),
			admin_url( 'tools.php' )
		) . '#' . $this->get_feature_anchor( $slug );
	}

	/**
	 * Get the DOM anchor for a feature row.
	 *
	 * @param string $slug Feature slug.
	 * @return string Anchor ID.
	 */
	private function get_feature_anchor( string $slug ): string {
		return 'pwsec-feature-' . sanitize_key( $slug );
	}

	/**
	 * Run the Passkeys activation validation from the feature manifest.
	 *
	 * @param string $slug Activated feature slug.
	 * @return void
	 */
	private function validate_passkeys_activation( string $slug ): void {
		if ( 'passkeys' !== $slug ) {
			return;
		}

		$feature       = $this->feature_manager->get_feature_metadata( $slug );
		$feature_class = $feature['feature_class'] ?? null;
		$validator     = array( $feature_class, 'validate_activation' );
		if ( ! is_callable( $validator ) ) {
			return;
		}

		call_user_func( $validator, $this->feature_manager );
	}

	/**
	 * Render the failed Passkeys activation message on the Tools screen.
	 *
	 * @return void
	 */
	private function render_passkeys_activation_failure(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only activation result marker.
		$activation = $_GET['pwsec_passkeys_activation'] ?? '';
		if ( ! is_string( $activation ) || 'failed' !== sanitize_text_field( wp_unslash( $activation ) ) ) {
			return;
		}

		printf(
			'<div class="notice notice-error inline"><p>%s</p></div>',
			esc_html__( 'Passkeys could not be activated.', 'presswow-security' )
		);
	}
}
