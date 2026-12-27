<?php
/**
 * Maintenance Mode feature composition, admin-bar notice, and Ability registration.
 *
 * @package PressWOW\Security\Features\MaintenanceMode
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\MaintenanceMode;

use PressWOW\Security\Contracts\Feature_Interface;
use PressWOW\Security\Plugin;
use WP_Admin_Bar;

final class Feature implements Feature_Interface {

	public const ABILITY = 'presswow-security/get-maintenance-status';

	private Settings $settings;

	private Maintenance_Controller $controller;

	public function __construct( ?Settings $settings = null ) {
		$this->settings   = $settings ?? new Settings();
		$this->controller = new Maintenance_Controller( $this->settings );
	}

	public function register_hooks(): void {
		$this->controller->register_hooks();
		add_action( 'admin_bar_menu', array( $this, 'add_admin_bar_notice' ), 100 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_bar_styles' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_admin_bar_styles' ) );
		add_action( 'wp_abilities_api_init', array( $this, 'register_ability' ) );
	}

	public function enqueue_admin_bar_styles(): void {
		if ( ! is_admin_bar_showing() || ! is_user_logged_in() || ! $this->settings->is_enabled() ) {
			return;
		}

		wp_add_inline_style(
			'admin-bar',
			'#wpadminbar .ab-top-menu > li#wp-admin-bar-pwsec-maintenance-mode > .ab-item .pwsec-maintenance-badge,'
			. '#wpadminbar .ab-top-menu > li#wp-admin-bar-pwsec-maintenance-mode:hover > .ab-item .pwsec-maintenance-badge,'
			. '#wpadminbar .ab-top-menu > li#wp-admin-bar-pwsec-maintenance-mode.hover > .ab-item .pwsec-maintenance-badge{'
			. 'display:inline-flex;align-items:center;padding:2px 8px;border-radius:4px;'
			. 'background:#b32d2e;color:#fff;border:1px solid rgb(255 255 255 / 35%);'
			. 'font-size:12px;font-weight:600;line-height:1.4;vertical-align:middle;'
			. '}'
		);
	}

	public function add_admin_bar_notice( mixed $admin_bar ): void {
		if ( ! $admin_bar instanceof WP_Admin_Bar || ! is_user_logged_in() || ! $this->settings->is_enabled() ) {
			return;
		}

		$admin_bar->add_node(
			array(
				'id'    => 'pwsec-maintenance-mode',
				'title' => '<span class="pwsec-maintenance-badge">' . esc_html__( 'Maintenance Mode', 'presswow-security' ) . '</span>',
				'href'  => admin_url( 'tools.php?pwsec_settings=maintenance-mode#pwsec-feature-maintenance-mode' ),
			)
		);
		$admin_bar->add_node(
			array(
				'id'     => 'pwsec-maintenance-bypass-url',
				'parent' => 'pwsec-maintenance-mode',
				'title'  => esc_html__( 'Open Bypass URL', 'presswow-security' ),
				'href'   => home_url( '/?' . $this->settings->get_bypass_parameter() ),
			)
		);
	}

	public function register_ability(): void {
		wp_register_ability(
			self::ABILITY,
			array(
				'label'                 => __( 'Get Maintenance Status', 'presswow-security' ),
				'description'           => __( 'Returns whether Maintenance Mode is enabled along with notice text, Retry-After duration, and bypass parameter.', 'presswow-security' ),
				'category'              => Plugin::ABILITY_CATEGORY,
				'input_schema'          => array(
					'type'                 => 'object',
					'additionalProperties' => false,
					'properties'           => array(),
				),
				'output_schema'         => array(
					'type'                 => 'object',
					'additionalProperties' => false,
					'properties'           => array(
						'enabled'          => array( 'type' => 'boolean' ),
						'message'          => array( 'type' => 'string' ),
						'retry_after'      => array( 'type' => 'integer' ),
						'bypass_parameter' => array( 'type' => 'string' ),
					),
				),
				'execute_callback'      => array( $this, 'execute_ability' ),
				'required_capabilities' => array( 'manage_options' ),
				'meta'                  => array(
					'annotations'  => array(
						'readonly'    => true,
						'destructive' => false,
						'idempotent'  => true,
					),
					'public'       => true,
					'show_in_rest' => true,
				),
			)
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function execute_ability(): array {
		return array(
			'enabled'          => $this->settings->is_enabled(),
			'message'          => $this->settings->get_message(),
			'retry_after'      => $this->settings->get_retry_after(),
			'bypass_parameter' => $this->settings->get_bypass_parameter(),
		);
	}
}
