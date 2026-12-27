<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: scripts/templates/plugin-kernel/Admin_Feature_Interface.php.tpl
 * Regenerate with: scripts/sync-plugin-kernel
 */
/**
 * Admin feature interface.
 *
 * @package PressWOW\Security\Contracts
 */

declare( strict_types=1 );

namespace PressWOW\Security\Contracts;

/**
 * Contract for features that register admin-only hooks.
 */
interface Admin_Feature_Interface {

	/**
	 * Register admin-only WordPress hooks for this feature.
	 *
	 * Called only when is_admin() is true.
	 *
	 * @return void
	 */
	public function register_admin_hooks(): void;
}
