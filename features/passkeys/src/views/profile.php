<?php
/**
 * Passkey profile controls template.
 *
 * @var array{
 *     target_id: int,
 *     is_owner: bool,
 *     actor_has_credentials: bool,
 *     is_recently_authenticated: bool,
 *     mode: string,
 *     credentials: array<int, \PressWOW\Security\Features\Passkeys\Credential>,
 *     rest_nonce: string
 * }                                                     $view
 * @var \PressWOW\Security\Features\Passkeys\Profile_Page $profile_page
 *
 * @package PressWOW\Security\Features\Passkeys
 */

$is_owner_read_only = \PressWOW\Security\Features\Passkeys\Profile_Page::MODE_OWNER_READ_ONLY === $view['mode'];
$is_owner_editable  = \PressWOW\Security\Features\Passkeys\Profile_Page::MODE_OWNER_EDITABLE === $view['mode'];
$is_administrator   = \PressWOW\Security\Features\Passkeys\Profile_Page::MODE_ADMINISTRATOR_DELETE === $view['mode'];
$has_credentials    = array() !== $view['credentials'];
$has_actions_column = ! $is_owner_read_only;
?>
<h2><?php esc_html_e( 'Passkeys', 'presswow-security' ); ?></h2>
<div
	class="pwsec-passkeys"
	data-pwsec-passkeys
	data-user-id="<?php echo esc_attr( (string) $view['target_id'] ); ?>"
	data-rest-nonce="<?php echo esc_attr( $view['rest_nonce'] ); ?>"
	data-owner="<?php echo $view['is_owner'] ? 'true' : 'false'; ?>"
>
	<div class="pwsec-passkeys__status" data-pwsec-status role="status" aria-live="polite" aria-atomic="true"></div>
	<div class="pwsec-passkeys__error" data-pwsec-error role="alert" aria-atomic="true"></div>

	<?php if ( $is_owner_read_only ) : ?>
		<div class="pwsec-passkeys__confirmation">
			<p><?php esc_html_e( 'Confirm your identity before you add, rename, or delete a passkey.', 'presswow-security' ); ?></p>
			<div class="pwsec-passkeys__controls">
		<?php if ( $view['actor_has_credentials'] ) : ?>
				<button type="button" class="button" data-pwsec-confirm-passkey>
			<?php esc_html_e( 'Confirm with a passkey', 'presswow-security' ); ?>
				</button>
				<span class="pwsec-passkeys__separator" aria-hidden="true">|</span>
			<?php endif; ?>
				<label class="pwsec-passkeys__field" for="pwsec-current-password">
					<span><?php esc_html_e( 'Current WordPress password', 'presswow-security' ); ?></span>
					<input
						type="password"
						id="pwsec-current-password"
						data-pwsec-current-password
						autocomplete="current-password"
						maxlength="4096"
					/>
				</label>
				<button type="button" class="button" data-pwsec-confirm-password>
		<?php esc_html_e( 'Confirm with password', 'presswow-security' ); ?>
				</button>
			</div>
		</div>
	<?php elseif ( $is_owner_editable ) : ?>
		<table class="form-table pwsec-passkeys__steps" role="presentation">
			<tbody>
				<tr class="pwsec-passkeys__enrollment">
					<th scope="row"><?php esc_html_e( 'Add a passkey', 'presswow-security' ); ?></th>
					<td>
						<div class="pwsec-passkeys__controls">
							<label class="pwsec-passkeys__field" for="pwsec-new-passkey-label">
								<span class="screen-reader-text"><?php esc_html_e( 'Passkey label', 'presswow-security' ); ?></span>
								<input
									type="text"
									id="pwsec-new-passkey-label"
									data-pwsec-new-label
									maxlength="100"
								/>
							</label>
							<button type="button" class="button button-secondary" data-pwsec-add-passkey>
		<?php esc_html_e( 'Add passkey', 'presswow-security' ); ?>
							</button>
						</div>
					</td>
				</tr>
			</tbody>
		</table>
	<?php endif; ?>

	<?php if ( $has_credentials ) : ?>
		<table class="widefat striped pwsec-passkeys__table">
			<caption class="screen-reader-text"><?php esc_html_e( 'Registered passkeys', 'presswow-security' ); ?></caption>
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'Label', 'presswow-security' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Passkey type', 'presswow-security' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Created', 'presswow-security' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Last used', 'presswow-security' ); ?></th>
		<?php if ( $has_actions_column ) : ?>
					<th scope="col"><?php esc_html_e( 'Actions', 'presswow-security' ); ?></th>
				<?php endif; ?>
				</tr>
			</thead>
			<tbody data-pwsec-credential-list>
		<?php foreach ( $view['credentials'] as $credential ) : ?>
			<?php $profile_page->render_credential_row( $credential, $view['mode'] ); ?>
			<?php endforeach; ?>
			</tbody>
		</table>
	<?php elseif ( $is_administrator ) : ?>
		<p><?php esc_html_e( 'No passkeys are registered.', 'presswow-security' ); ?></p>
	<?php endif; ?>

	<?php if ( $view['is_owner'] ) : ?>
		<p><?php esc_html_e( 'If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.', 'presswow-security' ); ?></p>
	<?php endif; ?>
</div>
