/**
 * Secret Preview Link block-editor toolbar action.
 */

/* eslint-disable import/no-unresolved, import/no-extraneous-dependencies -- WordPress provides these dependency-extracted packages in the editor runtime. */

import apiFetch from '@wordpress/api-fetch';
import { Button } from '@wordpress/components';
import { dispatch, select } from '@wordpress/data';
import { createRoot } from '@wordpress/element';
import { store as editorStore } from '@wordpress/editor';
import { __ } from '@wordpress/i18n';
import { link as linkIcon } from '@wordpress/icons';
import { store as noticesStore } from '@wordpress/notices';
import { copyToClipboard, resolvePreviewUrl } from './helpers';
import { createToolbarLifecycle } from './toolbar-lifecycle';

let activeCleanup = null;

export function initializeEditor( config ) {
	async function handleCopyClick() {
		const postId =
			select( editorStore ).getCurrentPostId() || config.postId;
		if ( ! postId ) {
			dispatch( noticesStore ).createErrorNotice(
				__(
					'Save the post first to generate a preview link.',
					'presswow-security'
				),
				{ type: 'snackbar', id: 'pwsec-secret-preview-error' }
			);
			return;
		}

		let url;
		try {
			url = await resolvePreviewUrl( postId, config, apiFetch );
		} catch ( error ) {
			const message =
				404 === error?.data?.status
					? __(
							'Save the post first to generate a preview link.',
							'presswow-security'
						)
					: __(
							'Could not generate preview link.',
							'presswow-security'
						);
			dispatch( noticesStore ).createErrorNotice( message, {
				type: 'snackbar',
				id: 'pwsec-secret-preview-error',
			} );
			return;
		}

		if (
			await copyToClipboard( url, {
				clipboard: navigator.clipboard,
				document,
			} )
		) {
			dispatch( noticesStore ).createSuccessNotice(
				__( 'Preview link copied to clipboard.', 'presswow-security' ),
				{
					type: 'snackbar',
					id: 'pwsec-secret-preview-copied',
					actions: [
						{
							url,
							label: __( 'Open link', 'presswow-security' ),
						},
					],
				}
			);
			return;
		}

		dispatch( noticesStore ).createErrorNotice(
			__( 'Could not copy link to clipboard.', 'presswow-security' ),
			{ type: 'snackbar', id: 'pwsec-secret-preview-error' }
		);
	}

	function SecretPreviewButton() {
		return (
			<Button
				icon={ linkIcon }
				label={ __( 'Copy secret preview link', 'presswow-security' ) }
				showTooltip
				size="compact"
				onClick={ handleCopyClick }
			/>
		);
	}

	activeCleanup?.();
	const cleanup = createToolbarLifecycle( {
		document,
		window,
		mount: ( container ) => {
			const root = createRoot( container );
			root.render( <SecretPreviewButton /> );
			return root;
		},
	} );
	activeCleanup = () => {
		cleanup();
		activeCleanup = null;
	};

	return activeCleanup;
}

if ( typeof window !== 'undefined' && window.pwsecSecretPreview ) {
	initializeEditor( window.pwsecSecretPreview );
}
