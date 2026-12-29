export default {
	'pwsec-secret-preview-link': {
		isEligible: ( post ) =>
			Boolean(
				post?.id &&
				post?.status &&
				post.status !== 'trash' &&
				post.status !== 'auto-draft'
			),
		async callback( posts, { onActionPerformed } = {} ) {
			const post = posts?.[ 0 ];
			const wp = window.wp;
			if ( ! post?.id || ! wp?.apiFetch ) {
				return;
			}
			const notice = wp.data?.dispatch?.( 'core/notices' )?.createNotice;
			const __ = wp.i18n?.__ ?? ( ( text ) => text );

			try {
				const { url } =
					( await wp.apiFetch( {
						path: `/pwsec/v1/preview-link/${ encodeURIComponent( String( post.id ) ) }`,
					} ) ) ?? {};
				if ( ! url ) {
					throw new Error( 'Missing preview URL.' );
				}
				if ( window.navigator?.clipboard?.writeText ) {
					await window.navigator.clipboard.writeText( url );
				} else {
					window.open( url, '_blank', 'noopener' );
				}
				notice?.(
					'success',
					__(
						'Preview link copied to clipboard.',
						'presswow-security'
					),
					{ type: 'snackbar' }
				);
				onActionPerformed?.( posts );
			} catch {
				notice?.(
					'error',
					__(
						'Could not generate preview link.',
						'presswow-security'
					),
					{ type: 'snackbar' }
				);
			}
		},
	},
};
