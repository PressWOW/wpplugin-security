export async function resolvePreviewUrl( postId, config, request ) {
	try {
		const response = await request( {
			path: `${ config.restPath.replace( /\/$/, '' ) }/${ postId }`,
			headers: { 'X-WP-Nonce': config.restNonce },
		} );
		if ( response?.url ) {
			return response.url;
		}

		const error = new Error(
			'The preview-link response did not contain a URL.'
		);
		error.code = 'pwsec_preview_link_invalid_response';
		throw error;
	} catch ( error ) {
		if ( typeof error?.code === 'string' && error.code ) {
			throw error;
		}

		// Only transport failures for the localized post use its precomputed token URL.
		if (
			config.fallbackUrl &&
			Number( config.postId ) === Number( postId )
		) {
			return config.fallbackUrl;
		}

		throw error;
	}
}

export async function copyToClipboard( text, runtime ) {
	if ( runtime.clipboard?.writeText ) {
		try {
			await runtime.clipboard.writeText( text );
			return true;
		} catch {
			// Continue with the HTTP-compatible fallback.
		}
	}

	let textarea;
	try {
		textarea = runtime.document.createElement( 'textarea' );
		textarea.value = text;
		textarea.style.position = 'fixed';
		textarea.style.left = '-9999px';
		textarea.style.top = '-9999px';
		runtime.document.body.appendChild( textarea );
		textarea.select();
		return runtime.document.execCommand( 'copy' );
	} catch {
		return false;
	} finally {
		textarea?.remove();
	}
}
