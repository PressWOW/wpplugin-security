function cloneOptions( options ) {
	if (
		! options ||
		typeof options !== 'object' ||
		Array.isArray( options )
	) {
		throw new TypeError( 'Invalid WebAuthn options.' );
	}

	return {
		...options,
	};
}

function isArrayBuffer( value ) {
	return (
		value instanceof ArrayBuffer ||
		Object.prototype.toString.call( value ) === '[object ArrayBuffer]'
	);
}

function isBinary( value ) {
	return isArrayBuffer( value ) || ArrayBuffer.isView( value );
}

function toUint8Array( value ) {
	if ( isArrayBuffer( value ) ) {
		return new Uint8Array( value );
	}
	if ( ArrayBuffer.isView( value ) ) {
		return new Uint8Array(
			value.buffer,
			value.byteOffset,
			value.byteLength
		);
	}
	throw new TypeError( 'Invalid WebAuthn binary value.' );
}

export function encodeBase64Url( value ) {
	const bytes = toUint8Array( value );
	let binary = '';
	bytes.forEach( ( byte ) => {
		binary += String.fromCharCode( byte );
	} );

	return globalThis
		.btoa( binary )
		.replace( /\+/g, '-' )
		.replace( /\//g, '_' )
		.replace( /=+$/u, '' );
}

export function decodeBase64Url( value ) {
	if (
		typeof value !== 'string' ||
		value.length === 0 ||
		value.length % 4 === 1 ||
		! /^[A-Za-z0-9_-]+$/.test( value )
	) {
		throw new TypeError( 'Invalid base64url value.' );
	}

	const base64 = value.replace( /-/g, '+' ).replace( /_/g, '/' );
	const padded = base64.padEnd(
		base64.length + ( ( 4 - ( base64.length % 4 ) ) % 4 ),
		'='
	);
	let binary;

	try {
		binary = globalThis.atob( padded );
	} catch {
		throw new TypeError( 'Invalid base64url value.' );
	}

	const bytes = Uint8Array.from( binary, ( character ) =>
		character.charCodeAt( 0 )
	);
	if ( encodeBase64Url( bytes.buffer ) !== value ) {
		throw new TypeError( 'Invalid base64url value.' );
	}
	return bytes.buffer;
}

export function parseCreationOptions( options ) {
	const parsed = cloneOptions( options );
	parsed.challenge = decodeBase64Url( parsed.challenge );
	if (
		! parsed.user ||
		typeof parsed.user !== 'object' ||
		Array.isArray( parsed.user )
	) {
		throw new TypeError( 'Invalid WebAuthn options.' );
	}
	parsed.user = {
		...parsed.user,
		id: decodeBase64Url( parsed.user.id ),
	};

	if ( Array.isArray( parsed.excludeCredentials ) ) {
		parsed.excludeCredentials = parsed.excludeCredentials.map(
			( descriptor ) => ( {
				...descriptor,
				id: decodeBase64Url( descriptor.id ),
			} )
		);
	}

	return parsed;
}

export function parseRequestOptions( options ) {
	const parsed = cloneOptions( options );
	parsed.challenge = decodeBase64Url( parsed.challenge );
	if ( Array.isArray( parsed.allowCredentials ) ) {
		parsed.allowCredentials = parsed.allowCredentials.map(
			( descriptor ) => ( {
				...descriptor,
				id: decodeBase64Url( descriptor.id ),
			} )
		);
	}

	return parsed;
}

function serializeResponse( response ) {
	if ( ! isBinary( response.clientDataJSON ) ) {
		throw new TypeError( 'Invalid WebAuthn credential.' );
	}

	const serialized = {
		clientDataJSON: encodeBase64Url( response.clientDataJSON ),
	};

	if ( isBinary( response.attestationObject ) ) {
		serialized.attestationObject = encodeBase64Url(
			response.attestationObject
		);
		if ( typeof response.getTransports === 'function' ) {
			try {
				const transports = response.getTransports();
				if ( Array.isArray( transports ) ) {
					serialized.transports = transports.filter(
						( transport ) => typeof transport === 'string'
					);
				}
			} catch {
				// Optional WebAuthn transport list.
			}
		}
		if ( typeof response.getPublicKeyAlgorithm === 'function' ) {
			try {
				const algorithm = response.getPublicKeyAlgorithm();
				if ( typeof algorithm === 'number' ) {
					serialized.publicKeyAlgorithm = algorithm;
				}
			} catch {
				// Optional WebAuthn algorithm metadata.
			}
		}
		if ( typeof response.getPublicKey === 'function' ) {
			try {
				const publicKey = response.getPublicKey();
				serialized.publicKey = isBinary( publicKey )
					? encodeBase64Url( publicKey )
					: null;
			} catch {
				// Optional WebAuthn public key metadata.
			}
		}
		if ( typeof response.getAuthenticatorData === 'function' ) {
			try {
				const authenticatorData = response.getAuthenticatorData();
				serialized.authenticatorData = isBinary( authenticatorData )
					? encodeBase64Url( authenticatorData )
					: null;
			} catch {
				// Optional WebAuthn authenticator data metadata.
			}
		}
		return serialized;
	}

	if (
		! isBinary( response.authenticatorData ) ||
		! isBinary( response.signature )
	) {
		throw new TypeError( 'Invalid WebAuthn credential.' );
	}

	serialized.authenticatorData = encodeBase64Url(
		response.authenticatorData
	);
	serialized.signature = encodeBase64Url( response.signature );
	serialized.userHandle =
		isBinary( response.userHandle ) && response.userHandle.byteLength > 0
			? encodeBase64Url( response.userHandle )
			: null;
	return serialized;
}

function readClientExtensionResults( credential ) {
	if ( typeof credential.getClientExtensionResults !== 'function' ) {
		return {};
	}

	try {
		const extensions = credential.getClientExtensionResults();
		if (
			extensions &&
			typeof extensions === 'object' &&
			! Array.isArray( extensions )
		) {
			return extensions;
		}
	} catch {
		return {};
	}

	return {};
}

export function serializeCredential( credential ) {
	if (
		credential &&
		! isBinary( credential.rawId ) &&
		typeof credential.toJSON === 'function'
	) {
		return credential.toJSON();
	}

	if (
		! credential ||
		typeof credential.id !== 'string' ||
		typeof credential.type !== 'string' ||
		! isBinary( credential.rawId ) ||
		! credential.response
	) {
		throw new TypeError( 'Invalid WebAuthn credential.' );
	}

	const attachment =
		credential.authenticatorAttachment === 'platform' ||
		credential.authenticatorAttachment === 'cross-platform'
			? credential.authenticatorAttachment
			: null;

	return {
		id: credential.id,
		rawId: encodeBase64Url( credential.rawId ),
		type: credential.type,
		authenticatorAttachment: attachment,
		response: serializeResponse( credential.response ),
		clientExtensionResults: readClientExtensionResults( credential ),
	};
}

export function isWebAuthnAuthenticationAvailable(
	credentials = globalThis.navigator?.credentials,
	credentialApi = globalThis.PublicKeyCredential
) {
	return Boolean(
		credentialApi && credentials && typeof credentials.get === 'function'
	);
}

export function isWebAuthnRegistrationAvailable(
	credentials = globalThis.navigator?.credentials,
	credentialApi = globalThis.PublicKeyCredential
) {
	return Boolean(
		credentialApi && credentials && typeof credentials.create === 'function'
	);
}

export async function requestJson( fetcher, url, body, headers = {} ) {
	const response = await fetcher( url, {
		method: 'POST',
		credentials: 'same-origin',
		headers: {
			'Content-Type': 'application/json',
			...headers,
		},
		body: JSON.stringify( body ),
	} );
	if ( ! response.ok ) {
		throw new Error( 'Passkey request failed.' );
	}

	const data = await response.json();
	if ( ! data || typeof data !== 'object' || Array.isArray( data ) ) {
		throw new Error( 'Passkey request failed.' );
	}
	return data;
}
