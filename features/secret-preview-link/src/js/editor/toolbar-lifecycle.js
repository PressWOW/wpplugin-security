const CONTAINER_ID = 'pwsec-secret-preview-button';

export function createToolbarLifecycle( runtime ) {
	const { document, window, mount } = runtime;
	let container = null;
	let root = null;
	let cleaned = false;
	let syncing = false;
	let frameId = null;

	function unmount() {
		root?.unmount();
		root = null;
		container?.remove();
		container = null;
	}

	function sync() {
		if ( cleaned || syncing ) {
			return;
		}

		syncing = true;
		try {
			const settingsArea = document.querySelector(
				'.editor-header__settings'
			);
			if (
				container &&
				( ! container.isConnected ||
					container.parentElement !== settingsArea )
			) {
				unmount();
			}

			if ( ! settingsArea || container?.isConnected ) {
				return;
			}

			document.getElementById( CONTAINER_ID )?.remove();
			container = document.createElement( 'div' );
			container.id = CONTAINER_ID;
			container.style.display = 'contents';
			const publishButton = settingsArea.querySelector(
				'.editor-post-publish-button__button, .editor-post-publish-panel__toggle'
			);
			if ( publishButton ) {
				settingsArea.insertBefore( container, publishButton );
			} else {
				settingsArea.appendChild( container );
			}
			root = mount( container );
		} finally {
			syncing = false;
		}
	}

	function scheduleSync() {
		if ( cleaned || syncing || frameId !== null ) {
			return;
		}

		if ( typeof window.requestAnimationFrame === 'function' ) {
			frameId = window.requestAnimationFrame( () => {
				frameId = null;
				sync();
			} );
		} else {
			sync();
		}
	}

	const observer = new window.MutationObserver( scheduleSync );
	observer.observe( document.body || document.documentElement, {
		childList: true,
		subtree: true,
	} );

	function cleanup() {
		if ( cleaned ) {
			return;
		}

		cleaned = true;
		if (
			frameId !== null &&
			typeof window.cancelAnimationFrame === 'function'
		) {
			window.cancelAnimationFrame( frameId );
			frameId = null;
		}
		observer.disconnect();
		window.removeEventListener( 'pagehide', cleanup );
		window.removeEventListener( 'beforeunload', cleanup );
		unmount();
	}

	window.addEventListener( 'pagehide', cleanup );
	window.addEventListener( 'beforeunload', cleanup );
	sync();

	return cleanup;
}
