const CONTAINER_ID = 'pwsec-secret-preview-button';

export function createToolbarLifecycle( { document, window, mount } ) {
	let container = null;
	let root = null;
	let cleaned = false;
	let syncing = false;
	let frameId = null;

	const unmount = () => {
		root?.unmount();
		container?.remove();
		root = container = null;
	};

	const sync = () => {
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
			settingsArea.insertBefore(
				container,
				settingsArea.querySelector(
					'.editor-post-publish-button__button, .editor-post-publish-panel__toggle'
				) || null
			);
			root = mount( container );
		} finally {
			syncing = false;
		}
	};

	const scheduleSync = () => {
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
	};

	const observer = new window.MutationObserver( scheduleSync );
	observer.observe( document.body || document.documentElement, {
		childList: true,
		subtree: true,
	} );

	const cleanup = () => {
		if ( cleaned ) {
			return;
		}
		cleaned = true;
		if ( frameId !== null ) {
			window.cancelAnimationFrame?.( frameId );
			frameId = null;
		}
		observer.disconnect();
		window.removeEventListener( 'pagehide', cleanup );
		window.removeEventListener( 'beforeunload', cleanup );
		unmount();
	};

	window.addEventListener( 'pagehide', cleanup );
	window.addEventListener( 'beforeunload', cleanup );
	sync();
	return cleanup;
}
