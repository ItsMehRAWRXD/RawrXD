/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/
// @ts-check
"use strict";

(function () {
	// @ts-ignore
	const vscode = acquireVsCodeApi();

	// Defense in depth (RawrXD C06, approved by Oh G): settings.src is read from
	// the DOM. Accept only the URL forms the extension host produces, and return
	// the original string unchanged: https (webview resource URIs such as
	// https://<id>.vscode-resource.vscode-cdn.net/...), the legacy
	// vscode-resource / vscode-webview-resource schemes, or the inline empty-PNG
	// data URI. Anything else yields null; the caller does not assign a source.
	// An accepted URL is returned with raw '"' and '<' percent-encoded (the same
	// normalization the browser URL parser applies), so no HTML metacharacter
	// can reach the src attribute; every other accepted URL is returned as-is.
	function encodeMetaCharacter(character) {
		return character === '"' ? '%22' : '%3C';
	}

	function safeMediaSrc(src) {
		if (typeof src !== 'string') {
			return null;
		}
		const isAllowed =
			/^https:\/\/[^\s/?#]+(?:[/?#][^\s]*)?$/i.test(src) ||
			/^vscode-(?:webview-)?resource:\/\/[^\s/?#]+(?:[/?#][^\s]*)?$/i.test(src) ||
			/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(src);
		if (!isAllowed) {
			return null;
		}
		return src.replace(/["<]/g, encodeMetaCharacter);
	}

	function getSettings() {
		const element = document.getElementById('settings');
		if (element) {
			const data = element.getAttribute('data-settings');
			if (data) {
				return JSON.parse(data);
			}
		}

		throw new Error(`Could not load settings`);
	}

	const settings = getSettings();

	// State
	let hasLoadedMedia = false;

	// Elements
	const video = document.createElement('video');
	const videoSrc = settings.src === null ? null : safeMediaSrc(settings.src);
	const rejectedSrc = settings.src !== null && videoSrc === null;
	if (videoSrc !== null) {
		// Set a validated URL as an attribute; never interpret it as HTML.
		video.setAttribute('src', videoSrc);
	}
	video.playsInline = true;
	video.controls = true;
	video.autoplay = settings.autoplay;
	video.muted = settings.autoplay;
	video.loop = settings.loop;

	function onLoaded() {
		if (hasLoadedMedia) {
			return;
		}
		hasLoadedMedia = true;

		document.body.classList.remove('loading');
		document.body.classList.add('ready');
		document.body.append(video);
	}

	video.addEventListener('error', e => {
		if (hasLoadedMedia) {
			return;
		}

		hasLoadedMedia = true;
		document.body.classList.add('error');
		document.body.classList.remove('loading');
	});

	if (rejectedSrc) {
		hasLoadedMedia = true;
		document.body.classList.add('error');
		document.body.classList.remove('loading');
	} else if (settings.src === null) {
		onLoaded();
	} else {
		video.addEventListener('canplaythrough', () => {
			onLoaded();
		});
	}

	document.querySelector('.open-file-link')?.addEventListener('click', (e) => {
		e.preventDefault();
		vscode.postMessage({
			type: 'reopen-as-text',
		});
	});
}());
