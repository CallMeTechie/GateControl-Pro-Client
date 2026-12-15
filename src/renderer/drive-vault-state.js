/**
 * GateControl -- Drive: vault folders (renderer, no DOM access)
 *
 * Drive 1.9 'vault': folders end-to-end encrypted on the devices. The keys and
 * the crypto stay in the main process (core services/drive-vault.js); the page
 * shows the state of this PC for a vault ("Zugriff anfragen", waiting for an
 * approval with this PC's safety number, open), the requests of other devices
 * with their safety numbers, the recovery key (once, after making a vault or
 * a new key) and the field to type it; "Tresor löschen" (Drive 1.35: the confirmation, „Noch nicht möglich“). Pure helpers for drive-vault-view.js,
 * loaded as a plain script (window.GCDriveVaultState) and required by the
 * node tests (test/drive-18-state.test.js).
 */
(function (root, factory) {
	const api = factory();
	if (typeof module !== 'undefined' && module.exports) module.exports = api;
	else root.GCDriveVaultState = api;
})(typeof self !== 'undefined' ? self : this, function () {
	'use strict';

	const CROCKFORD = /^[0-9A-HJKMNP-TV-Z]{56}$/;
	const str = (v) => (v === null || v === undefined ? '' : String(v));

	/** May this page offer vaults? (the Drive reports 'vault' and this PC keeps keys with DPAPI) */
	function vaultAvailable(me, status) {
		return !!(me && Array.isArray(me.features) && me.features.includes('vault') && status && status.ok && status.supported);
	}

	/**
	 * The card of a vault this PC cannot open yet → { key, text, ask, recover, safetyNumber } — state 'none' (never
	 * asked, or declined): "Zugriff anfragen"; 'pending': waiting (the safety number to compare); 'revoked' like 'none';
	 * 'unsupported': this PC keeps no keys.
	 */
	function gateView(state, { t, safetyNumber = null } = {}) {
		if (state === 'unsupported') return { key: 'unsupported', text: t('drive.vault.gate.unsupported'), ask: false, recover: false, safetyNumber: null };
		if (state === 'pending') {
			return { key: 'pending', text: t('drive.vault.gate.pending'), ask: false, recover: true, safetyNumber: safetyNumber || null };
		}
		return { key: 'none', text: t(state === 'revoked' ? 'drive.vault.gate.revoked' : 'drive.vault.gate.none'), ask: true, recover: true, safetyNumber: null };
	}

	/**
	 * The devices of a vault → { pending: [row], approved: [row] } — row: { deviceId, name, platform, safetyNumber,
	 * mine, via, when }. Revoked ones are left out.
	 */
	function deviceRows(devices, { t } = {}) {
		const rows = (Array.isArray(devices) ? devices : []).filter((d) => d && d.state !== 'revoked').map((d) => ({
			deviceId: d.deviceId,
			state: d.state,
			name: str(d.name) || t('drive.vault.device.unnamed'),
			platform: d.platform === 'windows' ? 'Windows' : d.platform === 'android' ? 'Android' : d.platform === 'ios' ? 'iOS' : d.platform ? str(d.platform) : t('drive.vault.device.portal'),
			safetyNumber: str(d.safetyNumber),
			mine: !!d.mine,
			via: d.via === 'recovery' ? t('drive.vault.device.viaRecovery') : '',
		}));
		return { pending: rows.filter((r) => r.state === 'pending'), approved: rows.filter((r) => r.state === 'approved') };
	}

	/** Normalised form of a typed recovery key (upper case, no spaces / dashes, O → 0, I/L → 1). */
	function recoveryKeyClean(text) {
		return str(text).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
	}

	/** Does the typed text have the shape of a recovery key (56 Crockford characters)? The check bytes are the core's. */
	function recoveryKeyShape(text) {
		return CROCKFORD.test(recoveryKeyClean(text));
	}

	/** "R30W-5GY4-…" in lines of 4 groups for showing it */
	function recoveryKeyLines(text) {
		const groups = str(text).split('-').filter(Boolean);
		const out = [];
		for (let i = 0; i < groups.length; i += 4) out.push(groups.slice(i, i + 4).join('-'));
		return out;
	}

	/** Does the typed safety number equal the shown one (spaces ignored)? */
	function safetyMatches(typed, shown) {
		const a = str(typed).replace(/\D/g, '');
		const b = str(shown).replace(/\D/g, '');
		return a.length === 20 && a === b;
	}

	/** The bar note in a vault folder: "Ende-zu-Ende verschlüsselt" (+ requests waiting / a new key needed) */
	function folderNote(vault, { t } = {}) {
		const v = vault || {};
		const parts = [t('drive.vault.note')];
		if (v.pending) parts.push(t(v.pending === 1 ? 'drive.vault.pending.one' : 'drive.vault.pending.other', { count: v.pending }));
		if (v.needsRotation) parts.push(t('drive.vault.needsRotation'));
		return parts.join(' · ');
	}

	// Into a vault: "Kopieren" (the originals stay) or "Verschieben" (they are deleted once in the vault), asked every
	// time — "Kopieren" picked at first
	const VAULT_MODES = ['copy', 'move'];
	const VAULT_MODE_DEFAULT = 'copy';

	/** The question's text and button for a mode → { mode, text, ok } ("Verschieben": the originals are deleted for good). */
	function vaultModeView(mode, { t } = {}) {
		const m = VAULT_MODES.includes(mode) ? mode : VAULT_MODE_DEFAULT;
		return m === 'move'
			? { mode: m, text: t('drive.vault.move.confirm.text'), ok: t('drive.vault.move.confirm.ok') }
			: { mode: m, text: t('drive.vault.move.copyText'), ok: t('drive.vault.move.copyOk') };
	}

	const plural = (t, key, n, params) => t(`${key}.${Number(n) === 1 ? 'one' : 'other'}`, { ...(params || {}), count: Number(n) || 0 });

	/**
	 * The toasts after a batch moved into a vault (the core's event drive:vault-move) → [{ text, type }]:
	 * "3 Dateien in den Tresor verschoben – Originale gelöscht"; originals that stayed, by their reason
	 * (open or read-only: "bitte selbst löschen"; changed while uploading; any other); files that did not go up.
	 */
	function moveToasts(m, { t } = {}) {
		const out = [];
		if (!m || typeof m !== 'object') return out;
		const deleted = Number(m.deleted) || 0;
		if (deleted > 0) out.push({ text: plural(t, 'drive.vault.move.done', deleted), type: 'success' });
		const kept = Array.isArray(m.keptFiles) ? m.keptFiles : [];
		const keptCount = Math.max(Number(m.kept) || 0, kept.length);
		const groups = { locked: [], changed: [], other: [] };
		for (const f of kept) groups[f && (f.reason === 'locked' || f.reason === 'changed') ? f.reason : 'other'].push(f);
		// files the list does not name (more than it holds) count as "other"
		const unnamed = Math.max(0, keptCount - kept.length);
		for (const g of ['locked', 'changed', 'other']) {
			const n = groups[g].length + (g === 'other' ? unnamed : 0);
			if (!n) continue;
			const name = n === 1 && groups[g][0] ? str(groups[g][0].name) : '';
			out.push({ text: name ? t(`drive.vault.move.${g}.named`, { name }) : plural(t, `drive.vault.move.${g}`, n), type: 'warning' });
		}
		const notMoved = Number(m.notMoved) || 0;
		if (notMoved > 0) out.push({ text: plural(t, 'drive.vault.move.notMoved', notMoved), type: 'error' });
		return out;
	}

	// ── "Tresor löschen" (Drive plugin 1.35, 'vaultDelete') ─

	/** Does the Drive offer "Tresor löschen" (feature vaultDelete)? */
	function canDeleteVault(me) {
		return !!(me && Array.isArray(me.features) && me.features.includes('vaultDelete'));
	}

	/**
	 * The confirmation of "Tresor löschen" (the core's drive:vault:delete-info { summary, how, name }) → { title, facts,
	 * scope, text, offline, recovery, recoveryText, label, word, go }: the name is typed when this PC deletes it with its
	 * key ('device'), else „LÖSCHEN“ (with the recovery key or as the area's manager — nobody can read the name then).
	 * At once and for good: no trash, no undo.
	 */
	function deleteView(info, { t, scopeLabel = '', size = '' } = {}) {
		const i = info || {};
		const s = i.summary || {};
		const name = i.how === 'device' && i.name ? str(i.name) : '';
		const word = name || t('drive.vault.del.word');
		const scope = s.keyless ? t('drive.vault.del.keyless')
			: s.scope === 'mine' ? t('drive.vault.del.private')
				: [str(scopeLabel), plural(t, 'drive.vault.del.people', s.people)].filter(Boolean).join(' · ');
		return {
			title: name ? t('drive.vault.del.title', { name }) : t('drive.vault.del.titleLocked'),
			facts: [plural(t, 'drive.vault.del.files', s.files), str(size)].filter(Boolean).join(' · '),
			scope,
			text: t(i.how === 'manage' && s.keyless ? 'drive.vault.del.textKeyless' : s.scope === 'mine' ? 'drive.vault.del.text' : 'drive.vault.del.textShared'),
			// Drive 1.37 'vaultPurge': why „LÖSCHEN“ is enough — an own approved device elsewhere, or managing the area
			why: i.how === 'member' ? t('drive.vault.del.memberText') : i.how === 'manage' && !s.keyless ? t('drive.vault.del.manageText') : null,
			offline: s.keyless ? null : t('drive.vault.del.offline'),
			recovery: i.how === 'recovery',
			recoveryText: i.how === 'recovery' ? t('drive.vault.del.recoveryText') : null,
			label: name ? t('drive.vault.del.typeName') : t('drive.vault.del.typeWord', { word }),
			word,
			go: t('drive.vault.del.go'),
		};
	}

	/** Is "Endgültig löschen" ready: the name (or the word) typed exactly, with 'recovery' a recovery key's shape too? */
	function deleteReady(view, typed, key = '') {
		const v = view || {};
		if (!v.word || str(typed).trim().normalize('NFC') !== str(v.word).normalize('NFC')) return false;
		return !v.recovery || recoveryKeyShape(key);
	}

	/** The refusal of "Endgültig löschen" → its text (a wrong recovery key, a used proof, not allowed; else errorText). */
	function deleteErrorText(res, t, errorText) {
		const r = res || {};
		if (r.code === 'recovery_key' || (r.code === 'forbidden' && r.reason === 'recovery_auth')) return t('drive.err.recoveryKey');
		if (r.code === 'forbidden' && r.reason === 'proof') return t('drive.vault.del.proof');
		if (r.code === 'forbidden' && (r.reason === 'device' || r.reason === 'manage')) return t('drive.vault.del.notAllowed');
		return typeof errorText === 'function' ? errorText(r, t) : t('drive.err.generic', { code: str(r.code) || 'failed' });
	}

	/** „Noch nicht möglich“: the folders of „Nur auf diesem Gerät“ → [{ name, device }] (a name without a key here: „Gesperrter Ordner“). */
	function blockedRows(list, { t } = {}) {
		return (Array.isArray(list) ? list : []).map((f) => ({
			name: f && f.name ? str(f.name) : t('drive.vault.del.lockedFolder'),
			device: t('drive.vault.del.onDevice', { device: (f && str(f.deviceName)) || t('drive.vault.del.someDevice') }),
		}));
	}

	return { vaultAvailable, gateView, deviceRows, recoveryKeyClean, recoveryKeyShape, recoveryKeyLines, safetyMatches, folderNote, VAULT_MODES, VAULT_MODE_DEFAULT, vaultModeView, moveToasts, canDeleteVault, deleteView, deleteReady, deleteErrorText, blockedRows };
});
