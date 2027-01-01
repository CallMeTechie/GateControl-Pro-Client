/**
 * GateControl -- Drive: vault folders (renderer view)
 *
 * Drive 1.9 'vault' on the page "Drive" (only while `me` reports the feature
 * and this PC keeps keys under DPAPI): "Neuer Tresor-Ordner" (the recovery key
 * shown once, to be written down), the card of a vault this PC cannot open
 * yet ("Zugriff anfragen" — then this PC's safety number to compare on the
 * approving device — or "Mit Wiederherstellungsschlüssel öffnen"), "Geräte"
 * (requests of other devices with their safety numbers: approve only after
 * comparing, decline) and "Neuen Schlüssel erzeugen" when Drive asks for one.
 * Keys and crypto stay in the main process (core services/drive-vault.js).
 *
 * Drive 1.11: "Neuer Tresor" only from the page's "Neu" menu, with "Wer darf
 * ihn öffnen?" (Nur ich / Mit der Familie teilen / a team folder): the vault
 * always goes into the top folder of that area and shows in the menu under
 * "Tresore". A vault this PC has a key for but that is locked shows the card
 * "Tresor gesperrt" with "Mit Windows Hello entsperren" (core vault lock); when
 * Windows Hello is not set up, the card says so and offers Windows' sign-in
 * options.
 *
 * Drive 1.35 'vaultDelete': "Tresor löschen …" (deleteVault) — the summary, Windows Hello first when approved but
 * locked, the name (or „LÖSCHEN“) typed, then at once and for good; „Noch nicht möglich“ with the folders of „Nur auf
 * diesem Gerät“.
 *
 * Data: window.gatecontrol.drive.vault; logic: drive-vault-state.js
 * (window.GCDriveVaultState) and drive-menu-state.js; texts: drive.vault.*,
 * drive.lock.*. Server text only via textContent.
 */
(function (root) {
	'use strict';

	const VS = root.GCDriveVaultState;
	const DS = root.GCDriveState;

	/**
	 * @param {object} o
	 * @param {object} o.api - window.gatecontrol.drive
	 * @param {Function} o.t
	 * @param {object} o.ui - { el, icon, clear, openDialog }
	 * @param {HTMLElement} o.host
	 * @param {Function} o.toast
	 * @param {Function} o.errorText
	 * @param {() => void} o.changed - the page reloads what it shows
	 * @param {() => object|null} [o.getLock] - the vault lock's last status (Drive 1.11)
	 * @param {(vaultId: string) => void} [o.unlocked] - after "Entsperren": the page opens the vault
	 * @param {() => void} [o.openSettings] - the Drive settings (switch "Mit Windows Hello öffnen")
	 */
	function create(o) {
		const { el, icon, openDialog } = o.ui;
		const t = o.t;
		const vapi = o.api.vault;
		const fail = (err) => ({ ok: false, code: (err && err.code) || 'failed' });
		let nid = 0;
		const nextId = (p) => `${p}-v${++nid}`;

		/** The recovery key, shown once: copy, "Ich habe ihn notiert" before the dialog closes. */
		function showRecoveryKey(dlg, text, { intro }) {
			while (dlg.body.firstChild) dlg.body.removeChild(dlg.body.firstChild);
			while (dlg.foot.firstChild) dlg.foot.removeChild(dlg.foot.firstChild);
			const id = nextId('dv-rk-ok');
			const check = el('input', { id, type: 'checkbox' });
			const done = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.close'), disabled: true });
			check.addEventListener('change', () => { done.disabled = !check.checked; });
			done.addEventListener('click', () => dlg.close(true));
			dlg.body.append(
				el('p', { class: 'dv-p', text: intro }),
				el('div', { class: 'dv-rk', 'aria-label': t('drive.vault.recovery.label') }, VS.recoveryKeyLines(text).map((l) => el('code', { text: l }))),
				el('div', { class: 'dv-note is-warn', text: t('drive.vault.recovery.warn') }),
				el('label', { class: 'dv-check', for: id }, [check, el('span', { text: t('drive.vault.recovery.kept') })]),
			);
			const copy = el('button', { type: 'button', class: 'btn btn-sec' }, [icon('copy', 14), el('span', { text: t('drive.share.copy') })]);
			copy.addEventListener('click', () => {
				if (root.navigator && navigator.clipboard) navigator.clipboard.writeText(text).then(() => o.toast(t('drive.share.copied'), 'success')).catch(() => o.toast(t('drive.err.copy'), 'error'));
			});
			dlg.foot.append(el('span', { class: 'dv-grow' }), copy, done);
			setTimeout(() => check.focus(), 0);
		}

		/**
		 * "Neuer Tresor" (Drive 1.11): a name and "Wer darf ihn öffnen?" (choices: [{ areaId, label, hint }] of
		 * GCDriveMenuState.vaultChoices) — the vault goes into the top folder of the area picked, whatever folder is
		 * shown. Then the recovery key, once.
		 */
		function createDialog(choices, { autoLock = 3, hello = true } = {}) {
			const list = Array.isArray(choices) ? choices : [];
			const dlg = openDialog({ title: t('drive.vault.create.title'), host: o.host, closeLabel: t('drive.close') });
			dlg.box.classList.add('dv-vault-dlg');
			const id = nextId('dv-vname');
			const input = el('input', { id, type: 'text', class: 'dv-input', maxlength: '255', spellcheck: 'false' });
			const errEl = el('span', { class: 'dv-field-err', role: 'alert' });
			const ok = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.vault.create.ok'), disabled: true });
			let areaId = list.length ? list[0].areaId : null;
			const check = () => { const e = DS.nameError(input.value, t); errEl.textContent = input.value ? (e || '') : ''; ok.disabled = !!e || !areaId; return !e && !!areaId; };
			const submit = async () => {
				if (!check()) return;
				ok.disabled = true;
				const r = await Promise.resolve(vapi.create(input.value.trim(), { areaId })).catch(fail);
				if (!r || !r.ok) { ok.disabled = false; errEl.textContent = o.errorText(r, t); return; }
				o.changed();
				dlg.setTitle(t('drive.vault.recovery.title'));
				showRecoveryKey(dlg, r.recoveryKey, { intro: t('drive.vault.recovery.intro', { name: r.node.name }) });
			};
			input.addEventListener('input', check);
			input.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
			ok.addEventListener('click', submit);
			const group = nextId('dv-vwho');
			const who = el('div', { class: 'dv-vwho', role: 'radiogroup', 'aria-labelledby': group });
			list.forEach((c, i) => {
				const rid = nextId('dv-vwho-r');
				const radio = el('input', { id: rid, type: 'radio', name: group, value: c.areaId, 'data-area': c.areaId });
				if (i === 0) radio.checked = true;
				radio.addEventListener('change', () => { if (radio.checked) { areaId = c.areaId; check(); } });
				who.appendChild(el('label', { class: 'dv-vwho-opt', for: rid }, [radio, el('span', { class: 'dv-vwho-tx' }, [el('span', { class: 'dv-vwho-name', text: c.label }), c.hint ? el('span', { class: 'dv-row-sub', text: c.hint }) : null])]));
			});
			if (!list.length) who.appendChild(el('p', { class: 'dv-p', text: t('drive.vault.create.noArea') }));
			const lockText = hello
				? (autoLock ? t(autoLock === 1 ? 'drive.vault.create.lockHint.one' : 'drive.vault.create.lockHint.other', { count: autoLock }) : t('drive.vault.create.lockHintNever'))
				: t('drive.vault.create.lockHintNoHello');
			dlg.body.append(
				el('p', { class: 'dv-p', text: t('drive.vault.create.intro') }),
				el('label', { class: 'lbl', for: id, text: t('drive.name.label') }), input, errEl,
				el('span', { class: 'lbl', id: group, text: t('drive.vault.create.who') }), who,
				el('div', { class: 'dv-note' }, [icon('lock', 14), ' ', lockText]),
			);
			dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), ok);
			setTimeout(() => input.focus(), 0);
			return dlg;
		}

		/** "Mit Wiederherstellungsschlüssel öffnen" → resolves true when opened. */
		function recoverDialog(vaultId) {
			return new Promise((resolve) => {
				const dlg = openDialog({ title: t('drive.vault.recover.title'), host: o.host, closeLabel: t('drive.close'), onClose: (v) => resolve(v === true) });
				const id = nextId('dv-rk-in');
				const input = el('textarea', { id, class: 'dv-input dv-rk-in', rows: '3', spellcheck: 'false', autocomplete: 'off', placeholder: 'XXXX-XXXX-…' });
				const errEl = el('span', { class: 'dv-field-err', role: 'alert' });
				const ok = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.vault.recover.ok'), disabled: true });
				input.addEventListener('input', () => { ok.disabled = !VS.recoveryKeyShape(input.value); errEl.textContent = ''; });
				ok.addEventListener('click', async () => {
					ok.disabled = true;
					const r = await Promise.resolve(vapi.recover(vaultId, input.value)).catch(fail);
					if (r && r.ok) { o.toast(t('drive.vault.opened'), 'success'); dlg.close(true); o.changed(); return; }
					ok.disabled = false;
					errEl.textContent = o.errorText(r, t);
				});
				dlg.body.append(el('p', { class: 'dv-p', text: t('drive.vault.recover.intro') }), el('label', { class: 'lbl', for: id, text: t('drive.vault.recovery.label') }), input, errEl);
				dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), ok);
				setTimeout(() => input.focus(), 0);
			});
		}

		/**
		 * The card of a vault this PC cannot open (state 'none' | 'pending' | 'revoked' | 'unsupported') → an element with
		 * "Zugriff anfragen" / "Mit Wiederherstellungsschlüssel öffnen"; after a request this PC's safety number.
		 */
		function gate(vaultId, state, { safetyNumber = null } = {}) {
			const box = el('div', { class: 'dv-vgate', role: 'status' });
			const draw = (st, sn) => {
				while (box.firstChild) box.removeChild(box.firstChild);
				// Drive 1.11: approved here, locked → Windows Hello first
				if (st === 'locked' || st === 'approved') { drawLocked(); return; }
				const v = VS.gateView(st, { t, safetyNumber: sn });
				box.append(
					el('span', { class: 'dv-vgate-ic' }, [icon('vault', 22)]),
					el('div', { class: 'dv-vgate-tx' }, [
						el('b', { text: t('drive.vault.gate.title') }),
						el('p', { class: 'dv-p', text: v.text }),
						v.safetyNumber ? el('div', { class: 'dv-safety' }, [el('span', { class: 'lbl', text: t('drive.vault.safety.mine') }), el('code', { class: 'dv-safety-n', text: v.safetyNumber })]) : null,
					]),
				);
				const acts = el('div', { class: 'dv-vgate-acts' });
				if (v.ask) {
					const ask = el('button', { type: 'button', class: 'btn btn-pri btn-sm dv-vault-ask', text: t('drive.vault.gate.ask') });
					ask.addEventListener('click', async () => {
						ask.disabled = true;
						const r = await Promise.resolve(vapi.request(vaultId)).catch(fail);
						if (!r || !r.ok) { ask.disabled = false; o.toast(o.errorText(r, t), 'error'); return; }
						if (r.state === 'open') { o.changed(); return; }
						draw(r.state, r.safetyNumber);
					});
					acts.appendChild(ask);
				}
				if (st === 'pending') {
					const again = el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('drive.vault.gate.check') });
					again.addEventListener('click', async () => {
						again.disabled = true;
						const r = await Promise.resolve(vapi.open(vaultId)).catch(fail);
						again.disabled = false;
						if (r && r.ok && r.state === 'open') { o.toast(t('drive.vault.opened'), 'success'); o.changed(); return; }
						o.toast(r && r.ok ? t('drive.vault.gate.stillPending') : o.errorText(r, t), 'info');
					});
					acts.appendChild(again);
				}
				if (v.recover) acts.appendChild(el('button', { type: 'button', class: 'btn btn-ghost btn-sm dv-vault-recover', text: t('drive.vault.gate.recover'), on: { click: () => recoverDialog(vaultId) } }));
				box.appendChild(acts);
			};
			/** "Tresor gesperrt": "Mit Windows Hello entsperren" — or why it cannot be (Hello not set up …). */
			function drawLocked(err = null) {
				while (box.firstChild) box.removeChild(box.firstChild);
				const lock = typeof o.getLock === 'function' ? o.getLock() : null;
				const MS = root.GCDriveMenuState;
				const helloOn = !lock || !lock.enforced || !(lock.settings && lock.settings.hello === false);
				const hint = lock && lock.enforced && helloOn && MS ? MS.helloHint(lock.hello, t) : null;
				const can = !MS || MS.canUnlock(lock);
				box.classList.add('is-locked');
				box.append(
					el('span', { class: 'dv-vgate-ic' }, [icon('lock', 22)]),
					el('div', { class: 'dv-vgate-tx' }, [
						el('b', { text: t('drive.lock.card.title') }),
						el('p', { class: 'dv-p', text: t(helloOn && lock && lock.enforced ? 'drive.lock.card.text' : 'drive.lock.card.textNoHello') }),
						hint ? el('div', { class: 'dv-note is-warn dv-hello-hint', text: hint.text }) : null,
						err ? el('div', { class: 'dv-dlg-err', role: 'alert', text: err }) : null,
					]),
				);
				const acts = el('div', { class: 'dv-vgate-acts' });
				if (can) {
					const viaHello = !!(helloOn && lock && lock.enforced);
					const go = el('button', { type: 'button', class: 'btn btn-pri btn-sm dv-vault-unlock' }, [icon('lock', 14), el('span', { text: t(viaHello ? 'drive.lock.unlockHello' : 'drive.lock.unlock') })]);
					go.addEventListener('click', async () => {
						go.disabled = true;
						// Windows can open its Hello dialog behind this window: say so while it is open
						const wait = viaHello ? el('div', { class: 'dv-note dv-hello-wait', role: 'status', text: t('drive.lock.hello.waiting') }) : null;
						if (wait) {
							const old = box.querySelector('.dv-dlg-err');
							if (old) old.remove();
							box.querySelector('.dv-vgate-tx').appendChild(wait);
						}
						const r = await Promise.resolve(vapi.unlock(vaultId)).catch(fail);
						if (wait) wait.remove();
						if (r && r.ok) { if (typeof o.unlocked === 'function') o.unlocked(vaultId); else o.changed(); return; }
						go.disabled = false;
						if (r && r.code === 'hello_cancelled') return;
						drawLocked(o.errorText(r, t));
					});
					acts.appendChild(go);
				}
				if (hint && hint.setup && typeof vapi.helloSettings === 'function') {
					acts.appendChild(el('button', { type: 'button', class: 'btn btn-sec btn-sm dv-hello-setup', text: t('drive.lock.hello.setup'), on: { click: () => Promise.resolve(vapi.helloSettings()).catch(() => {}) } }));
				}
				if (hint && typeof o.openSettings === 'function') acts.appendChild(el('button', { type: 'button', class: 'btn btn-ghost btn-sm', text: t('drive.settings.title'), on: { click: () => o.openSettings() } }));
				box.appendChild(acts);
			}
			draw(state, safetyNumber);
			return box;
		}

		/** "Geräte": requests (approve after comparing the safety number, decline) and the approved devices. */
		function devicesDialog(vaultId, { onRotate = null } = {}) {
			const dlg = openDialog({ title: t('drive.vault.devices.title'), host: o.host, wide: true, closeLabel: t('drive.close') });
			dlg.box.classList.add('dv-vault-dlg');
			const box = el('div', { class: 'dv-vdev' });
			dlg.body.appendChild(box);
			dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.close'), on: { click: () => dlg.close(null) } }));
			const row = (d, kids) => el('div', { class: 'dv-vdev-row', 'data-device': d.deviceId }, [
				el('span', { class: 'dv-row-ic' }, [icon('device', 16)]),
				el('div', { class: 'dv-link-tx' }, [
					el('span', { class: 'dv-link-name', text: d.mine ? t('drive.vault.device.this', { name: d.name }) : d.name }),
					el('span', { class: 'dv-row-sub', text: [d.platform, d.via].filter(Boolean).join(' · ') }),
					...(kids || []),
				]),
			]);
			async function load() {
				while (box.firstChild) box.removeChild(box.firstChild);
				box.appendChild(el('div', { class: 'dv-pick-note', text: t('drive.loading') }));
				const r = await Promise.resolve(vapi.devices(vaultId)).catch(fail);
				while (box.firstChild) box.removeChild(box.firstChild);
				if (!r || !r.ok) { box.appendChild(el('div', { class: 'dv-dlg-err', text: o.errorText(r, t) })); return; }
				const rows = VS.deviceRows(r.devices, { t });
				if (r.vault && r.vault.needsRotation && onRotate) {
					const rot = el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('drive.vault.rotate.button') });
					rot.addEventListener('click', () => { dlg.close(null); onRotate(); });
					box.appendChild(el('div', { class: 'dv-note is-warn' }, [el('span', { text: t('drive.vault.rotate.why') }), ' ', rot]));
				}
				box.appendChild(el('span', { class: 'lbl', text: t('drive.vault.devices.pending') }));
				if (!rows.pending.length) box.appendChild(el('p', { class: 'dv-p', text: t('drive.vault.devices.noPending') }));
				for (const d of rows.pending) {
					const id = nextId('dv-sn');
					const cmp = el('input', { id, type: 'checkbox' });
					const ok = el('button', { type: 'button', class: 'btn btn-pri btn-sm dv-vault-approve', text: t('drive.vault.devices.approve'), disabled: true });
					const no = el('button', { type: 'button', class: 'btn btn-ghost btn-sm dv-danger', text: t('drive.vault.devices.decline') });
					cmp.addEventListener('change', () => { ok.disabled = !cmp.checked; });
					ok.addEventListener('click', async () => {
						ok.disabled = true;
						const x = await Promise.resolve(vapi.approve(vaultId, d.deviceId, d.safetyNumber)).catch(fail);
						if (x && x.ok) { o.toast(t('drive.vault.devices.approved'), 'success'); load(); return; }
						ok.disabled = false;
						o.toast(o.errorText(x, t), 'error');
					});
					no.addEventListener('click', async () => {
						no.disabled = true;
						const x = await Promise.resolve(vapi.decline(vaultId, d.deviceId)).catch(fail);
						if (x && x.ok) { o.toast(t('drive.vault.devices.declined'), 'success'); load(); return; }
						no.disabled = false;
						o.toast(o.errorText(x, t), 'error');
					});
					box.appendChild(row(d, [
						el('div', { class: 'dv-safety' }, [el('span', { class: 'lbl', text: t('drive.vault.safety.other') }), el('code', { class: 'dv-safety-n', text: d.safetyNumber })]),
						el('label', { class: 'dv-check', for: id }, [cmp, el('span', { text: t('drive.vault.safety.same') })]),
						el('div', { class: 'dv-vdev-acts' }, [ok, no]),
					]));
				}
				box.appendChild(el('span', { class: 'lbl', text: t('drive.vault.devices.approvedH') }));
				// this PC's own number: another device shows the same one when it is asked to compare
				for (const d of rows.approved) box.appendChild(row(d, d.mine && d.safetyNumber ? [el('div', { class: 'dv-safety' }, [el('span', { class: 'lbl', text: t('drive.vault.safety.mine') }), el('code', { class: 'dv-safety-n', text: d.safetyNumber })])] : []));
			}
			load();
			return dlg;
		}

		const keys = root.GCVaultKeyView ? root.GCVaultKeyView.create({ t, host: o.host, errorText: (r) => o.errorText(r, t) }) : null;
		/** A new key this PC cannot place: the bar above the vault's files (null: nothing to ask). */
		function keyBar(v) {
			if (!keys || !v || v.check !== 'key') return null;
			const name = v.name || t('drive.vault.lockedVault');
			return keys.bar(v, name, async () => {
				const c = await Promise.resolve(vapi.keyCheck(v.id)).catch(fail);
				if (!c || !c.ok) { o.toast(o.errorText(c, t), 'error'); return; }
				if (c.check !== 'key') { o.changed(); return; }
				keys.question({ name, check: c, confirm: (x) => Promise.resolve(vapi.keyConfirm(v.id, x.code, x.deny)).catch(fail), done: () => o.changed() });
			});
		}

		/** "Neuen Schlüssel erzeugen" (someone lost the area): a new recovery key is shown when Drive asked for one. */
		function rotateDialog(vaultId, name = '') {
			const dlg = openDialog({ title: t('drive.vault.rotate.title'), host: o.host, closeLabel: t('drive.close') });
			const errEl = el('span', { class: 'dv-dlg-err', role: 'alert' });
			const ok = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.vault.rotate.ok') });
			ok.addEventListener('click', async () => {
				ok.disabled = true;
				const r = await Promise.resolve(vapi.rotate(vaultId)).catch(fail);
				// devices not confirmed on this PC yet, or the recovery key: compared / typed first
				if (r && r.code === 'vault_devices_check' && r.check && keys) {
					dlg.close(null);
					keys.devices({
						name, check: r.check,
						recover: (text) => Promise.resolve(vapi.recover(vaultId, text)).catch(fail),
						rotate: (opts) => Promise.resolve(vapi.rotate(vaultId, opts)).catch(fail),
						done: (x) => {
							o.toast(t('drive.vault.rotate.done'), 'success');
							o.changed();
							if (!x.recoveryKey) return;
							const d = openDialog({ title: t('drive.vault.recovery.title'), host: o.host, closeLabel: t('drive.close') });
							showRecoveryKey(d, x.recoveryKey, { intro: t('drive.vault.recovery.newIntro') });
						},
					});
					return;
				}
				if (!r || !r.ok) { ok.disabled = false; errEl.textContent = o.errorText(r, t); return; }
				o.toast(t('drive.vault.rotate.done'), 'success');
				o.changed();
				if (r.recoveryKey) { dlg.setTitle(t('drive.vault.recovery.title')); showRecoveryKey(dlg, r.recoveryKey, { intro: t('drive.vault.recovery.newIntro') }); } else dlg.close(true);
			});
			dlg.body.appendChild(el('p', { class: 'dv-p', text: t('drive.vault.rotate.intro') }));
			dlg.foot.append(errEl, el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), ok);
			return dlg;
		}

		// ── "Tresor löschen" (Drive plugin 1.35, 'vaultDelete') ─

		/** A dialog with a text and "Schließen" (not allowed). */
		function noteDialog(title, text) {
			const dlg = openDialog({ title, host: o.host, closeLabel: t('drive.close') });
			dlg.box.classList.add('dv-vault-dlg', 'dv-vdel-dlg');
			dlg.body.appendChild(el('p', { class: 'dv-p', text }));
			dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.close'), on: { click: () => dlg.close(null) } }));
			return dlg;
		}

		/** „Noch nicht möglich“: the folders of „Nur auf diesem Gerät“ and the devices they lie on. */
		function blockedDialog(list) {
			const dlg = openDialog({ title: t('drive.vault.del.blockedTitle'), host: o.host, closeLabel: t('drive.close') });
			dlg.box.classList.add('dv-vault-dlg', 'dv-vdel-dlg', 'dv-vdel-blocked');
			dlg.body.append(
				el('p', { class: 'dv-p', text: t('drive.vault.del.blockedText') }),
				el('ul', { class: 'dv-vdel-local' }, VS.blockedRows(list, { t }).map((r) => el('li', { class: 'dv-vdel-local-row' }, [
					el('span', { class: 'dv-row-ic' }, [icon('folder', 16)]),
					el('b', { text: r.name }),
					el('span', { class: 'dv-row-sub', text: r.device }),
				]))),
				el('p', { class: 'dv-p', text: t('drive.vault.del.blockedHint') }),
			);
			dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.close'), on: { click: () => dlg.close(null) } }));
			return dlg;
		}

		/**
		 * "Tresor löschen …" (Drive 1.35): what goes and who it touches (drive:vault:delete-info), approved but locked →
		 * Windows Hello first; the name — or „LÖSCHEN“ with the recovery key / as the area's manager / (Drive 1.37) with an
		 * own approved device elsewhere ('member') — typed before
		 * "Endgültig löschen" works. At once and for good. d: { scopeLabel(areaId), size(bytes), busy(vaultId | null),
		 * deleted(vaultId, name) }.
		 */
		async function deleteVault(vaultId, d = {}) {
			if (!vapi || typeof vapi.deleteInfo !== 'function') return;
			let info = await Promise.resolve(vapi.deleteInfo(vaultId)).catch(fail);
			if (info && info.ok && info.how === 'unlock') {
				const u = await Promise.resolve(vapi.unlock(vaultId)).catch(fail);
				if (!u || !u.ok) { if (!u || u.code !== 'hello_cancelled') o.toast(o.errorText(u, t), 'error'); return; }
				if (typeof o.changed === 'function') o.changed();
				info = await Promise.resolve(vapi.deleteInfo(vaultId)).catch(fail);
			}
			if (!info || !info.ok) { o.toast(o.errorText(info, t), 'error'); return; }
			if (Array.isArray(info.blocked) && info.blocked.length) { blockedDialog(info.blocked); return; }
			if (!info.how || info.how === 'unlock') { noteDialog(t('drive.vault.del.titleLocked'), t('drive.vault.del.notAllowed')); return; }
			const s = info.summary || {};
			const v = VS.deleteView(info, { t, scopeLabel: typeof d.scopeLabel === 'function' ? d.scopeLabel(s.areaId) : '', size: typeof d.size === 'function' ? d.size(s.bytes) : '' });
			const dlg = openDialog({ title: v.title, host: o.host, closeLabel: t('drive.close') });
			dlg.box.classList.add('dv-vault-dlg', 'dv-vdel-dlg');
			const id = nextId('dv-vdel-in');
			const input = el('input', { id, type: 'text', class: 'dv-input dv-vdel-in', autocomplete: 'off', spellcheck: 'false' });
			const kid = nextId('dv-vdel-rk');
			const key = v.recovery ? el('textarea', { id: kid, class: 'dv-input dv-rk-in', rows: '3', spellcheck: 'false', autocomplete: 'off', placeholder: 'XXXX-XXXX-…' }) : null;
			const errEl = el('span', { class: 'dv-dlg-err', role: 'alert' });
			const go = el('button', { type: 'button', class: 'btn btn-danger dv-vdel-go', disabled: true }, [icon('trash', 14), el('span', { text: v.go })]);
			let busy = false;
			const check = () => { go.disabled = busy || !VS.deleteReady(v, input.value, key ? key.value : ''); };
			const send = async () => {
				if (busy || !VS.deleteReady(v, input.value, key ? key.value : '')) return;
				busy = true;
				check();
				errEl.textContent = '';
				if (typeof d.busy === 'function') d.busy(vaultId);
				const r = await Promise.resolve(vapi.remove(vaultId, { via: info.how, recoveryKey: key ? key.value : undefined })).catch(fail);
				if (typeof d.busy === 'function') d.busy(null);
				busy = false;
				if (r && r.ok) {
					dlg.close(true);
					o.toast(info.how === 'device' && info.name ? t('drive.vault.del.done', { name: info.name }) : t('drive.vault.del.donePlain'), 'success');
					if (typeof d.deleted === 'function') d.deleted(vaultId);
					return;
				}
				if (r && r.code === 'local_only' && Array.isArray(r.blocked)) { dlg.close(null); blockedDialog(r.blocked); return; }
				check();
				errEl.textContent = VS.deleteErrorText(r, t, o.errorText);
			};
			input.addEventListener('input', check);
			input.addEventListener('keydown', (e) => { if (e.key === 'Enter') send(); });
			if (key) key.addEventListener('input', check);
			go.addEventListener('click', send);
			// no null into append(): the DOM would write it as the text "null"
			dlg.body.append(...[
				el('div', { class: 'dv-vdel-facts' }, [el('b', { class: 'dv-vdel-count', text: v.facts }), el('span', { class: 'dv-row-sub dv-vdel-scope', text: v.scope })]),
				el('p', { class: 'dv-p dv-vdel-text', text: v.text }),
				v.why ? el('p', { class: 'dv-p dv-vdel-why', text: v.why }) : null,
				v.offline ? el('div', { class: 'dv-note is-warn dv-vdel-offline' }, [icon('alert', 14), el('span', { text: v.offline })]) : null,
				v.recoveryText ? el('p', { class: 'dv-p', text: v.recoveryText }) : null,
				key ? el('label', { class: 'lbl', for: kid, text: t('drive.vault.recovery.label') }) : null,
				key,
				el('label', { class: 'lbl', for: id, text: v.label }),
				input,
			].filter(Boolean));
			dlg.foot.append(errEl, el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), go);
			setTimeout(() => (key || input).focus(), 0);
			return dlg;
		}

		return { createDialog, recoverDialog, gate, devicesDialog, rotateDialog, keyBar, closeKeys: () => { if (keys) keys.close(); }, deleteVault, blockedDialog };
	}

	root.GCDriveVaultView = { create };
})(typeof self !== 'undefined' ? self : this);
