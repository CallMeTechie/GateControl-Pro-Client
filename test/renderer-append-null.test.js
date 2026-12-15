'use strict';

// Node.append()/prepend()/replaceChildren()/before()/after() turn every argument that is not a Node into text:
// `cond ? el(…) : null` given straight to them writes the word „null“ (or „undefined“, „false“) into the page.
// el(…, kids) skips empty kids, these DOM methods do not. This test reads every script of the renderer and fails on an
// argument that can be empty: a conditional with null/undefined/false/'' on one side, or `a && b`.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const DIR = path.join(__dirname, '..', 'src', 'renderer');
const METHODS = ['append', 'prepend', 'replaceChildren', 'before', 'after'];

/** The source with comments, strings, regex literals and template text blanked out (same length, same lines). */
function mask(src) {
	const out = src.split('');
	const blank = (a, b) => { for (let k = a; k < b && k < out.length; k++) if (out[k] !== '\n') out[k] = ' '; };
	const tpl = []; // open braces inside each ${ … } of an enclosing template literal
	let i = 0;
	let prev = ''; // last significant code character
	let word = ''; // last identifier in code
	const template = (j) => { // j: just after ` or after the } of a ${ … }; returns the index to go on with in code
		const start = j;
		while (j < src.length) {
			if (src[j] === '\\') { j += 2; continue; }
			if (src[j] === '`') { blank(start, j); return j + 1; }
			if (src[j] === '$' && src[j + 1] === '{') { blank(start, j); tpl.push(0); return j + 2; }
			j++;
		}
		blank(start, j);
		return j;
	};
	const regexOk = () => !prev || '(,=:[!&|?{};+-*%<>~^'.includes(prev) || /^(return|typeof|case|in|of|void|delete|throw|new|else|do|yield|await)$/.test(word);
	while (i < src.length) {
		const c = src[i];
		const d = src[i + 1];
		if (c === '/' && d === '/') { const e = src.indexOf('\n', i); const end = e < 0 ? src.length : e; blank(i, end); i = end; continue; }
		if (c === '/' && d === '*') { const e = src.indexOf('*/', i + 2); const end = e < 0 ? src.length : e + 2; blank(i, end); i = end; continue; }
		if (c === '"' || c === "'") {
			let j = i + 1;
			while (j < src.length && src[j] !== c) { if (src[j] === '\\') j++; j++; }
			blank(i + 1, j); i = j + 1; prev = c; word = ''; continue;
		}
		if (c === '`') { i = template(i + 1); prev = '`'; word = ''; continue; }
		if (c === '/' && regexOk()) {
			let j = i + 1;
			let cls = false;
			while (j < src.length && src[j] !== '\n') {
				if (src[j] === '\\') { j += 2; continue; }
				if (src[j] === '[') cls = true;
				else if (src[j] === ']') cls = false;
				else if (src[j] === '/' && !cls) break;
				j++;
			}
			blank(i + 1, j); i = j + 1;
			while (/[a-z]/i.test(src[i] || '')) i++;
			prev = '/'; word = ''; continue;
		}
		if (tpl.length && c === '{') tpl[tpl.length - 1]++;
		if (tpl.length && c === '}') {
			if (tpl[tpl.length - 1] === 0) { tpl.pop(); i = template(i + 1); prev = '`'; word = ''; continue; }
			tpl[tpl.length - 1]--;
		}
		if (/[A-Za-z0-9_$]/.test(c)) {
			let j = i;
			while (j < src.length && /[A-Za-z0-9_$]/.test(src[j])) j++;
			word = src.slice(i, j); prev = 'a'; i = j; continue;
		}
		if (!/\s/.test(c)) { prev = c; word = ''; }
		i++;
	}
	return out.join('');
}

/** Top-level pieces of `s` split at `sep` (outside (), [], {}). */
function splitTop(s, sep) {
	const parts = [];
	let depth = 0;
	let last = 0;
	for (let k = 0; k < s.length; k++) {
		const c = s[k];
		if ('([{'.includes(c)) depth++;
		else if (')]}'.includes(c)) depth--;
		else if (depth === 0 && s.startsWith(sep, k)) { parts.push(s.slice(last, k)); last = k + sep.length; k += sep.length - 1; }
	}
	parts.push(s.slice(last));
	return parts;
}

const EMPTY = /^(null|undefined|false|''|""|``|void 0)$/;

/** Why the argument can be empty, or null. `masked` is the argument from mask(), `raw` the same range of the source. */
function emptyReason(masked, raw) {
	const a = masked.trim();
	if (!a || a.startsWith('...')) return null;
	// a top-level a ? b : c (not ?. and not ??) decides; else a top-level && or || null
	let depth = 0;
	for (let k = 0; k < masked.length; k++) {
		const c = masked[k];
		if ('([{'.includes(c)) depth++;
		else if (')]}'.includes(c)) depth--;
		else if (depth === 0 && c === '?' && masked[k + 1] !== '.' && masked[k + 1] !== '?' && masked[k - 1] !== '?') {
			// the matching ':'
			let dd = 0;
			let q = 0;
			for (let m = k + 1; m < masked.length; m++) {
				const x = masked[m];
				if ('([{'.includes(x)) dd++;
				else if (')]}'.includes(x)) dd--;
				else if (dd === 0 && x === '?' && masked[m + 1] !== '.' && masked[m + 1] !== '?' && masked[m - 1] !== '?') q++;
				else if (dd === 0 && x === ':') {
					if (q) { q--; continue; }
					const yes = raw.slice(k + 1, m).trim();
					const no = raw.slice(m + 1).trim();
					if (EMPTY.test(yes) || EMPTY.test(no)) return `a conditional with ${EMPTY.test(yes) ? yes : no}`;
					return emptyReason(masked.slice(m + 1), raw.slice(m + 1));
				}
			}
			return null;
		}
	}
	if (splitTop(masked, '&&').length > 1) return '`a && b` can be false';
	for (const sep of ['||', '??']) {
		const parts = splitTop(masked, sep);
		if (parts.length > 1 && EMPTY.test(raw.slice(masked.length - parts[parts.length - 1].length).trim())) return `\`a ${sep} null\``;
	}
	return null;
}

/** Every DOM insertion in `src` with an argument that can be empty: [{ line, method, arg, why }]. */
function findEmptyArgs(src) {
	const m = mask(src);
	const hits = [];
	const re = new RegExp(`\\.(${METHODS.join('|')})\\s*\\(`, 'g');
	let r;
	while ((r = re.exec(m))) {
		const open = r.index + r[0].length - 1;
		let depth = 0;
		let close = -1;
		for (let k = open; k < m.length; k++) {
			if ('([{'.includes(m[k])) depth++;
			else if (')]}'.includes(m[k])) { depth--; if (depth === 0) { close = k; break; } }
		}
		if (close < 0) continue;
		const inner = m.slice(open + 1, close);
		let at = open + 1;
		for (const part of splitTop(inner, ',')) {
			const why = emptyReason(part, src.slice(at, at + part.length));
			if (why) hits.push({ line: src.slice(0, at).split('\n').length, method: r[1], arg: src.slice(at, at + part.length).trim().slice(0, 80), why });
			at += part.length + 1;
		}
	}
	return hits;
}

describe('renderer: nothing empty given to append()/prepend()/replaceChildren()/before()/after()', () => {
	it('the scanner finds the pattern and leaves the safe ones', () => {
		const bad = [
			"box.append(el('p'), ok ? el('b') : null);",
			'box.append(\n\tx,\n\tcond ? null : y,\n);',
			'n.replaceChildren(a && b);',
			"row.after(a ? b : c ? d : undefined);",
			"dlg.foot.append(more ? el('span', { text: `${n ? 'a' : 'b'}` }) : false);",
		];
		for (const s of bad) assert.equal(findEmptyArgs(s).length, 1, s);
		const good = [
			"box.append(el('p'), ...[a ? b : null].filter(Boolean));",
			"box.append(el('p', { text: a ? 'x' : null }), y);",
			"box.append(a ?? b, c?.d, e ? f : g);",
			"// box.append(a ? b : null);\nconst s = 'x.append(a ? b : null)';",
			"const r = /\\.append\\(a \\? b : null\\)/;",
			"const t = `x.append(${a ? 'b' : 'c'})`;",
			"el('div', {}, [a ? b : null]);",
			"if (a && b) box.append(c);",
		];
		for (const s of good) assert.deepEqual(findEmptyArgs(s), [], s);
	});

	it('no script of the renderer gives an argument that can be empty', () => {
		const found = [];
		for (const f of fs.readdirSync(DIR).filter((x) => x.endsWith('.js')).sort()) {
			for (const h of findEmptyArgs(fs.readFileSync(path.join(DIR, f), 'utf8'))) found.push(`${f}:${h.line} .${h.method}(… ${h.arg} …) — ${h.why}`);
		}
		assert.deepEqual(found, [], `these would write "null"/"false" into the page:\n${found.join('\n')}`);
	});
});

module.exports = { findEmptyArgs, mask };
