'use strict';

/**
 * GateControl – passwords for Windows-Remotedesktop in the Credential Manager of Windows (advapi32)
 *
 *   find(target)                   entries for TERMSRV/<target> → [{ type, user, own, at }]
 *   save(target, user, password)   ours: marked (its comment), kept until sign-out only
 *   remove(target, { theirs })     ours; theirs: instead those of the person (they were asked, and ours is saved already)
 *   removeOwn()                    every entry of ours, also what an app that ended suddenly left behind → how many
 *
 * Not with cmdkey.exe: the password would stand in its command line, and what it prints depends on the language. The
 * password of an entry is never read here.
 */

const { systemDll } = require('@gatecontrol/client-core/src/utils/windows-paths');

const GENERIC = 1;
const DOMAIN_PASSWORD = 2; // what Windows-Remotedesktop saves itself
const SESSION = 1; // CRED_PERSIST_SESSION
const MARK = 'GateControl Pro';
const NOT_FOUND = 1168;

function loadApi(k = null) {
  const koffi = k || require('koffi');
  const lib = koffi.load(systemDll('advapi32.dll'));
  const CREDENTIAL = koffi.struct({
    Flags: 'uint32_t', Type: 'uint32_t', TargetName: 'const char16_t *', Comment: 'const char16_t *', LastWritten: koffi.array('uint32_t', 2),
    CredentialBlobSize: 'uint32_t', CredentialBlob: 'void *', Persist: 'uint32_t', AttributeCount: 'uint32_t', Attributes: 'void *',
    TargetAlias: 'const char16_t *', UserName: 'const char16_t *',
  });
  const write = lib.func('__stdcall', 'CredWriteW', 'bool', [koffi.pointer(CREDENTIAL), 'uint32_t']);
  const del = lib.func('bool __stdcall CredDeleteW(const char16_t *target, uint32_t type, uint32_t flags)');
  const list = lib.func('bool __stdcall CredEnumerateW(const char16_t *filter, uint32_t flags, _Out_ uint32_t *count, _Out_ void **creds)');
  const free = lib.func('void __stdcall CredFree(void *p)');
  const lastError = koffi.load('kernel32.dll').func('uint32_t __stdcall GetLastError()');
  const failed = (what) => Object.assign(new Error(`${what}: error ${lastError()}`), { code: 'credentials' });
  return {
    /** → [{ target, type, user, comment }] */
    list(filter) {
      const n = [0];
      const p = [null];
      if (!list(filter, 0, n, p)) { const e = lastError(); if (e === NOT_FOUND) return []; throw Object.assign(new Error(`CredEnumerate: error ${e}`), { code: 'credentials' }); }
      try {
        return koffi.decode(p[0], koffi.array('void *', n[0])).map((c) => {
          const x = koffi.decode(c, CREDENTIAL);
          return { target: x.TargetName, type: x.Type, user: x.UserName || '', comment: x.Comment || '', at: x.LastWritten.join('.') };
        });
      } finally { free(p[0]); }
    },
    write(target, user, password, comment) {
      const blob = Buffer.from(password, 'utf16le');
      try {
        const ok = write({
          Flags: 0, Type: GENERIC, TargetName: target, Comment: comment, LastWritten: [0, 0], CredentialBlobSize: blob.length, CredentialBlob: blob,
          Persist: SESSION, AttributeCount: 0, Attributes: null, TargetAlias: null, UserName: user,
        }, 0);
        if (!ok) throw failed('CredWrite');
      } finally { blob.fill(0); }
    },
    remove(target, type) { return del(target, type, 0); },
  };
}

const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();

class RdpSaved {
  /** @param {{ log: object, api?: object }} o - api: tests */
  constructor({ log, api = null }) {
    this.log = log;
    this._api = api;
  }

  get api() {
    if (!this._api) this._api = loadApi();
    return this._api;
  }

  find(target) {
    const name = `TERMSRV/${target}`;
    return this.api.list(null).filter((c) => [GENERIC, DOMAIN_PASSWORD].includes(c.type) && same(c.target, name))
      .map((c) => ({ target: c.target, type: c.type, user: c.user, at: c.at, own: c.type === GENERIC && c.comment === MARK }));
  }

  save(target, user, password) {
    this.api.write(`TERMSRV/${target}`, user, password, MARK);
    this.log.info(`Remotedesktop: credentials kept for the session (${target})`);
  }

  remove(target, { theirs = false } = {}) {
    for (const c of this.find(target)) if (c.own !== theirs) this.api.remove(c.target, c.type);
  }

  removeOwn() {
    const mine = this.api.list('TERMSRV/*').filter((c) => c.type === GENERIC && c.comment === MARK);
    for (const c of mine) this.api.remove(c.target, c.type);
    return mine.length;
  }
}

module.exports = { RdpSaved, loadApi, MARK, GENERIC, DOMAIN_PASSWORD };
