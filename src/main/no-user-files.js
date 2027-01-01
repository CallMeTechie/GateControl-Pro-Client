'use strict';

/**
 * GateControl – in place of core's UserFiles in the portable app: nothing is started, nothing read or saved. (Installed or
 * portable: core utils/windows-paths isInstalled(), by the place of the exe.)
 */
function noUserFiles() {
  const no = async () => { throw Object.assign(new Error('local_unsafe'), { code: 'local_unsafe' }); };
  return { unavailable: 'local_unsafe', choose: no, begin: no, show: no, stop() {} };
}

module.exports = { noUserFiles };
