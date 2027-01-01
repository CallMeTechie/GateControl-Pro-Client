'use strict';

/**
 * The access the app is set up with, from its store: the server's address and the token of this PC. Another one is another
 * access, and what runs for the one before ends (main.js, terminal.js). A server that only became https is the same one: its
 * address of before is kept as `scopeUrl` (core ApiClient.onHttps).
 */
function accessOf(store) {
  return `${store.get('server.scopeUrl', '') || store.get('server.url', '')}\n${store.get('server.apiKey', '')}`;
}

module.exports = { accessOf };
