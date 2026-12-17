// Turns two-factor login off when the phone and the recovery codes are lost. Needs shell access to the Redroom host,
// which is the point: whoever can run this already controls Redroom. Also logs out every session.
import { settleDataDir } from '../src/config.js';
import { Db } from '../src/db.js';

const { dir } = settleDataDir(process.env.DATA_DIR ?? './data');
console.log(`Data directory: ${dir}`);
const db = new Db(dir);
const had = db.kvGet('totp') !== null;
db.run("DELETE FROM kv WHERE key IN ('totp', 'totp-pending')");
db.run('DELETE FROM sessions');
db.audit('host-shell', '2fa-reset', { wasEnabled: had });
console.log(had ? 'Two-factor login is now off and all sessions are logged out. Sign in with the password and turn it on again in Settings.' : 'Two-factor login was not on. All sessions are logged out.');
