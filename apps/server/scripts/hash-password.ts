import { hashPassword } from '../src/auth.js';

const pw = process.argv[2];
if (!pw) {
  console.error('usage: npm run hash-password -- "<passphrase of 12+ characters>"');
  process.exit(1);
}
const hash = await hashPassword(pw);
// Single quotes keep the $ signs literal in .env
console.log(`ADMIN_PASSWORD_HASH='${hash}'`);
